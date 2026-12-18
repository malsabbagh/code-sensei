"""An offline configured proposal meets Manager's addition example at the public CLI."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from code_sensei.validation import canonical_bytes, digest, loads
from test_local_provider_adapters import configuration


FROZEN = Path(__file__).resolve().parent / "fixtures/code-handoff/frozen.json"
BEFORE = "def add(a, b):\n    return a - b\n"
AFTER = "def add(a, b):\n    return a + b\n"

# The only provider executable used here is this local, fixed-response process.
# The successful path uses the actual owner, claim, workspace, decoder and CLI.
PROVIDER = r"""
import json
from pathlib import Path
import sys

packet = json.loads(sys.stdin.buffer.read().splitlines()[-1])
with Path(sys.argv[1]).open("a") as marker:
    marker.write(packet["bundle_digest"] + "\n")
result = Path(sys.argv[sys.argv.index("--output-last-message") + 1])
result.write_text(json.dumps({"bundle_digest": packet["bundle_digest"],
                              "changes": {"arithmetic.py": "def add(a, b):\n    return a + b\n"}}))
result.chmod(0o600)
print('{"type":"thread.started","thread_id":"addition-fixture"}')
print('{"type":"turn.completed","usage":{"input_tokens":3}}')
"""


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@unittest.skipUnless(sys.platform in {"linux", "darwin"}, "configured owner requires Linux or macOS")
class FrozenHandoffTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "product"
        self.repo.mkdir()
        self.env = {k: os.environ[k] for k in ("PATH", "PYTHONPATH", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
        self.env.update(HOME=str(self.root), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")
        self.git("init", "-b", "main", "--object-format=sha1")
        self.git("config", "core.abbrev", "7")
        self.target = self.repo / "arithmetic.py"
        self.target.write_text(BEFORE)
        self.target.chmod(0o644)
        self.git("add", "arithmetic.py")
        self.git("commit", "-m", "Addition baseline")
        self.base = self.git("rev-parse", "HEAD")
        self.calls = self.root / "submissions"
        exe = self.root / "synthetic-provider"
        invocation = shlex.join([sys.executable, "-I", "-S", "-c", PROVIDER, str(self.calls)])
        exe.write_text(f'#!/bin/sh\nexec {invocation} "$@"\n')
        exe.chmod(0o700)
        profile = configuration("codex")
        profile["adapter_configuration"]["executable"] = {
            "path": str(exe), "version": "synthetic", "sha256": sha(exe.read_bytes())}
        self.profile = self.cli("configure-provider", "codex", "--config", self.save("profile", profile))["data"]
        self.request = {"repository": str(self.repo), "base_commit": self.base, "writable_paths": ["arithmetic.py"],
                        "artifact_format": "file-replacements/1", "task": "Implement addition."}
        self.req = self.save("request", self.request)
        self.run_args = ["run", "--provider", "codex", "--request", self.req, "--key", "proposal-1"]

    def save(self, name, value):
        path = self.root / (name + ".json")
        path.write_bytes(canonical_bytes(value))
        return path

    def git(self, *args, raw=False):
        out = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Fixture",
                              "-c", "user.email=fixture@example.invalid", "-C", self.repo, *args],
                             capture_output=True, check=True, env=self.env, timeout=15).stdout
        return out if raw else out.decode().strip()

    def cli(self, *args, expected=0, lose=False):
        command = [sys.executable, "-m", "code_sensei", "--state-dir", self.root / "state", *args, "--json"]
        p = subprocess.run(command, stdout=subprocess.DEVNULL if lose else subprocess.PIPE,
                           stderr=subprocess.PIPE, env=self.env, timeout=45)
        self.assertEqual(p.returncode, expected, (p.stderr, p.stdout))
        if not lose:
            result = loads(p.stdout)
            self.assertEqual(p.stdout, canonical_bytes(result) + b"\n")
            return result

    def check_sum(self):
        probe = "from runpy import run_path; print(run_path('arithmetic.py')['add'](2, 3))"
        out = subprocess.run([sys.executable, "-I", "-B", "-S", "-c", probe],
                             capture_output=True, check=True, cwd=self.repo, env=self.env, timeout=10).stdout
        return int(out)

    def candidate(self):
        head = self.git("rev-parse", "HEAD")
        diff = self.git("diff", "--no-ext-diff", "--no-textconv", "--binary", self.base, head, "--", raw=True)
        return {"schema": "sensei.candidate/1.0", "repository": str(self.repo), "base_commit": self.base,
                "commit": head, "tree": self.git("rev-parse", "HEAD^{tree}"), "diff_sha256": sha(diff),
                "dirty": False, "untracked_sha256": digest([]),
                "fixture_sha256": digest({"criterion": "sum"}), "environment_sha256": digest({"os": sys.platform})}

    def observe(self, run, candidate, *, expected=0):
        return self.cli("candidate-receipt", "--repository", self.repo, "--candidate", self.save("candidate", candidate),
                        "--run-id", run["run_id"], expected=expected)

    def lookup(self, *args, expected=0):
        return self.cli("provider-operation", *(args or self.run_args[1:]), expected=expected)

    def evidence(self):
        state = self.root / "state"
        with closing(sqlite3.connect((state / "state.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            rows = tuple(db.iterdump())
        blobs = {p.name: sha(p.read_bytes()) for p in (state / "blobs").iterdir()}
        return rows, blobs

    def test_inspection_of_existing_state_never_allocates_or_repairs_a_store(self):
        state = self.root / "state"
        queries = [("providers",), ("prepare-provider-task", "codex", "--request", self.req)]
        original = self.evidence()
        for query in queries:
            with self.subTest(command=query[0]):
                self.assertEqual(self.cli(*query, "--existing-state"), self.cli(*query))
                self.assertEqual(self.evidence(), original)
        state.rename(self.root / "saved")
        for query in queries:
            with self.subTest(command=query[0], missing=True):
                result = self.cli(*query, "--existing-state", expected=4)
                self.assertEqual(result["errors"][0]["code"], "store_missing")
                self.assertFalse(state.exists())
        state.mkdir(mode=0o700)
        for query in queries:
            with self.subTest(command=query[0], empty=True):
                self.cli(*query, "--existing-state", expected=4)
                self.assertEqual(list(state.iterdir()), [])
        self.assertFalse(self.calls.exists())

    def test_existing_state_requires_an_explicit_owner_and_leaves_missing_locks_alone(self):
        state = self.root / "state"
        # Even a usable profile in the disposable HOME cannot fill a missing owner.
        cli = [sys.executable, "-m", "code_sensei"]
        seeded = subprocess.run([*cli, "configure-provider", "codex", "--config",
                                 self.root / "profile.json", "--json"], cwd=self.root,
                                capture_output=True, env=self.env, timeout=15, check=True)
        self.assertEqual(loads(seeded.stdout)["data"], self.profile)
        lock = state / "maintenance.lock"
        lock.rename(self.root / "saved.lock")
        original = self.evidence()
        for query in [("providers",), ("prepare-provider-task", "codex", "--request", self.req)]:
            for selector in ([], ["--state-dir", ""], ["--state-dir", "  "]):
                with self.subTest(command=query[0], selector=selector):
                    p = subprocess.run([*cli, *selector, *query, "--existing-state", "--json"], cwd=self.root,
                                       capture_output=True, env=self.env, timeout=15)
                    self.assertEqual(p.returncode, 2)
                    self.assertEqual(loads(p.stdout)["errors"][0]["code"], "state_dir_required")
            with self.subTest(command=query[0], missing_lock=True):
                result = self.cli(*query, "--existing-state", expected=5)
                self.assertEqual(result["errors"][0]["code"], "store_unavailable")
                self.assertFalse(lock.exists())
                self.assertEqual(self.evidence(), original)
        self.assertFalse(self.calls.exists())

    def test_missing_state_is_not_created_by_lookup(self):
        state = self.root / "state"
        state.rename(self.root / "original")
        result = self.lookup(expected=4)
        self.assertEqual(result["errors"][0]["code"], "provider_operation_unobserved")
        self.assertFalse(state.exists())
        self.assertFalse(self.calls.exists())

    def test_lookup_must_not_initialize_an_empty_database(self):
        state = self.root / "state"
        state.rename(self.root / "original")
        state.mkdir(mode=0o700)
        database = state / "state.sqlite3"
        database.touch(mode=0o600)
        result = self.lookup(expected=4)
        self.assertEqual(database.read_bytes(), b"")
        self.assertEqual(list(state.iterdir()), [database])
        self.assertEqual(result["errors"][0]["code"], "provider_operation_unobserved")
        self.assertEqual(result["errors"][0]["effect_outcome"], "uncertain")
        self.assertFalse(self.calls.exists())

    def test_lookup_never_repairs_missing_store_locks(self):
        for name in ("initialize.lock", "maintenance.lock"):
            lock = self.root / "state" / name
            backup = self.root / name
            with self.subTest(name=name):
                lock.rename(backup)
                try:
                    result = self.lookup(expected=5)
                    self.assertEqual(result["errors"][0]["code"], "provider_operation_unresolved")
                    self.assertFalse(lock.exists())
                finally:
                    backup.rename(lock)
        self.assertFalse(self.calls.exists())

    def test_unobserved_key_cannot_allocate_or_authorize_a_retry(self):
        before = self.evidence()
        for _ in range(2):
            missing = self.lookup(expected=4)
            self.assertEqual(missing["command"], "provider-operation")
            self.assertIsNone(missing["run_id"])
            self.assertEqual(missing["operation_key"], "proposal-1")
            error, = missing["errors"]
            self.assertEqual(error["code"], "provider_operation_unobserved")
            self.assertEqual(error["effect_outcome"], "uncertain")
            self.assertIs(error["retryable"], False)
        self.assertEqual(self.evidence(), before)
        self.assertFalse(self.calls.exists())
        self.assertEqual(self.target.read_text(), BEFORE)
        # Only the separately chosen original submission can create this key.
        proposal = self.cli(*self.run_args)["data"]
        self.assertEqual(proposal["state"], "proposal_ready")
        self.assertEqual(self.lookup()["data"], proposal)
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def approvals(self):
        plan = self.cli("prepare-provider-task", "codex", "--request", self.req)["data"]
        config = self.profile["configuration_digest"]
        pins = ["--expected-plan-digest", plan["digest"], "--expected-configuration-digest", config]
        wrong = [pins[:1] + ["0" * 64] + pins[2:], pins[:-1] + ["1" * 64]]
        return plan, config, pins, wrong

    def test_pinned_key_checks_both_approvals_before_reservation(self):
        _, _, pins, wrong = self.approvals()
        before = self.evidence()
        for args in (pins[:2], pins[2:], pins[:-1] + ["not-a-digest"], *wrong):
            with self.subTest(flags=args):
                refused = self.cli(*self.run_args, *args, expected=3)["errors"][0]
                self.assertEqual(refused["code"], "provider_approval_mismatch")
                self.assertEqual(refused["effect_outcome"], "not_sent")
                self.assertFalse(self.calls.exists())
                self.assertEqual(self.evidence(), before)
        # An unkeyed request cannot ignore a supplied approval.
        refused = self.cli(*self.run_args[:-2], *pins, expected=3)["errors"][0]
        self.assertEqual(refused["code"], "provider_approval_mismatch")
        self.assertEqual(self.evidence(), before)
        self.assertFalse(self.calls.exists())

        missing = self.cli("provider-operation", *self.run_args[1:], *pins, expected=4)["errors"][0]
        self.assertEqual(missing["code"], "provider_operation_unobserved")
        self.assertEqual(self.evidence(), before)

    def test_pinned_key_checks_original_approvals_on_replay(self):
        plan, config, pins, wrong = self.approvals()
        original = self.cli(*self.run_args, *pins)["data"]
        self.assertEqual(original["state"], "proposal_ready")
        self.assertEqual(original["configuration_digest"], config)
        self.assertEqual(original["request_digest"], plan["digest"])
        for command in ("run", "provider-operation"):
            with self.subTest(command=command):
                self.assertEqual(self.cli(command, *self.run_args[1:], *pins)["data"], original)
                # Omitting the new flags keeps the original native readback behavior.
                self.assertEqual(self.cli(command, *self.run_args[1:])["data"], original)
                recorded = self.evidence()
                for flags in (*wrong, pins[:2], pins[2:]):
                    refusal = self.cli(command, *self.run_args[1:], *flags, expected=4)["errors"][0]
                    self.assertEqual(refusal["code"], "provider_approval_mismatch")
                    self.assertEqual(refusal["effect_outcome"], "uncertain")
                    self.assertEqual(self.evidence(), recorded)
        self.assertEqual(self.calls.read_text().splitlines(), [plan["digest"]])

    def test_handoff_binding_is_optional_for_old_operations_and_immutable_for_new_ones(self):
        plan = self.cli("prepare-provider-task", "codex", "--request", self.req)["data"]["digest"]
        pins = ["--expected-plan-digest", plan, "--expected-configuration-digest", self.profile["configuration_digest"]]
        handoff = ["--handoff-digest", "e" * 64]
        before = self.evidence()
        for extra in (handoff, pins[:2] + handoff, pins + ["--handoff-digest", "bad"]):
            refused = self.cli(*self.run_args, *extra, expected=3)["errors"][0]
            self.assertEqual(refused["effect_outcome"], "not_sent")
            self.assertEqual(self.evidence(), before)
            self.assertFalse(self.calls.exists())
        original = self.cli(*self.run_args, *pins, *handoff)["data"]
        for command in ("provider-operation", "run"):
            args = (command, *self.run_args[1:])
            saved = self.evidence()
            for flags in ([], pins, [*pins, "--handoff-digest", "d" * 64], handoff):
                with self.subTest(command=command, flags=flags):
                    refused = self.cli(*args, *flags, expected=4)["errors"][0]
                    self.assertEqual(refused["code"], "provider_handoff_mismatch")
                    self.assertEqual(refused["effect_outcome"], "uncertain")
                    self.assertEqual(self.evidence(), saved)
                    # Uncertainty is local to this caller. The next process
                    # can immediately recover the original bound operation.
                    self.assertEqual(self.cli("provider-operation", *args[1:], *pins, *handoff)["data"], original)
                    self.assertEqual(self.evidence(), saved)
            self.assertEqual(self.cli(*args, *pins, *handoff)["data"], original)
        self.assertEqual(self.calls.read_text().splitlines(), [plan])

    def bound_flags(self):
        plan = self.cli("prepare-provider-task", "codex", "--request", self.req)["data"]["digest"]
        return ["--expected-plan-digest", plan, "--expected-configuration-digest",
                self.profile["configuration_digest"], "--handoff-digest", "d" * 64]

    def test_read_original_manager_reservation_without_rewriting_the_event(self):
        flags = self.bound_flags()
        args = self.run_args[1:] + flags
        self.cli(*self.run_args, *flags, lose=True)
        before = self.evidence()
        original = self.lookup(*args)
        self.assertEqual(original["extensions"], {})
        result = self.lookup(*args, "--include-reservation")
        with closing(sqlite3.connect((self.root / "state/state.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            value, = db.execute("SELECT document FROM settings WHERE name=?",
                                ("configured-provider-operation:proposal-1",)).fetchone()
        record = loads(value)
        self.assertEqual(result, original | {"extensions": {"code-sensei:reservation-v1": record}})
        self.assertEqual(record["digest"], digest(record))
        self.assertEqual(record["run_id"], original["data"]["run_id"])
        self.assertEqual(record["handoff_digest"], flags[-1])
        self.assertEqual(record["plan_digest"], flags[1])
        self.assertEqual(record["configuration_digest"], flags[3])
        self.assertEqual(record["operation_key"], original["operation_key"])
        self.assertEqual(record["payload_digest"],
                         digest({"provider": "codex", "request": self.request, "output": None}))
        self.assertEqual(self.lookup(*args, "--include-reservation"), result)
        for control, code in ((args[:-1] + ["f" * 64], "provider_handoff_mismatch"),
                              (args[:-2], "provider_handoff_mismatch"),
                              (self.run_args[1:] + flags[-2:], "provider_handoff_mismatch"),
                              (args[:-5] + ["e" * 64] + args[-4:], "provider_approval_mismatch"),
                              (args[:-3] + ["c" * 64] + args[-2:], "provider_approval_mismatch")):
            with self.subTest(code=code):
                refused = self.lookup(*control, "--include-reservation", expected=4)
                self.assertFalse(refused["ok"])
                self.assertEqual(refused["errors"][0]["code"], code)
                self.assertEqual(refused["errors"][0]["effect_outcome"], "uncertain")
                self.assertEqual(refused["extensions"], {})
                self.assertEqual(refused["data"], {})
        self.assertEqual(self.lookup(*args, "--include-reservation"), result)
        self.assertEqual(self.evidence(), before)
        self.assertEqual(self.calls.read_text().splitlines(), [flags[1]])

    def test_reservation_extension_rejects_stale_digest_and_resealed_wrong_origin(self):
        flags = self.bound_flags()
        self.cli(*self.run_args, *flags)
        args = [*self.run_args[1:], *flags, "--include-reservation"]
        native = self.lookup(*args)
        record = native["extensions"]["code-sensei:reservation-v1"]
        name = "configured-provider-operation:proposal-1"
        with closing(sqlite3.connect(self.root / "state/state.sqlite3")) as db:
            def replace(value):
                db.execute("UPDATE settings SET document=? WHERE name=?", (canonical_bytes(value).decode(), name))
                db.commit()

            for field, value in (("deadline_ms", record["deadline_ms"] + 1),
                                 ("operation_key", "another"), ("payload_digest", "b" * 64)):
                with self.subTest(field=field):
                    changed = record | {field: value}
                    if field != "deadline_ms":
                        changed["digest"] = digest(changed)
                    replace(changed)
                    before = self.evidence()
                    conflict = field == "payload_digest"
                    refused = self.lookup(*args, expected=3 if conflict else 4)
                    error = refused["errors"][0]
                    self.assertEqual(error["code"], "operation_key_conflict" if conflict else "provider_history_conflict")
                    self.assertEqual(error["effect_outcome"], "not_sent" if conflict else "uncertain")
                    self.assertEqual(refused["data"], {})
                    self.assertEqual(refused["extensions"], {})
                    self.assertEqual(self.evidence(), before)
            replace(record)
        self.assertEqual(self.lookup(*args), native)
        self.assertEqual(self.calls.read_text().splitlines(), [flags[1]])

    def test_receipt_option_requires_a_json_lookup_and_does_not_reserve_a_missing_key(self):
        flags = self.bound_flags()
        before = self.evidence()
        args = self.run_args[1:] + flags + ["--include-reservation"]
        missing = self.lookup(*args, expected=4)
        self.assertEqual(missing["errors"][0]["code"], "provider_operation_unobserved")
        self.assertEqual(missing["extensions"], {})
        command = [sys.executable, "-m", "code_sensei", "--state-dir", self.root / "state"]
        rejected = subprocess.run([*command, "run", *args, "--json"], env=self.env, capture_output=True, timeout=20)
        self.assertEqual(rejected.returncode, 2)
        self.assertEqual(loads(rejected.stdout)["errors"][0]["code"], "invalid_cli")
        plain = subprocess.run([*command, "provider-operation", *args], env=self.env, capture_output=True, timeout=20)
        self.assertEqual(plain.returncode, 2)
        self.assertIn(b"--json", plain.stderr)
        self.assertEqual(self.evidence(), before)
        self.assertFalse(self.calls.exists())

    def test_unbound_key_never_exports_a_manager_reservation(self):
        flags = self.bound_flags()
        original = self.cli(*self.run_args)
        before = self.evidence()
        for extra in ([], flags):
            refused = self.lookup(*self.run_args[1:], *extra, "--include-reservation", expected=4)
            self.assertFalse(refused["ok"])
            self.assertEqual(refused["extensions"], {})
        self.assertEqual(self.lookup()["data"], original["data"])
        self.assertEqual(self.evidence(), before)
        self.assertEqual(self.calls.read_text().splitlines(), [flags[1]])

    def test_manager_reservation_is_visible_while_execution_is_unresolved(self):
        flags = self.bound_flags()
        crash = ("import os; from code_sensei import cli, local_provider_runtime as owner; "
                 "owner.run = lambda *a, **kw: os._exit(73); raise SystemExit(cli.main())")
        command = [sys.executable, "-c", crash, "--state-dir", self.root / "state", *self.run_args, *flags, "--json"]
        process = subprocess.run(command, env=self.env, capture_output=True, timeout=20)
        self.assertEqual(process.returncode, 73, process.stderr)
        before = self.evidence()
        original = self.lookup(*self.run_args[1:], *flags, expected=5)
        held = self.lookup(*self.run_args[1:], *flags, "--include-reservation", expected=5)
        self.assertEqual(held["data"], original["data"])
        record = held["extensions"]["code-sensei:reservation-v1"]
        self.assertEqual(record["run_id"], held["run_id"])
        self.assertEqual(record["handoff_digest"], flags[-1])
        self.assertEqual(held["data"]["native_state"], "unknown")
        self.assertEqual(self.evidence(), before)
        self.assertFalse(self.calls.exists())

    def test_invalid_stored_handoff_does_not_become_an_unbound_key(self):
        plan = self.cli("prepare-provider-task", "codex", "--request", self.req)["data"]["digest"]
        pins = ["--expected-plan-digest", plan, "--expected-configuration-digest",
                self.profile["configuration_digest"], "--handoff-digest", "a" * 64]
        self.cli(*self.run_args, *pins)
        with closing(sqlite3.connect(self.root / "state/state.sqlite3")) as db:
            name = "configured-provider-operation:proposal-1"
            original = loads(db.execute("SELECT document FROM settings WHERE name=?", (name,)).fetchone()[0])
            for malformed in (None, False, "short"):
                with self.subTest(value=malformed):
                    changed = original | {"handoff_digest": malformed}
                    changed["digest"] = digest(changed)
                    db.execute("UPDATE settings SET document=? WHERE name=?", (canonical_bytes(changed).decode(), name))
                    db.commit()
                    before = self.evidence()
                    for command in ("run", "provider-operation"):
                        result = self.cli(command, *self.run_args[1:], expected=4)
                        self.assertEqual(result["errors"][0]["code"], "provider_history_conflict")
                        self.assertEqual(result["errors"][0]["effect_outcome"], "uncertain")
                        self.assertEqual(self.evidence(), before)
        self.assertEqual(self.calls.read_text().splitlines(), [plan])

    def test_cannot_attach_a_new_handoff_to_an_older_key(self):
        original = self.cli(*self.run_args)["data"]
        pinned = ["--expected-plan-digest", original["request_digest"],
                  "--expected-configuration-digest", original["configuration_digest"],
                  "--handoff-digest", "d" * 64]
        original_evidence = self.evidence()
        for command in ("provider-operation", "run"):
            refusal = self.cli(command, *self.run_args[1:], *pinned, expected=4)["errors"][0]
            self.assertEqual(refusal["code"], "provider_handoff_mismatch")
            self.assertEqual(self.evidence(), original_evidence)
        self.assertEqual(self.lookup()["data"], original)
        self.assertEqual(self.calls.read_text().splitlines(), [original["request_digest"]])

    def test_lookup_matches_the_original_inputs_and_reopens_the_proposal(self):
        outcome = self.cli(*self.run_args)["data"]
        before = self.evidence()
        other = self.save("changed", self.request | {"task": "Another request."})
        output = self.root / "new-output"
        for provider, req, extra in (("codex", other, []), ("codex", self.req, ["--output", output]),
                                     ("antigravity", self.req, [])):
            with self.subTest(provider=provider, request=req.name, output=bool(extra)):
                result = self.lookup("--provider", provider, "--request", req, "--key", "proposal-1",
                                     *extra, expected=3)
                self.assertEqual(result["errors"][0]["code"], "operation_key_conflict")
                self.assertFalse(output.exists())
        self.assertEqual(self.lookup()["data"], outcome)
        proposal = Path(outcome["proposal_path"])
        proposal.chmod(0o600)
        proposal.write_bytes(b"changed")
        proposal.chmod(0o400)
        rejected = self.lookup(expected=5)
        self.assertEqual(rejected["errors"][0]["effect_outcome"], "uncertain")
        self.assertEqual(rejected["errors"][0]["code"], "artifact_file_invalid")
        self.assertFalse(rejected["ok"])
        self.assertEqual(self.evidence(), before)
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_interrupted_reservation_is_not_a_proposal_wait(self):
        # Terminate the child at the reserved-run boundary, before registration.
        crash = ("import os; from code_sensei import cli, local_provider_runtime as owner; "
                 "owner.run = lambda *a, **kw: os._exit(73); raise SystemExit(cli.main())")
        process = subprocess.run([sys.executable, "-c", crash, "--state-dir", self.root / "state",
                                  *self.run_args, "--json"], env=self.env, capture_output=True, timeout=20)
        self.assertEqual(process.returncode, 73, process.stderr)
        held = self.lookup(expected=5)["data"]
        self.assertEqual(held["state"], "blocked")
        self.assertEqual(held["native_state"], "unknown")
        self.assertIs(held["automatic_retry_allowed"], False)
        self.assertEqual(held["blockers"], [{"code": "provider_operation_unresolved", "effect_outcome": "uncertain"}])
        self.assertEqual(self.cli(*self.run_args, expected=5)["data"], held)
        self.assertFalse(self.calls.exists())

    def test_lost_proposal_response_then_frozen_readback(self):
        sample = loads(FROZEN.read_bytes())
        plan = self.cli("prepare-provider-task", "codex", "--request", self.req)["data"]
        self.assertFalse(self.calls.exists())
        self.cli(*self.run_args, lose=True)
        self.assertEqual(self.calls.read_text().splitlines(), [plan["digest"]])
        before = self.evidence()
        observed_key = self.lookup()
        self.assertEqual(self.lookup(), observed_key)
        self.assertEqual(self.evidence(), before)
        command = self.cli(*self.run_args)
        self.assertEqual(observed_key, command | {"command": "provider-operation"})
        self.assertEqual(command["operation_key"], sample["command_id"])
        run = command["data"]
        self.assertEqual(run["state"], "proposal_ready")
        self.assertEqual(run["request_digest"], plan["digest"])
        self.assertEqual(run["configuration_digest"], self.profile["configuration_digest"])
        self.assertEqual(run["controller_submissions"], 1)
        self.assertIs(run["automatic_retry_allowed"], False)
        self.assertIs(run["patch_applied"], False)
        self.assertIs(run["acceptance_allowed"], False)
        self.assertEqual(self.target.read_text(), BEFORE)
        proposal = Path(run["proposal_path"])
        self.assertEqual(sha(proposal.read_bytes()), sample["proposal_sha256"])
        self.assertEqual(run["proposal"]["patch_sha256"], sample["proposal_sha256"])
        self.assertEqual(self.check_sum(), -1)
        unapplied = self.observe(run, self.candidate(), expected=3)
        self.assertEqual(unapplied["errors"][0]["code"], "candidate_proposal_mismatch")

        # Only apply the independently pinned addition fixture, outside the CLI.
        self.git("apply", "--index", str(proposal))
        self.assertEqual(self.target.read_text(), AFTER)
        self.target.chmod(0o644)
        self.git("commit", "-m", "Apply inspected addition fixture")
        self.assertEqual(self.check_sum(), 5)
        candidate = self.candidate()
        self.assertEqual(candidate["diff_sha256"], sample["candidate"]["diff_sha256"])
        self.assertNotEqual(candidate["diff_sha256"], sample["proposal_sha256"])
        observed = self.observe(run, candidate)["data"]
        self.assertEqual(observed["run_id"], run["run_id"])
        self.assertEqual(observed["candidate"], candidate)
        self.assertEqual(observed["state"], "candidate_observed")
        self.assertIs(observed["independently_accepted"], False)
        self.assertEqual(observed["local_review"], {"status": "not_observed"})
        self.assertEqual(observed["native_app_approval"], "not_observed")
        implementation = observed["implementation"]
        self.assertEqual(implementation["native_event"]["sha256"], sha(canonical_bytes(run)))
        self.assertEqual(implementation["proposal_digest"], run["proposal"]["digest"])
        self.assertEqual(implementation["patch_sha256"], sample["proposal_sha256"])
        for name in ("run_id", "provider", "configuration_digest", "request_digest", "controller_submissions"):
            self.assertEqual(implementation[name], run[name])
        self.assertEqual(implementation["remote_usage"], "unknown")
        self.assertEqual(implementation["native_internal_retries"], "unknown")
        body = {k: v for k, v in observed.items() if k != "receipt"}
        self.assertEqual(observed["receipt"]["sha256"], sha(canonical_bytes(body)))

        # Reopening the same State from fresh processes must not start a second run.
        self.assertEqual(self.cli(*self.run_args), command)
        self.assertEqual(self.observe(run, candidate)["data"], observed)
        self.save("request", self.request | {"task": "A different task."})
        conflict = self.cli(*self.run_args, expected=3)
        self.assertEqual(conflict["errors"][0]["code"], "operation_key_conflict")

        # A different implementation can pass the same check. Neither its
        # recomputed Git identity nor the earlier snapshot can authorize it.
        self.target.write_text("def add(a, b):\n    return b + a\n")
        self.git("commit", "-am", "Different addition implementation")
        self.assertEqual(self.check_sum(), 5)
        for changed, code in ((candidate, "candidate_source_mismatch"), (self.candidate(), "candidate_proposal_mismatch")):
            with self.subTest(code=code):
                self.assertEqual(self.observe(run, changed, expected=3)["errors"][0]["code"], code)
        self.assertEqual(self.calls.read_text().splitlines(), [plan["digest"]])


class ProjectionTests(unittest.TestCase):
    def test_shared_example_binds_exact_proposed_projection_not_native_acceptance(self):
        raw = FROZEN.read_bytes()
        example = loads(raw)
        candidate = example["candidate"]
        task = {"role": "code", "native_capability": "propose_patch", "intent": "implement", "criterion": "sum",
                "publication": None, "source": {"repository": "/fixture/addition", "base_commit": candidate["base_commit"]},
                "write_paths": ["arithmetic.py"], "check_ids": ["unit-sum"]}
        checks = [{"id": "unit-sum", "candidate_sha256": digest(candidate), "exit_code": 0, "outcome": "passed"}]
        self.assertEqual(example["task_sha256"], digest(task))
        self.assertEqual(example["developer_checks_sha256"], digest(checks))
        self.assertEqual(example["state"], "candidate_observed")
        self.assertIs(example["independently_accepted"], False)
        self.assertIsNone(example["publication"])
        self.assertEqual(example["native_app_approval"], "not_observed")
        # Manager's proposed acceptance references the original bytes, including LF.
        self.assertEqual(sha(raw), "6020e63dd7a115152d46f7d39738274542d48cea7221ff77a43175edcdaffe77")
        self.assertNotEqual(sha(raw), digest(example))
