"""Exercise actual CLI/service entrypoints with an inert native transport."""
from __future__ import annotations

from contextlib import redirect_stdout
import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import test_local_provider_runtime as runtime
from code_sensei import autofix_oracle, autofix_verify, cli, local_provider_runtime
from code_sensei.autofix_contract import operation_key
from code_sensei.autofix_source import DIFF_ARGS
from code_sensei.errors import CodeSenseiError
from code_sensei.validation import canonical_bytes, digest, loads
from code_sensei.workspace import git

ORIGINAL = '{\n  "limit": 1,\n  "strict": true,\n  "other": "unchanged"\n}\n'
CORRECT = ORIGINAL.replace('"limit": 1', '"limit": 2')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


@unittest.skipUnless(os.name == "posix", "POSIX configured owner")
class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.base = runtime.ProviderOwnerTests()
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.service = self.base.service
        self.store = self.service._store
        self.repo = self.base.repo
        self.path = self.repo / "rules.json"
        self.path.write_text(ORIGINAL)
        self.base.git("add", "rules.json")
        self.base.git("commit", "-m", "Synthetic PR head")
        config = self.base.configure("codex")
        self.head = self.base.git("rev-parse", "HEAD")
        self.oracle = self.base.root / "private-oracle.json"
        self.rules = {"schema": "sensei.autofix-oracle/1", "kind": "json-fields", "checks": [
            {"path": "rules.json", "field": "limit", "before": 1, "expected": 2},
            {"path": "rules.json", "field": "strict", "before": True, "expected": True}]}
        self.request = {
            "schema": "sensei.autofix-request/1", "repository": "example/rules", "repository_id": 101,
            "pull_request": 42, "head_repository_id": 101, "head_ref": "feature/rules",
            "base_sha": self.base.base, "merge_base_sha": self.base.base, "head_sha": self.head,
            "tree_sha": self.base.git("rev-parse", "HEAD^{tree}"), "review_id": 83, "actor_id": 99,
            "result_sha256": "a" * 64, "finding_id": "b" * 64, "evidence_sha256": "c" * 64,
            "diff_sha256": sha(git(self.repo, *DIFF_ARGS, self.base.base, self.head, "--", binary=True)),
            "source_kind": "cli", "source_id": None, "source_sha256": "d" * 64,
            "policy_sha256": "e" * 64, "behavior": "Apply the approved limit.",
            "files": [{"path": "rules.json", "access": "write", "mode": "100644",
                       "blob_sha": self.base.git("rev-parse", "HEAD:rules.json")}],
            "provider": "codex", "model": "synthetic-model", "configuration_sha256": config["configuration_digest"],
            "effects": ["propose"], "expires_at": 4102444800,
        }
        self.pin()
        self.changes = {"rules.json": CORRECT}
        dispatch = patch.object(local_provider_runtime, "_process", side_effect=self.transport)
        self.dispatch = dispatch.start()
        self.addCleanup(dispatch.stop)

    def transport(self, config, prepared, invocation, **callbacks):
        result = self.base.process(config, prepared, invocation, **callbacks)
        Path(prepared["result_file"]).write_bytes(canonical_bytes(
            {"bundle_digest": prepared["bundle_digest"], "changes": self.changes}))
        return result

    def pin(self):
        raw = canonical_bytes(self.rules) + b"\n"
        self.oracle.write_bytes(raw)
        self.request["oracle_sha256"] = sha(raw)
        self.request["operation_key"] = operation_key(self.request)

    def command(self, action, *flags, error=None):
        path = self.base.root / "request.json"
        path.write_bytes(canonical_bytes(self.request))
        argv = ["--state-dir", str(self.store.root), "autofix", action, "--json",
                "--request", str(path), "--repository", str(self.repo), *flags]
        if action in {"baseline", "verify"}:
            argv.extend(["--oracle", str(self.oracle)])
        output = io.StringIO()
        with redirect_stdout(output):
            rc = cli.main(argv)
        envelope = loads(output.getvalue())
        if error is None:
            self.assertEqual(rc, 0, envelope)
            self.assertTrue(envelope["ok"])
            return envelope["data"]
        self.assertNotEqual(rc, 0, envelope)
        self.assertEqual(envelope["errors"][0]["code"], error, envelope)
        return envelope["errors"][0]

    def ready(self):
        before = self.command("baseline")
        self.assertEqual(before["status"], "reproduced")
        result = self.command("propose")
        self.assertEqual(result["state"], "proposal_ready", result)
        return before, result

    def key(self, phase):
        return self.intent_key(phase) + ":result"

    def intent_key(self, phase):
        return "autofix-verification:" + self.request["operation_key"] + ":" + phase

    def test_entrypoints_replay_private_evidence_without_calling_the_worker_or_check(self):
        original_index = (self.repo / ".git/index").read_bytes()
        with patch.object(autofix_oracle, "observe", wraps=autofix_oracle.observe) as count:
            before, proposal = self.ready()
            receipt = self.command("verify")
            self.assertEqual(receipt["status"], "verified")
            self.assertEqual(receipt["evidence"], "matched")
            self.assertEqual(receipt["head_sha"], self.head)
            self.assertEqual(receipt["baseline"], before["baseline"])
            self.assertIsNone(before["candidate"])
            self.assertIsNone(before["candidate_files"])
            self.assertIsNone(before["patch_sha256"])
            self.assertEqual(before["tree_sha"], self.request["tree_sha"])
            self.assertEqual(receipt["candidate"]["verdict"], "pass")
            self.assertEqual(receipt["candidate_files"], [
                {"path": "rules.json", "mode": "100644", "blob_sha": blob(CORRECT.encode())}])
            self.assertEqual(receipt["run_id"], proposal["run_id"])
            self.assertEqual(receipt["patch_sha256"], proposal["patch_sha256"])
            self.assertNotEqual(receipt["patch_sha256"], receipt["diff_sha256"])
            self.assertNotEqual(receipt["tree_sha"], before["tree_sha"])
            self.assertEqual(receipt["digest"], digest(receipt))
            self.assertFalse(receipt["independently_accepted"])
            self.assertIsNone(receipt["publication"])
            self.assertNotIn(str(self.base.root), json.dumps(receipt))
            self.assertNotIn("unchanged", json.dumps(receipt))
            self.assertEqual(before, self.command("baseline", "--read-only"))
            self.assertEqual(receipt, self.command("verify", "--read-only"))
            self.assertEqual(receipt, self.command("verify"))
            self.assertEqual(count.call_count, 2)
            self.assertEqual(self.dispatch.call_count, 1)
        self.assertEqual(self.path.read_text(), ORIGINAL)
        self.assertEqual((self.repo / ".git/index").read_bytes(), original_index)
        self.assertEqual(self.base.git("rev-parse", "HEAD"), self.head)
        self.assertEqual(self.base.git("status", "--porcelain=v1"), "")
        # Independent tree calculation includes the untouched file and its mode.
        reference = self.base.git("rev-parse", "HEAD:reference.txt")
        tree = (b"100644 reference.txt\0" + bytes.fromhex(reference) +
                b"100644 rules.json\0" + bytes.fromhex(blob(CORRECT.encode())))
        self.assertEqual(receipt["tree_sha"], hashlib.sha1(b"tree " + str(len(tree)).encode() + b"\0" + tree).hexdigest())

    def test_dispute_and_unrelated_failure_are_distinct(self):
        self.rules["checks"][0].update(before=0, expected=1)
        self.pin()
        disputed = self.command("baseline")
        self.assertEqual((disputed["status"], disputed["evidence"]), ("disputed", "matched"))
        self.assertEqual(disputed["baseline"]["verdict"], "pass")
        self.assertIsNone(disputed["candidate"])
        self.rules["checks"][0].update(before=1, expected=2)
        self.rules["checks"][1].update(before=1, expected=1)
        self.pin()
        unrelated = self.command("baseline")
        self.assertEqual((unrelated["status"], unrelated["evidence"]), ("inconclusive", "incomplete"))
        self.assertEqual(unrelated["baseline"]["reason"], "unrelated_failure")
        self.dispatch.assert_not_called()

    def test_racing_or_late_baseline_is_held(self):
        self.command("baseline", "--read-only", error="autofix_verification_missing")
        self.assertEqual(self.command("propose")["state"], "proposal_ready")
        self.command("baseline", error="autofix_late_baseline")
        self.command("verify", error="autofix_verification_missing")
        self.assertIsNone(self.store.setting(self.key("baseline")))

    def test_only_visible_check_passes(self):
        self.changes["rules.json"] = CORRECT.replace("true", "false")
        self.ready()
        result = self.command("verify")
        self.assertEqual((result["status"], result["evidence"]), ("failed", "matched"))
        self.assertEqual(result["candidate"]["reason"], "regression")

    def test_unrelated_edit_same_file_is_held(self):
        self.changes["rules.json"] = CORRECT.replace("unchanged", "also edited")
        self.ready()
        result = self.command("verify")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["candidate"]["reason"], "regression")

    def test_changed_check_and_unsafe_commands_never_run(self):
        self.command("baseline")
        self.oracle.write_bytes(self.oracle.read_bytes() + b" ")
        with self.assertRaises(CodeSenseiError):
            self.service.autofix_baseline(request=self.request, repository=self.repo, oracle=self.oracle)
        self.rules["kind"] = "isolated-python"
        self.rules["command"] = "not a command"
        self.pin()
        self.command("baseline", error="autofix_sandbox_unavailable")
        self.dispatch.assert_not_called()

    def test_interruption_after_claim_does_not_rerun(self):
        with patch.object(autofix_oracle, "observe", side_effect=KeyboardInterrupt) as count:
            with self.assertRaises(KeyboardInterrupt):
                self.service.autofix_baseline(request=self.request, repository=self.repo, oracle=self.oracle)
            error = self.command("baseline", error="autofix_verification_unresolved")
            self.assertEqual(error["effect_outcome"], "uncertain")
            key = self.intent_key("baseline")
            self.store.set_setting(key, self.store.setting(key) | {"phase": "candidate"})
            self.command("baseline", error="autofix_verification_mismatch")
            self.assertEqual(count.call_count, 1)
        self.dispatch.assert_not_called()

    def test_replay_requires_canonical_intent_even_when_python_values_compare_equal(self):
        with patch.object(autofix_oracle, "environment", return_value={"python": [3, 11, 1]}):
            self.command("baseline")
            key = self.intent_key("baseline")
            changed = self.store.setting(key)
            changed["environment"]["python"][-1] = True
            self.store.set_setting(key, changed)
            with patch.object(autofix_oracle, "observe") as observe:
                self.command("baseline", "--read-only", error="autofix_verification_mismatch")
                observe.assert_not_called()
        self.dispatch.assert_not_called()

    def test_intent_swaps_and_wrong_baseline_bindings_never_observe_again(self):
        before, _ = self.ready()
        self.command("verify")
        intents = {phase: self.store.setting(self.intent_key(phase)) for phase in ("baseline", "candidate")}
        with patch.object(autofix_oracle, "observe") as observe:
            for phase, changed in (
                ("baseline", intents["candidate"]),
                ("candidate", intents["baseline"]),
                ("baseline", intents["baseline"] | {"baseline_digest": before["digest"]}),
                ("candidate", intents["candidate"] | {"baseline_digest": None}),
            ):
                with self.subTest(phase=phase, changed_phase=changed["phase"]):
                    key = self.intent_key(phase)
                    self.store.set_setting(key, changed)
                    self.command("verify", "--read-only", error="autofix_verification_mismatch")
                    self.store.set_setting(key, intents[phase])
            observe.assert_not_called()
        self.assertEqual(self.dispatch.call_count, 1)

    def test_candidate_claim_requires_the_same_reproduced_baseline(self):
        before, _ = self.ready()
        phase = autofix_verify._phase

        def change_between_phases(check, **kwargs):
            if kwargs.get("candidate") is not None:
                # Preserve the positive status but change the verified observation.
                altered = copy.deepcopy(before)
                altered["baseline"]["observation_sha256"] = "f" * 64
                altered["digest"] = digest(altered)
                self.store.set_setting(self.key("baseline"), altered)
            return phase(check, **kwargs)

        with patch.object(autofix_verify, "_phase", side_effect=change_between_phases), \
                patch.object(autofix_oracle, "observe", wraps=autofix_oracle.observe) as observe:
            self.command("verify", error="autofix_verification_mismatch")
            observe.assert_not_called()
        self.assertIsNone(self.store.setting(self.intent_key("candidate")))
        self.assertEqual(self.dispatch.call_count, 1)

    def test_baseline_drift_during_candidate_observation_quarantines_the_claim(self):
        before, _ = self.ready()
        run = autofix_oracle.observe

        def changed(*args):
            observed = run(*args)
            self.store.set_setting(self.key("baseline"), before | {"status": "disputed"})
            return observed

        with patch.object(autofix_oracle, "observe", side_effect=changed) as observe:
            self.command("verify", error="autofix_verification_mismatch")
            self.assertIsNotNone(self.store.setting(self.intent_key("candidate")))
            self.assertIsNone(self.store.setting(self.key("candidate")))
            self.store.set_setting(self.key("baseline"), before)
            self.command("verify", error="autofix_verification_unresolved")
            self.assertEqual(observe.call_count, 1)
        self.assertEqual(self.dispatch.call_count, 1)

    def test_lost_baseline_proof_during_candidate_check_cannot_commit(self):
        before, _ = self.ready()
        run = autofix_oracle.observe

        def change_proof(*args):
            result = run(*args)
            (self.store.blob_root / before["baseline"]["observation_sha256"]).write_bytes(b"{}")
            return result

        with patch.object(autofix_oracle, "observe", side_effect=change_proof) as observe:
            self.command("verify", error="blob_integrity")
            self.assertIsNotNone(self.store.setting(self.intent_key("candidate")))
            self.assertIsNone(self.store.setting(self.key("candidate")))
            self.command("verify", "--read-only", error="blob_integrity")
            self.assertEqual(observe.call_count, 1)
        self.assertEqual(self.dispatch.call_count, 1)

    def test_linked_checkout_observations_recheck_root_format_head_and_tree(self):
        from code_sensei import autofix_source, autofix_tree

        linked = self.base.root / "linked checkout"
        self.base.git("worktree", "add", "--detach", str(linked), self.head)
        autofix_source.source(self.store, self.request, str(linked))
        root, objects, *_ = autofix_tree._source(linked, self.request)
        self.assertEqual((root, objects), (linked, self.repo / ".git/objects"))

        read = autofix_source.git
        expected = b"\n".join([bytes(linked), b"sha1", self.head.encode(), self.request["tree_sha"].encode(), b""])
        for result in (expected[:-1], expected + b"extra\n", expected.replace(b"sha1", b"sha256"),
                       expected.replace(bytes(linked), bytes(self.repo)), expected.replace(self.head.encode(), b"")):
            def changed(path, *args, **options):
                if "--show-object-format" in args:
                    return result
                return read(path, *args, **options)

            with self.subTest(result=result), patch.object(autofix_source, "git", changed), \
                    self.assertRaises(CodeSenseiError) as caught:
                autofix_source.source(self.store, self.request, str(linked))
            self.assertEqual(caught.exception.code, "autofix_source_mismatch")

        self.base.git("-C", str(linked), "checkout", "--detach", self.base.base)
        with self.assertRaises(CodeSenseiError) as stale:
            autofix_source.source(self.store, self.request, str(linked))
        self.assertEqual(stale.exception.code, "autofix_source_mismatch")
        with self.assertRaises(CodeSenseiError) as moved:
            autofix_tree._source(linked, self.request)
        self.assertEqual(moved.exception.code, "autofix_stale_head")
        self.dispatch.assert_not_called()

    def test_replacing_the_object_directory_before_apply_is_held(self):
        from code_sensei import autofix_tree
        self.ready()
        proposal, run = autofix_tree._proposal, autofix_tree._git
        commands = []

        def switch_objects(*args):
            result = proposal(*args)
            objects = self.repo / ".git" / "objects"
            original = objects.with_name("first-objects")
            objects.rename(original)
            shutil.copytree(original, objects)
            return result

        def track(cwd, *args, **options):
            commands.append(args[0])
            return run(cwd, *args, **options)

        with patch.object(autofix_tree, "_proposal", side_effect=switch_objects), \
                patch.object(autofix_tree, "_git", side_effect=track):
            self.command("verify", error="autofix_stale_head")
        self.assertNotIn("apply", commands)
        self.assertIsNone(self.store.setting(self.intent_key("candidate")))
        self.assertEqual(self.dispatch.call_count, 1)

    def test_swapped_receipt_and_forged_positive_fail_closed(self):
        self.ready()
        positive = self.command("verify")
        forged = copy.deepcopy(positive)
        forged["tree_sha"] = self.request["tree_sha"]
        forged["digest"] = digest(forged)
        self.store.set_setting(self.key("candidate"), forged)
        self.command("verify", "--read-only", error="autofix_verification_mismatch")
        self.store.set_setting(self.key("candidate"), positive)
        self.store.set_setting(self.key("baseline"), positive)
        self.command("verify", error="autofix_verification_mismatch")
        self.assertEqual(self.dispatch.call_count, 1)

    def test_candidate_interruption_and_missing_private_evidence_are_held(self):
        before, _ = self.ready()
        with patch.object(autofix_oracle, "observe", side_effect=KeyboardInterrupt) as count:
            with self.assertRaises(KeyboardInterrupt):
                self.service.autofix_verify(request=self.request, repository=self.repo, oracle=self.oracle)
            self.command("verify", error="autofix_verification_unresolved")
            self.assertEqual(count.call_count, 1)
        proof = self.store.blob_root / before["baseline"]["observation_sha256"]
        proof.write_bytes(b"{}")
        self.command("baseline", "--read-only", error="blob_integrity")
        self.assertEqual(self.dispatch.call_count, 1)

    def test_replay_rederives_receipt_from_registered_evidence(self):
        self.ready()
        verified = self.command("verify")
        original = loads(self.store.get_blob(verified["candidate"]["observation_sha256"]))
        with patch.object(autofix_oracle, "observe") as observe:
            for field, update in (("subject", {"phase": "baseline"}), ("subject", {"diff_sha256": None}),
                                  ("subject", {"diff_sha256": "f" * 64}), ("observation", {"scope": False})):
                with self.subTest(field=field):
                    proof = copy.deepcopy(original)
                    proof[field].update(update)
                    # Register the altered evidence under its own *valid* content
                    # address so only subject binding or reclassification can reject it.
                    blob = self.store.put_blob(canonical_bytes(proof), redaction_version="private-v1")
                    forged = copy.deepcopy(verified)
                    forged["candidate"]["observation_sha256"] = blob["sha256"]
                    forged["digest"] = digest(forged)
                    self.store.set_setting(self.key("candidate"), forged)
                    self.command("verify", "--read-only", error="autofix_verification_mismatch")
            observe.assert_not_called()
        self.assertEqual(self.dispatch.call_count, 1)

    def test_changed_oracle_during_check_cannot_yield_a_baseline(self):
        run = autofix_oracle.observe

        def changed(*args):
            observation = run(*args)
            self.oracle.write_bytes(self.oracle.read_bytes() + b" ")
            return observation

        with patch.object(autofix_oracle, "observe", side_effect=changed), self.assertRaises(CodeSenseiError):
            self.service.autofix_baseline(request=self.request, repository=self.repo, oracle=self.oracle)
        self.assertIsNone(self.store.setting(self.key("baseline")))
        self.pin()
        self.command("baseline", error="autofix_verification_unresolved")

    def test_expired_receipt_can_only_be_read(self):
        self.ready()
        receipt = self.command("verify")
        with patch("code_sensei.autofix_contract.time.time", return_value=4102444801):
            self.command("verify", error="autofix_expired")
            self.assertEqual(self.command("verify", "--read-only"), receipt)
        self.assertEqual(self.dispatch.call_count, 1)

    def test_extra_output_outside_scope_is_rejected_upstream(self):
        self.changes["extra.py"] = "never applied\n"
        self.command("baseline")
        self.assertNotEqual(self.command("propose")["state"], "proposal_ready")
        with self.assertRaises(CodeSenseiError):
            self.service.autofix_verify(request=self.request, repository=self.repo, oracle=self.oracle)
        self.assertFalse((self.repo / "extra.py").exists())
        self.assertIsNone(self.store.setting(self.key("candidate")))

    def test_stale_dirty_or_mode_changed_input_is_held(self):
        self.request["files"][0]["mode"] = "100755"
        self.pin()
        self.command("baseline", error="autofix_file_mode_changed")
        self.request["files"][0]["mode"] = "100644"
        self.request["files"][0]["blob_sha"] = "f" * 40
        self.pin()
        self.command("baseline", error="autofix_stale_blob")
        self.path.write_text(CORRECT)
        self.command("baseline", error="autofix_checkout_dirty")
        self.dispatch.assert_not_called()

    def test_installed_cli_private_fixture_round_trip(self):
        # Only this inert executable can run. Its complete input set is the
        # synthetic public snapshot and a behavior, never oracle or State.
        executable = Path(sys.executable).parent / "code-sensei"
        self.assertTrue(executable.is_file(), "Run the tests with the installed wheel")
        self.base.exe.write_text("#!" + sys.executable + " -I\n" + r'''
import json, os, pathlib, sys
root = pathlib.Path(__file__).parent
assert "GITHUB_TOKEN" not in os.environ
assert "ACTIONS_ID_TOKEN_REQUEST_TOKEN" not in os.environ
packet = json.loads(sys.stdin.buffer.read().splitlines()[-1])
assert list(packet["request"]["writable_outputs"]) == ["rules.json"]
assert packet["request"]["read_context"] == {}
with (root / "dispatch-count").open("a") as count:
    count.write("synthetic\n")
out = pathlib.Path(sys.argv[sys.argv.index("--output-last-message") + 1])
value = pathlib.Path("rules.json").read_text().replace('"limit": 1', '"limit": 2')
out.write_text(json.dumps({"bundle_digest": packet["bundle_digest"], "changes": {"rules.json": value}}))
out.chmod(0o600)
print(json.dumps({"type":"thread.started","thread_id":"fixture-session"}))
print(json.dumps({"type":"turn.completed","usage":{"input_tokens":7}}))
''')
        self.base.sha = sha(self.base.exe.read_bytes())
        self.request["configuration_sha256"] = self.base.configure()["configuration_digest"]
        self.pin()
        path = self.base.root / "request.json"
        path.write_bytes(canonical_bytes(self.request))
        selection = ["--json", "--repository", str(self.repo), "--request", str(path)]
        oracle = ["--oracle", str(self.oracle)]

        def command(action, *args):
            command = [str(executable), "--state-dir", str(self.store.root), "autofix", action, *selection, *args]
            env = {"PATH": os.defpath, "HOME": str(self.base.root), "GITHUB_TOKEN": "synthetic-only",
                   "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-only", "PYTHONNOUSERSITE": "1"}
            result = subprocess.run(command, cwd=self.base.root, env=env, capture_output=True, timeout=45)
            self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
            self.assertNotIn(b"synthetic-only", result.stdout + result.stderr)
            self.assertNotIn(str(self.base.root).encode(), result.stdout)
            return loads(result.stdout)["data"]

        before = command("baseline", *oracle)
        self.assertEqual(before["status"], "reproduced")
        proposal = command("propose")
        self.assertEqual(proposal["state"], "proposal_ready", proposal)
        receipt = command("verify", *oracle)
        self.assertEqual(receipt["status"], "verified")
        self.assertEqual(receipt["patch_sha256"], proposal["patch_sha256"])
        self.assertEqual(command("verify", *oracle, "--read-only"), receipt)
        self.assertEqual((self.base.root / "dispatch-count").read_text(), "synthetic\n")
        self.assertEqual(self.path.read_text(), ORIGINAL)


class FrozenProcedureTests(unittest.TestCase):
    def test_historical_qualified_pair_only_covers_the_exact_original(self):
        fixture = Path(__file__).parent / "fixtures" / "autofix-offline-controls.json"
        report = loads(fixture.read_bytes())
        self.assertEqual(sha(fixture.read_bytes()), autofix_oracle._HISTORICAL)
        original = report["subjects"]["original"]
        self.assertEqual(report["reference_scope"]["status"], "held")
        self.assertIsNone(report["live_subject"])
        with tempfile.TemporaryDirectory() as tmp:
            for row in original["findings"]:
                request = {key: report[key] for key in ("repository_id", "pull_request", "review_id")}
                request.update(repository="malsabbagh/review-sensei", head_sha=original["commit"],
                               tree_sha=original["tree"], finding_id=row["instance"],
                               oracle_sha256=autofix_oracle._HISTORICAL,
                               files=[{"path": "src/review_sensei/role_routing.py", "access": "write"}])
                oracle, _ = autofix_oracle.frozen_oracle(fixture.resolve(), request, tmp)
                subject = autofix_verify.Subject(original["tree"], {}, "fixture", "git")
                observation = autofix_oracle.observe(oracle, request, subject, None)
                actual = autofix_oracle.classify(oracle, request, observation, candidate=False)
                expected = ("failure", "expected_failure") if row["case"] == "RS-AE245B" else ("pass", "expected_behavior")
                self.assertEqual(actual, expected)
                request["operation_key"] = operation_key(request)
                proof = {"subject": {"environment": report["environment"]}, "observation": observation}
                receipt = autofix_verify._receipt(request, subject, None, proof, oracle)
                status = "reproduced" if row["case"] == "RS-AE245B" else "disputed"
                self.assertEqual(receipt["status"], status)
                if row["case"] == report["control"]["case"]:
                    self.assertEqual(receipt["status"], report["control"]["outcome"])
                    self.assertNotIn(receipt["status"], ("reproduced", "verified"))
                self.assertEqual(receipt["baseline"]["verdict"], actual[0])
                self.assertIsNone(receipt["candidate"])
                self.assertIsNone(receipt["publication"])
                self.assertFalse(receipt["independently_accepted"])
                unknown = autofix_oracle.observe(oracle, request, subject, object())
                self.assertEqual(autofix_oracle.classify(oracle, request, unknown, candidate=True),
                                 ("inconclusive", "unqualified_subject"))
                for change in ({"tree_sha": "c" * 40}, {"review_id": 1}, {"finding_id": "e" * 64},
                               {"files": [{"path": "src/review_sensei/configuration.py", "access": "write"}]}):
                    with self.assertRaises(CodeSenseiError):
                        autofix_oracle.frozen_oracle(fixture.resolve(), request | change, tmp)

    def test_control_rejects_a_substituted_subject_or_mutated_pinned_row(self):
        fixture = Path(__file__).parent / "fixtures" / "autofix-offline-controls.json"
        oracle = loads(fixture.read_bytes())
        original = oracle["subjects"]["original"]
        row = next(row for row in original["findings"] if row["case"] == "RS-D4B29F")
        request = {key: oracle[key] for key in ("repository_id", "pull_request", "review_id")}
        request.update(repository="malsabbagh/review-sensei", head_sha=original["commit"],
                       tree_sha=original["tree"], finding_id=row["instance"],
                       oracle_sha256=autofix_oracle._HISTORICAL,
                       files=[{"path": "src/review_sensei/role_routing.py", "access": "write"}])
        for other in (None, autofix_verify.Subject("f" * 40, {}, "fixture", "git")):
            with self.subTest(subject=other):
                with self.assertRaises(CodeSenseiError) as caught:
                    autofix_oracle.observe(oracle, request, other, None)
                self.assertEqual(caught.exception.code, "autofix_fixture_mismatch")
        for field, changed in (("reason", "different"), ("verdict", "defect"), ("case", "RS-AE245B")):
            edited = copy.deepcopy(oracle)
            item = next(item for item in edited["subjects"]["original"]["findings"]
                        if item["instance"] == request["finding_id"])
            item[field] = changed
            with self.subTest(field=field):
                with self.assertRaises(CodeSenseiError) as caught:
                    autofix_oracle.classify(edited, request, {"historical": item}, candidate=False)
                self.assertEqual(caught.exception.code, "autofix_fixture_mismatch")

    def test_non_object_json_cannot_reproduce_or_verify_a_finding(self):
        oracle = {"schema": "sensei.autofix-oracle/1", "kind": "json-fields", "checks": [
            {"path": "rules.json", "field": "limit", "before": 1, "expected": 2},
            {"path": "rules.json", "field": "strict", "before": True, "expected": True}]}
        for data in (b'null', b'1', b'true', b'"limit"', b'["limit"]'):
            subject = autofix_verify.Subject("0" * 40, {"rules.json": data}, "fixture", "git")
            for candidate in (False, True):
                with self.subTest(data=data, candidate=candidate):
                    observation = autofix_oracle.observe(oracle, {}, subject, subject if candidate else None)
                    self.assertEqual(observation, {"invalid_input": True})
                    self.assertEqual(autofix_oracle.classify(oracle, {}, observation, candidate=candidate),
                                     ("inconclusive", "invalid_input"))

    def test_oracle_schema_binds_distinct_failure_and_unchanged_regressions(self):
        for path in ("rules.json", "policy.json", "policies/repo.json", "ci/workflows/owner.json"):
            request = {"files": [{"path": path, "access": "write"}]}
            first = {"path": path, "field": "limit", "before": 1, "expected": 2}
            regression = first | {"field": "minimum", "before": 0, "expected": 0}
            oracle = {"schema": "sensei.autofix-oracle/1", "kind": "json-fields", "checks": [first, regression]}
            if path == "rules.json":
                autofix_oracle._validate_fields(oracle, request)
                for rows in ([first], [first, first], [first | {"before": 2}, regression],
                             [first, regression | {"expected": False}], [first | {"command": "forbidden"}, regression]):
                    with self.assertRaises(CodeSenseiError):
                        autofix_oracle._validate_fields(oracle | {"checks": rows}, request)
            else:
                with self.assertRaises(CodeSenseiError):
                    autofix_oracle._validate_fields(oracle, request)

    def test_exact_top_level_token_in_escaped_names_and_nested_data(self):
        data = b'{ "object":{"limit":1}, "li\\u006dit" : 1, "other":1 }\n'
        self.assertEqual(autofix_oracle._expected_bytes(data, "limit", 2, before=1),
                         data.replace(b" : 1", b" : 2"))

    def test_duplicate_decoded_keys_fail_in_both_orders_and_baseline_types_are_exact(self):
        for data in (b'{"li\\u006dit":1,"limit":2}', b'{"limit":1,"li\\u006dit":2}', b'{"limit":1,"limit":2}'):
            with self.subTest(data=data):
                with self.assertRaises(CodeSenseiError) as caught:
                    autofix_oracle._expected_bytes(data, "limit", 2, before=1)
                self.assertEqual(caught.exception.code, "duplicate_key")
        for value in (b"true", b'"1"', b"0"):
            with self.subTest(value=value):
                with self.assertRaises(CodeSenseiError) as caught:
                    autofix_oracle._expected_bytes(b'{"limit":' + value + b'}', "limit", 2, before=1)
                self.assertEqual(caught.exception.code, "autofix_observation_mismatch")

    def test_token_lookup_rejects_malformed_duplicate_and_non_object_documents(self):
        for data in (b'[{"limit":1}]', b'{"limit":1} []', b'{"limit":1,"li\\u006dit":2}',
                     b'{"limit":1 "later":2}', b'{"limit":1', b'{"limit":[1]}',
                     b'{"nested":[{"limit":1}]}', b'{"message":"{\\"limit\\":1}"}'):
            with self.subTest(data=data), self.assertRaises(CodeSenseiError):
                autofix_oracle._expected_bytes(data, "limit", 2, before=1)

    def test_token_lookup_ignores_quoted_and_nested_keys_before_and_after_the_target(self):
        data = (b' \n{ "quoted": "a } , \\"limit\\": 1 {", "first": [{"limit":1}],\r\n'
                b' "li\\u006dit"\t:  1, "last":{"limit":1}, "emoji":"\\ud83d\\ude80" }\r\n')
        self.assertEqual(autofix_oracle._expected_bytes(data, "limit", 2, before=1),
                         data.replace(b":  1,", b":  2,"))

    def test_scalar_oracle_refuses_a_second_write_before_generation(self):
        first = {"path": "rules.json", "field": "limit", "before": 1, "expected": 2}
        guard = {"path": "spare.json", "field": "minimum", "before": 0, "expected": 0}
        oracle = {"schema": "sensei.autofix-oracle/1", "kind": "json-fields", "checks": [first, guard]}
        request = {"files": [{"path": "rules.json", "access": "write"},
                             {"path": "spare.json", "access": "read"}]}
        autofix_oracle._validate_fields(oracle, request)
        request["files"][1]["access"] = "write"
        with self.assertRaises(CodeSenseiError) as error:
            autofix_oracle._validate_fields(oracle, request)
        self.assertEqual(error.exception.code, "autofix_invalid_oracle")
