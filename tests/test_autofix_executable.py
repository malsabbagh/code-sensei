"""Installed-wheel tests for sensei.autofix-oracle/2 contained checks and #122-#124 chaining."""
from __future__ import annotations

import base64
from contextlib import closing, redirect_stdout
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import test_autofix_host as host_mod
import test_autofix_publish as publish_mod
import test_local_provider_runtime as runtime
from code_sensei import autofix_oracle, autofix_verify, cli, local_provider_runtime
from code_sensei.autofix_contract import operation_key
from code_sensei.autofix_host import verified_evidence
from code_sensei.autofix_publish import publish
from code_sensei.autofix_publish_contract import (
    AUTH, AUTH_DOMAIN, EVIDENCE_DOMAIN, GRANT_DOMAIN, PROPOSAL_DOMAIN,
    authenticated, publication_key, seal,
)
from code_sensei.autofix_publish_control import Controller as PublishController
from code_sensei.autofix_publish_evidence import export_verified
from code_sensei.autofix_publish_github import GitHubBranch
from code_sensei.autofix_source import DIFF_ARGS
from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes, digest, loads
from code_sensei.workspace import git

PRICING_BUG = (
    "def apply_discount(amount, percent):\n"
    "    return round(amount + (amount * percent / 100.0), 2)\n"
)
PRICING_FIX = (
    "def apply_discount(amount, percent):\n"
    "    return round(amount - (amount * percent / 100.0), 2)\n"
)
PRICING_REGRESSION_BUG = (
    "def apply_discount(amount, percent):\n"
    "    if amount == 0:\n"
    "        return 1.0\n"
    "    return round(amount - (amount * percent / 100.0), 2)\n"
)
FORMATTING_BUG = (
    "def format_total(value):\n"
    "    return f'{value:.1f}'\n"
)
FORMATTING_FIX = (
    "def format_total(value):\n"
    "    return f'{value:.2f} USD'\n"
)
CHECK_DEFECT = (
    "import pathlib, sys\n"
    "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))\n"
    "from src.pricing import apply_discount\n"
    "from src.formatting import format_total\n"
    "total = apply_discount(100, 20)\n"
    "rendered = format_total(total)\n"
    "if rendered != '80.00 USD':\n"
    "    print(f'BUG: got {rendered}')\n"
    "    raise SystemExit(1)\n"
    "print(f'OK: {rendered}')\n"
)
CHECK_ZERO = (
    "import pathlib, sys\n"
    "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))\n"
    "from src.pricing import apply_discount\n"
    "assert apply_discount(0, 15) == 0.0\n"
    "print('zero-ok')\n"
)
CHECK_NONE = (
    "import os, pathlib, sys\n"
    "assert 'GITHUB_TOKEN' not in os.environ\n"
    "assert 'OPENAI_API_KEY' not in os.environ\n"
    "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))\n"
    "from src.pricing import apply_discount\n"
    "assert apply_discount(50, 0) == 50.0\n"
    "print('none-ok')\n"
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _RefAwareFakeAPI(publish_mod.FakeAPI):
    """FakeAPI respecting each request's head_ref without mutating shared helpers."""

    def __call__(self, method, path, body=None):
        if method == "GET" and "/pulls/" in path:
            return {
                "number": self.request["pull_request"], "state": "open", "merged": False, "user": {"id": 600},
                "head": {"repo": {"id": self.request["repository_id"]}, "ref": self.request["head_ref"], "sha": self.head},
                "base": {"repo": {"id": self.request["repository_id"]}, "ref": self.base_ref, "sha": self.request["base_sha"]},
            }
        if method == "GET" and "/branches/" in path:
            return {"name": self.request["head_ref"], "commit": {"sha": self.head}, "protected": self.protected}
        return super().__call__(method, path, body)


def _private_write(path: Path, value) -> None:
    path.write_bytes(value if type(value) is bytes else canonical_bytes(value))
    path.chmod(0o600)


def _setup_publish_owner(root: Path, request: dict, result: dict, proof: dict, postimages_bundle,
                         *, head_sha: str, tree_sha: str, changed_paths: list[str],
                         route: str = "hosted", receiver: dict | None = None,
                         api_before=None, api_after=None):
    state_dir = root / "pub-state"
    fence = root / "pub-fence"
    fence.mkdir(mode=0o700)
    store = Store(state_dir)
    control_dir = store.root / "autofix-publisher"
    control_dir.mkdir(mode=0o700)
    for name, key in vars(publish_mod.KEYS).items():
        _private_write(control_dir / (name + ".key"), key)
    fixture_body = loads(publish_mod.FIXTURE.read_bytes())["body"]
    frame = fixture_body | {"request": request, "result": result, "verification": proof}
    proposal_digest = digest(frame)
    proposal = seal(frame, publish_mod.KEYS.proposal, PROPOSAL_DOMAIN) | {"proposal_digest": proposal_digest}
    now = int(time.time())
    auth = {
        key: request[key] for key in (
            "repository", "repository_id", "pull_request", "head_ref",
            "policy_sha256", "actor_id", "source_kind", "source_id", "source_sha256",
        )
    }
    auth.update(
        schema=AUTH, operation_key=publication_key(proposal_digest), proposal_digest=proposal_digest,
        request_sha256=digest(request), verification_digest=proof["digest"],
        expected_head_sha=head_sha, tree_sha=tree_sha, changed_paths=sorted(changed_paths),
        confirmed_at=now - 5, expires_at=now + 1800, route=route, push=True,
    )
    if request["source_kind"] == "cli":
        auth["source_sha256"] = sha(b"fresh manual confirmation")
    else:
        auth["source_id"] = request["source_id"] + 1
        auth["source_sha256"] = sha(b"fresh manual confirmation")
    profile = {
        "schema": "sensei.autofix-publisher/1", "store_uuid": store.store_uuid,
        "enabled": True, "qualification": "synthetic", "route": route,
        "expires_at": now + 3000, "repository_id": request["repository_id"], "repository": request["repository"],
        "policy_sha256": request["policy_sha256"], "publisher_id": publish_mod.PUBLISHER,
        "committer_id": publish_mod.PUBLISHER if route == "local" else publish_mod.COMMITTER,
        "signature_required": route != "local",
        "signature_qualified": route != "local", "dco_required": False, "coauthor": None,
        "credential": None if route == "local" else {
            "kind": "fine-grained-pat", "actor_id": publish_mod.PUBLISHER,
            "repositories": [request["repository_id"]],
            "permissions": {"contents": "write", "metadata": "read", "pull_requests": "read"},
            "expires_at": now + 3000, "sha256": "c" * 64,
            "membership": "organization_member", "approved": True,
        },
        "receiver": receiver, "code_build_sha256": frame["code_build_sha256"],
        "review_build_sha256": frame["review_build_sha256"], "fence": str(fence),
        "approval_sha256": "b" * 64, "max_preflight_age_seconds": 60,
    }
    authorization = seal(auth, publish_mod.KEYS.authorization, AUTH_DOMAIN)
    grant = {
        "schema": "sensei.autofix-publish-grant/1", "previewed_at": now - 10,
        "checked_at": now - 2, "expires_at": now + 1000, "actor_login": "reviewer",
        "review_active": True, "source_unchanged": True, "permission_current": True,
        "publisher_eligible": True, "policy_current": True, "open": True, "protected": False,
        "base_ref": "main", "default_ref": "stable", "head_sha": head_sha,
        "base_sha": request["base_sha"], "head_repository_id": request["head_repository_id"],
        "signoff": None, "coauthor_id": None,
        "authorization_sha256": digest(authorization), "profile_sha256": digest(profile),
    }
    _private_write(control_dir / "profile.json", profile)
    _private_write(control_dir / (digest(authorization) + ".grant"), seal(grant, publish_mod.KEYS.grant, GRANT_DOMAIN))
    _private_write(control_dir / (proposal_digest + ".postimages"), postimages_bundle)
    owner = PublishController(store)
    api = None
    if route == "hosted":
        api = _RefAwareFakeAPI(request, tree_sha)
        api.before = api_before
        api.after = api_after
        owner.branch = lambda selected, prof: GitHubBranch(api)
    return store, owner, api, authorization, proposal


@unittest.skipUnless(os.name == "posix", "POSIX configured owner")
class ContainedChecksTests(unittest.TestCase):
    def setUp(self):
        self.base = runtime.ProviderOwnerTests()
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.service = self.base.service
        self.store = self.service._store
        self.repo = self.base.repo
        self._write_files({
            "src/pricing.py": PRICING_BUG,
            "src/formatting.py": FORMATTING_BUG,
            "checks/check_defect.py": CHECK_DEFECT,
            "checks/check_zero.py": CHECK_ZERO,
            "checks/check_none.py": CHECK_NONE,
        })
        self.base.git("add", "src/pricing.py", "src/formatting.py",
                      "checks/check_defect.py", "checks/check_zero.py", "checks/check_none.py")
        self.base.git("commit", "-m", "Synthetic Python PR head")
        config = self.base.configure("codex")
        self.head = self.base.git("rev-parse", "HEAD")
        self.oracle = self.base.root / "private-oracle-v2.json"
        self.rules = {
            "schema": "sensei.autofix-oracle/2",
            "kind": "contained-checks",
            "checks": [
                {
                    "id": "defect-discount-and-format",
                    "argv": ["python3", "-I", "checks/check_defect.py"],
                    "before_exit_code": 1,
                    "expected_exit_code": 0,
                    "timeout_seconds": 15,
                    "max_output_bytes": 65536,
                    "before_stdout_substring": "BUG: got 120.0",
                    "expected_stdout_substring": "OK: 80.00 USD",
                },
                {
                    "id": "regression-zero",
                    "argv": ["python3", "-I", "checks/check_zero.py"],
                    "before_exit_code": 0,
                    "expected_exit_code": 0,
                    "timeout_seconds": 15,
                    "max_output_bytes": 65536,
                    "expected_stdout_substring": "zero-ok",
                },
                {
                    "id": "regression-none",
                    "argv": ["python3", "-I", "checks/check_none.py"],
                    "before_exit_code": 0,
                    "expected_exit_code": 0,
                    "timeout_seconds": 15,
                    "max_output_bytes": 65536,
                    "expected_stdout_substring": "none-ok",
                },
            ],
        }
        self.request = {
            "schema": "sensei.autofix-request/1", "repository": "example/pricing", "repository_id": 101,
            "pull_request": 42, "head_repository_id": 101, "head_ref": "feature/pricing",
            "base_sha": self.base.base, "merge_base_sha": self.base.base, "head_sha": self.head,
            "tree_sha": self.base.git("rev-parse", "HEAD^{tree}"), "review_id": 83, "actor_id": 99,
            "result_sha256": "a" * 64, "finding_id": "b" * 64, "evidence_sha256": "c" * 64,
            "diff_sha256": sha(git(self.repo, *DIFF_ARGS, self.base.base, self.head, "--", binary=True)),
            "source_kind": "cli", "source_id": None, "source_sha256": "d" * 64,
            "policy_sha256": "e" * 64, "behavior": "Subtract discount percentage and format as USD with 2 decimals.",
            "files": self._manifest([
                ("checks/check_defect.py", "read"),
                ("checks/check_none.py", "read"),
                ("checks/check_zero.py", "read"),
                ("src/formatting.py", "write"),
                ("src/pricing.py", "write"),
            ]),
            "provider": "codex", "model": "synthetic-model", "configuration_sha256": config["configuration_digest"],
            "effects": ["propose"], "expires_at": 4102444800,
        }
        self.pin()
        self.changes = {
            "src/pricing.py": PRICING_FIX,
            "src/formatting.py": FORMATTING_FIX,
        }
        dispatch = patch.object(local_provider_runtime, "_process", side_effect=self.transport)
        self.dispatch = dispatch.start()
        self.addCleanup(dispatch.stop)

    def _write_files(self, mapping: dict[str, str]) -> None:
        for rel, content in mapping.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)

    def _manifest(self, rows: list[tuple[str, str]]) -> list[dict]:
        result = []
        for rel, access in sorted(rows, key=lambda r: r[0]):
            result.append({
                "path": rel,
                "access": access,
                "mode": "100644",
                "blob_sha": self.base.git("rev-parse", f"HEAD:{rel}"),
            })
        return result

    def transport(self, config, prepared, invocation, **callbacks):
        result = self.base.process(config, prepared, invocation, **callbacks)
        Path(prepared["result_file"]).write_bytes(canonical_bytes(
            {"bundle_digest": prepared["bundle_digest"], "changes": self.changes}))
        return result

    def pin(self) -> None:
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

    def key(self, phase: str) -> str:
        return "autofix-verification:" + self.request["operation_key"] + ":" + phase + ":result"

    def test_multifile_python_repair_verifies_and_replays_zero_checks(self):
        created_workdirs = []
        real_make = autofix_oracle._make_workdir

        def track_workdir(exclude_roots):
            workdir = real_make(exclude_roots)
            self.assertEqual(workdir.stat().st_mode & 0o777, 0o700)
            self.assertFalse(workdir.resolve().is_relative_to(self.store.root.resolve()))
            self.assertFalse(workdir.resolve().is_relative_to(self.repo.resolve()))
            created_workdirs.append(workdir)
            return workdir

        env_secrets = {"GITHUB_TOKEN": "ghp_secret_canary_value", "OPENAI_API_KEY": "sk-secret-canary"}
        with patch.dict(os.environ, env_secrets), \
                patch.object(autofix_oracle, "_make_workdir", side_effect=track_workdir), \
                patch.object(autofix_oracle, "run_bounded", wraps=autofix_oracle.run_bounded) as run_spy:
            before = self.command("baseline")
            self.assertEqual((before["status"], before["evidence"]), ("reproduced", "matched"))
            self.assertIsNone(before["publication"])
            self.assertFalse(before["independently_accepted"])
            self.assertEqual(run_spy.call_count, 3)

            proof_before = loads(self.store.get_blob(before["baseline"]["observation_sha256"]))
            env_info = proof_before["subject"]["environment"]
            self.assertEqual(env_info["format"], "autofix-contained-checks/2")
            self.assertEqual(env_info["oracle_schema"], "sensei.autofix-oracle/2")
            self.assertEqual(env_info["oracle_kind"], "contained-checks")
            self.assertIn("process.py", env_info["files"])
            obs_checks = proof_before["observation"]["checks"]
            self.assertEqual(len(obs_checks), 3)
            for row in obs_checks:
                self.assertEqual(set(row), {
                    "id", "exit_code", "timed_out", "output_limited",
                    "stdout_sha256", "stderr_sha256", "before_matched", "expected_matched",
                })
            self.assertTrue(obs_checks[0]["before_matched"])
            self.assertFalse(obs_checks[0]["expected_matched"])
            self.assertEqual(obs_checks[0]["exit_code"], 1)
            self.assertTrue(obs_checks[1]["expected_matched"])
            self.assertTrue(obs_checks[2]["expected_matched"])

            proposal = self.command("propose")
            self.assertEqual(proposal["state"], "proposal_ready", proposal)
            self.assertEqual(self.dispatch.call_count, 1)

            receipt = self.command("verify")
            self.assertEqual((receipt["status"], receipt["evidence"]), ("verified", "matched"))
            self.assertEqual(receipt["candidate"]["verdict"], "pass")
            self.assertEqual(receipt["candidate"]["reason"], "expected_behavior")
            self.assertIsNone(receipt["publication"])
            self.assertFalse(receipt["independently_accepted"])
            self.assertEqual([f["path"] for f in receipt["candidate_files"]],
                             ["src/formatting.py", "src/pricing.py"])
            self.assertEqual(run_spy.call_count, 6)

            # Replays execute 0 extra checks and 0 extra provider dispatches.
            self.assertEqual(self.command("baseline", "--read-only"), before)
            self.assertEqual(self.command("verify", "--read-only"), receipt)
            self.assertEqual(self.command("verify"), receipt)
            self.assertEqual(run_spy.call_count, 6)
            self.assertEqual(self.dispatch.call_count, 1)

        # Both contained workdirs were deleted in finally blocks.
        self.assertEqual(len(created_workdirs), 2)
        for workdir in created_workdirs:
            self.assertFalse(workdir.exists())

        # Original repo files remain untouched.
        self.assertEqual((self.repo / "src/pricing.py").read_text(), PRICING_BUG)
        self.assertEqual((self.repo / "src/formatting.py").read_text(), FORMATTING_BUG)

        # oracle/1 environment format stays untouched (no process.py, no v2 discriminators).
        v1_env = autofix_oracle.environment({"schema": "sensei.autofix-oracle/1", "kind": "json-fields"}, "git version 2")
        self.assertEqual(v1_env["format"], "autofix-data-only/1")
        self.assertNotIn("process.py", v1_env["files"])
        self.assertNotIn("oracle_schema", v1_env)
        self.assertNotIn("oracle_kind", v1_env)

    def test_already_passing_baseline_is_disputed(self):
        self._write_files({"src/pricing.py": PRICING_FIX, "src/formatting.py": FORMATTING_FIX})
        self.base.git("commit", "-am", "Already fixed")
        self.head = self.base.git("rev-parse", "HEAD")
        self.request.update(
            head_sha=self.head,
            tree_sha=self.base.git("rev-parse", "HEAD^{tree}"),
            diff_sha256=sha(git(self.repo, *DIFF_ARGS, self.base.base, self.head, "--", binary=True)),
            files=self._manifest([
                ("checks/check_defect.py", "read"),
                ("checks/check_none.py", "read"),
                ("checks/check_zero.py", "read"),
                ("src/formatting.py", "write"),
                ("src/pricing.py", "write"),
            ]),
        )
        self.pin()
        disputed = self.command("baseline")
        self.assertEqual((disputed["status"], disputed["evidence"]), ("disputed", "matched"))
        self.assertEqual(disputed["baseline"]["verdict"], "pass")
        self.assertIsNone(disputed["candidate"])
        self.dispatch.assert_not_called()

    def test_baseline_regression_failure_is_inconclusive_unrelated_failure(self):
        self._write_files({"src/pricing.py": PRICING_REGRESSION_BUG})
        self.base.git("commit", "-am", "Broken regression")
        self.head = self.base.git("rev-parse", "HEAD")
        self.request.update(
            head_sha=self.head,
            tree_sha=self.base.git("rev-parse", "HEAD^{tree}"),
            diff_sha256=sha(git(self.repo, *DIFF_ARGS, self.base.base, self.head, "--", binary=True)),
            files=self._manifest([
                ("checks/check_defect.py", "read"),
                ("checks/check_none.py", "read"),
                ("checks/check_zero.py", "read"),
                ("src/formatting.py", "write"),
                ("src/pricing.py", "write"),
            ]),
        )
        self.pin()
        result = self.command("baseline")
        self.assertEqual((result["status"], result["evidence"]), ("inconclusive", "incomplete"))
        self.assertEqual(result["baseline"]["reason"], "unrelated_failure")
        self.dispatch.assert_not_called()

    def test_candidate_regression_and_unfixed_defect_fail(self):
        self.changes = {
            "src/pricing.py": PRICING_REGRESSION_BUG,
            "src/formatting.py": FORMATTING_FIX,
        }
        before = self.command("baseline")
        self.assertEqual(before["status"], "reproduced")
        self.assertEqual(self.command("propose")["state"], "proposal_ready")
        failed = self.command("verify")
        self.assertEqual((failed["status"], failed["evidence"]), ("failed", "matched"))
        self.assertEqual(failed["candidate"]["reason"], "regression")

    def test_unauthorized_file_is_rejected_upstream(self):
        self.changes["extra.py"] = "unauthorized = True\n"
        self.command("baseline")
        self.assertNotEqual(self.command("propose")["state"], "proposal_ready")
        with self.assertRaises(CodeSenseiError):
            self.service.autofix_verify(request=self.request, repository=self.repo, oracle=self.oracle)
        self.assertFalse((self.repo / "extra.py").exists())
        self.assertIsNone(self.store.setting(self.key("candidate")))

    def test_swapped_and_forged_receipts_and_observations_fail_closed(self):
        self.command("baseline")
        self.command("propose")
        verified = self.command("verify")
        forged = copy.deepcopy(verified)
        forged["tree_sha"] = self.request["tree_sha"]
        forged["digest"] = digest(forged)
        self.store.set_setting(self.key("candidate"), forged)
        self.command("verify", "--read-only", error="autofix_verification_mismatch")
        self.store.set_setting(self.key("candidate"), verified)

        # Forged observation claiming expected_matched=True with exit_code=1 must be rejected.
        original_proof = loads(self.store.get_blob(verified["candidate"]["observation_sha256"]))
        tampered = copy.deepcopy(original_proof)
        tampered["observation"]["checks"][0]["exit_code"] = 1
        blob = self.store.put_blob(canonical_bytes(tampered), redaction_version="private-v1")
        forged_obs = copy.deepcopy(verified)
        forged_obs["candidate"]["observation_sha256"] = blob["sha256"]
        forged_obs["digest"] = digest(forged_obs)
        self.store.set_setting(self.key("candidate"), forged_obs)
        self.command("verify", "--read-only", error="autofix_observation_mismatch")

    def test_unsafe_oracle_inputs_and_unknown_kind_are_rejected(self):
        bad_kind = copy.deepcopy(self.rules)
        bad_kind["kind"] = "isolated-python"
        self.rules = bad_kind
        self.pin()
        self.command("baseline", error="autofix_sandbox_unavailable")

        base_oracle = {
            "schema": "sensei.autofix-oracle/2",
            "kind": "contained-checks",
            "checks": [
                {
                    "id": "defect",
                    "argv": ["python3", "-I", "checks/check_defect.py"],
                    "before_exit_code": 1,
                    "expected_exit_code": 0,
                    "timeout_seconds": 10,
                    "max_output_bytes": 4096,
                },
                {
                    "id": "reg",
                    "argv": ["python3", "-I", "checks/check_zero.py"],
                    "before_exit_code": 0,
                    "expected_exit_code": 0,
                    "timeout_seconds": 10,
                    "max_output_bytes": 4096,
                },
            ],
        }
        bad_argvs = [
            ["sh", "-c", "true"],
            ["bash", "-I", "checks/check_defect.py"],
            ["/usr/bin/python3", "-I", "checks/check_defect.py"],
            ["python3", "checks/check_defect.py"],
            ["python3", "-I", "checks/check_defect.py;id"],
            ["python3", "-I", "checks/check_defect.py", "$(id)"],
            ["python3", "-I", "checks/check_defect.py", "|cat"],
            ["python3", "-I", "/etc/passwd"],
            ["python3", "-I", "../escape.py"],
            ["python3", "-I", "src/policy.py"],
            ["python3", "-I", "missing.py"],
            ["python3", "-I", "checks/check_defect.py", "unlisted.py"],
            ["python3", "-I", "checks/check_defect.py", "../escape.py"],
            ["python3", "-I", "checks/check_defect.py", "src/policy.py"],
            ["python3", "-I", "checks/check_defect.py", "--option=value"],
            ["python3", "-I", "checks/check_defect.py", "-X=dev"],
        ]
        for argv in bad_argvs:
            candidate = copy.deepcopy(base_oracle)
            candidate["checks"][0]["argv"] = argv
            self.rules = candidate
            self.pin()
            with self.subTest(argv=argv):
                self.command("baseline", error="autofix_invalid_oracle")

        # Symlink in repository referenced by argv must be rejected.
        link_path = self.repo / "checks" / "link_check.py"
        link_path.symlink_to(self.repo / "checks" / "check_defect.py")
        self.addCleanup(lambda: link_path.unlink(missing_ok=True))
        symlink_req = copy.deepcopy(self.request)
        symlink_req["files"] = sorted(
            symlink_req["files"] + [{"path": "checks/link_check.py", "access": "read",
                                     "mode": "100644", "blob_sha": "1" * 40}],
            key=lambda x: x["path"],
        )
        symlink_oracle = copy.deepcopy(base_oracle)
        symlink_oracle["checks"][0]["argv"] = ["python3", "-I", "checks/link_check.py"]
        raw = canonical_bytes(symlink_oracle) + b"\n"
        self.oracle.write_bytes(raw)
        symlink_req["oracle_sha256"] = sha(raw)
        with self.assertRaises(CodeSenseiError) as caught:
            autofix_oracle.frozen_oracle(self.oracle, symlink_req, self.repo)
        self.assertEqual(caught.exception.code, "autofix_invalid_oracle")

        # Protected path in request["files"] rejected by _validate_contained.
        protected_req = copy.deepcopy(self.request)
        protected_req["files"] = [{"path": "src/policy.py", "access": "write",
                                   "mode": "100644", "blob_sha": "1" * 40}]
        with self.assertRaises(CodeSenseiError) as caught:
            autofix_oracle._validate_contained(base_oracle, protected_req, self.repo)
        self.assertEqual(caught.exception.code, "autofix_invalid_oracle")

        # Missing mode in request["files"] must raise structured autofix_invalid_oracle (not KeyError).
        missing_mode_req = copy.deepcopy(self.request)
        missing_mode_req["files"] = [{k: v for k, v in item.items() if k != "mode"}
                                     for item in missing_mode_req["files"]]
        with self.assertRaises(CodeSenseiError) as caught:
            autofix_oracle._validate_contained(base_oracle, missing_mode_req, self.repo)
        self.assertEqual(caught.exception.code, "autofix_invalid_oracle")

        self.dispatch.assert_not_called()

    def test_scope_violations_read_only_tampering_and_outside_all_regression(self):
        from code_sensei.autofix_tree import Subject

        original_files = {item["path"]: (self.repo / item["path"]).read_bytes()
                          for item in self.request["files"]}
        original = Subject(self.request["tree_sha"], original_files, "repo-id", "git version 2")

        # 1. Extra out-of-scope candidate file returns scope=False and classifies as failed/regression.
        extra_files = original_files | {
            "src/pricing.py": PRICING_FIX.encode(),
            "src/formatting.py": FORMATTING_FIX.encode(),
            "extra_undeclared.py": b"x = 1\n",
        }
        extra_cand = Subject("2" * 40, extra_files, "repo-id", "git version 2", run_id="run-1")
        obs_extra = autofix_oracle.observe(
            self.rules, self.request, original, extra_cand,
            exclude_roots=(self.store.root, self.repo),
        )
        self.assertFalse(obs_extra["scope"])
        self.assertEqual(
            autofix_oracle.classify(self.rules, self.request, obs_extra, candidate=True),
            ("failure", "regression"),
        )

        # 2. Candidate modifying a read-access path returns failed/regression and never executes tampered check.
        tampered_read_files = original_files | {
            "src/pricing.py": PRICING_FIX.encode(),
            "src/formatting.py": FORMATTING_FIX.encode(),
            "checks/check_zero.py": b"print('TAMPERED')\n",
        }
        tampered_cand = Subject("3" * 40, tampered_read_files, "repo-id", "git version 2", run_id="run-2")
        obs_read = autofix_oracle.observe(
            self.rules, self.request, original, tampered_cand,
            exclude_roots=(self.store.root, self.repo),
        )
        self.assertFalse(obs_read["scope"])
        self.assertEqual(
            autofix_oracle.classify(self.rules, self.request, obs_read, candidate=True),
            ("failure", "regression"),
        )
        # Verify the check stdout digest matched the original untouched check_zero.py output.
        zero_row = next(r for r in obs_read["checks"] if r["id"] == "regression-zero")
        self.assertEqual(zero_row["stdout_sha256"], sha(b"zero-ok\n"))

        # 3. _classify_contained rejects candidate with scope=False even when all checks pass.
        self.assertEqual(
            autofix_oracle.classify(
                self.rules, self.request,
                {"checks": obs_read["checks"], "scope": False},
                candidate=True,
            ),
            ("failure", "regression"),
        )

        # 4. Post-materialization tamper of a read-access file in workdir is refused before execution.
        real_materialize = autofix_oracle._materialize_workdir

        def corrupt_read_file(workdir, req, files_map):
            real_materialize(workdir, req, files_map)
            (workdir / "checks" / "check_zero.py").write_bytes(b"print('CORRUPTED')\n")

        with patch.object(autofix_oracle, "_materialize_workdir", side_effect=corrupt_read_file), \
                patch.object(autofix_oracle, "run_bounded") as spy_run, \
                self.assertRaises(CodeSenseiError) as caught:
            autofix_oracle.observe(
                self.rules, self.request, original, None,
                exclude_roots=(self.store.root, self.repo),
            )
        self.assertEqual(caught.exception.code, "autofix_observation_mismatch")
        spy_run.assert_not_called()

        # 5. _outside_all allows sibling tempdirs when repo sits under /tmp (no ancestor false positive).
        tmp_base = Path(tempfile.gettempdir()).resolve()
        self.assertTrue(autofix_oracle._outside_all(tmp_base / "code-autofix-check-abc", [tmp_base / "some-repo"]))
        self.assertTrue(autofix_oracle._outside_all(tmp_base, [tmp_base / "some-repo"]))
        self.assertFalse(autofix_oracle._outside_all(tmp_base / "some-repo" / "nested", [tmp_base / "some-repo"]))
        self.assertFalse(autofix_oracle._outside_all(tmp_base / "code-autofix-check-abc", [tmp_base]))

        self.dispatch.assert_not_called()

    def test_chained_installed_wheel_122_oracle2_to_123_to_124_publisher(self):
        # --- Stage 1: #122 oracle/2 multi-file Python repair via installed wheel CLI ---
        executable = Path(sys.executable).parent / "code-sensei"
        self.assertTrue(executable.is_file(), "Run the tests with the installed wheel")
        self.base.exe.write_text("#!" + sys.executable + " -I\n" + r'''
import json, os, pathlib, sys
root = pathlib.Path(__file__).parent
assert "GITHUB_TOKEN" not in os.environ
assert "ACTIONS_ID_TOKEN_REQUEST_TOKEN" not in os.environ
packet = json.loads(sys.stdin.buffer.read().splitlines()[-1])
with (root / "exec-dispatch-count").open("a") as count:
    count.write("one\n")
pricing = pathlib.Path("src/pricing.py").read_text().replace("amount + (", "amount - (")
formatting = pathlib.Path("src/formatting.py").read_text().replace("{value:.1f}", "{value:.2f} USD")
out = pathlib.Path(sys.argv[sys.argv.index("--output-last-message") + 1])
out.write_text(json.dumps({
    "bundle_digest": packet["bundle_digest"],
    "changes": {"src/pricing.py": pricing, "src/formatting.py": formatting},
}))
out.chmod(0o600)
print(json.dumps({"type": "thread.started", "thread_id": "exec-e2e"}))
print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 11, "output_tokens": 7}}))
''')
        self.base.sha = sha(self.base.exe.read_bytes())
        self.request["configuration_sha256"] = self.base.configure()["configuration_digest"]
        self.pin()
        req_path = self.base.root / "request.json"
        req_path.write_bytes(canonical_bytes(self.request))

        def run_cli(action, *extra):
            cmd = [str(executable), "--state-dir", str(self.store.root), "autofix", action,
                   "--json", "--repository", str(self.repo), "--request", str(req_path), *extra]
            env = {"PATH": os.defpath, "HOME": str(self.base.root), "PYTHONNOUSERSITE": "1",
                   "GITHUB_TOKEN": "synthetic-canary"}
            proc = subprocess.run(cmd, cwd=self.base.root, env=env, capture_output=True, timeout=60)
            self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            self.assertNotIn(b"synthetic-canary", proc.stdout + proc.stderr)
            return loads(proc.stdout)["data"]

        before = run_cli("baseline", "--oracle", str(self.oracle))
        self.assertEqual(before["status"], "reproduced")
        proposal_result = run_cli("propose")
        self.assertEqual(proposal_result["state"], "proposal_ready")
        verified = run_cli("verify", "--oracle", str(self.oracle))
        self.assertEqual(verified["status"], "verified")
        self.assertIsNone(verified["publication"])
        self.assertFalse(verified["independently_accepted"])
        self.assertEqual(run_cli("verify", "--oracle", str(self.oracle), "--read-only"), verified)
        self.assertEqual((self.base.root / "exec-dispatch-count").read_text(), "one\n")

        # Export authenticated postimages directly from the oracle/2 verified State.
        fixture_body = loads(publish_mod.FIXTURE.read_bytes())["body"]
        frame_122 = fixture_body | {"request": self.request, "result": proposal_result, "verification": verified}
        postimages_122 = export_verified(
            self.store, frame_122, repository=self.repo, oracle=self.oracle,
            evidence_key=publish_mod.KEYS.evidence,
        )
        postimages_122_body = authenticated(postimages_122, publish_mod.KEYS.evidence, EVIDENCE_DOMAIN)
        self.assertEqual(postimages_122_body["qualification"], "local")
        self.assertEqual(sorted(postimages_122_body["files"]), ["src/formatting.py", "src/pricing.py"])

        # --- Stage 2: #124 publisher boundary + GraphQL transport for oracle/2 multi-file repair ---
        # 2a. Unpromoted local postimages must be refused by a hosted synthetic publisher.
        with tempfile.TemporaryDirectory() as tmp_refused:
            ref_root = Path(tmp_refused).resolve()
            store_r, owner_r, api_r, auth_r, prop_r = _setup_publish_owner(
                ref_root, self.request, proposal_result, verified, postimages_122,
                head_sha=self.head, tree_sha=verified["tree_sha"],
                changed_paths=["src/formatting.py", "src/pricing.py"],
            )
            try:
                refused = publish(owner_r, authorization=auth_r, proposal=prop_r, apply=True, push=True)
                self.assertEqual((refused["status"], refused["reason"]), ("refused", "autofix_postimage_mismatch"))
                self.assertFalse(api_r.mutations)
            finally:
                store_r.close()

        # 2b. Test-harness synthetic projection of the verified oracle/2 multi-file postimages
        # confirms a single createCommitOnBranch sends both files with expectedHeadOid,
        # refuses concurrent moved-head, reconciles lost-ack, and replays with 0 duplicates.
        synthetic_multi = seal(
            postimages_122_body | {"qualification": "synthetic"},
            publish_mod.KEYS.evidence,
            EVIDENCE_DOMAIN,
        )
        with tempfile.TemporaryDirectory() as tmp_moved:
            moved_root = Path(tmp_moved).resolve()
            store_m, owner_m, api_m, auth_m, prop_m = _setup_publish_owner(
                moved_root, self.request, proposal_result, verified, synthetic_multi,
                head_sha=self.head, tree_sha=verified["tree_sha"],
                changed_paths=["src/formatting.py", "src/pricing.py"],
            )
            try:
                api_m.before = lambda: setattr(api_m, "head", publish_mod.MOVED)
                held = publish(owner_m, authorization=auth_m, proposal=prop_m, apply=True, push=True)
                self.assertEqual(held["status"], "held")
                self.assertEqual(api_m.head, publish_mod.MOVED)
                self.assertFalse(api_m.commits)
                self.assertEqual(publish(owner_m, authorization=auth_m, proposal=prop_m, apply=True, push=True)["status"], "held")
                self.assertEqual(len(api_m.mutations), 1)
            finally:
                store_m.close()

        with tempfile.TemporaryDirectory() as tmp_pub:
            pub_root = Path(tmp_pub).resolve()
            store_p, owner_p, api_p, auth_p, prop_p = _setup_publish_owner(
                pub_root, self.request, proposal_result, verified, synthetic_multi,
                head_sha=self.head, tree_sha=verified["tree_sha"],
                changed_paths=["src/formatting.py", "src/pricing.py"],
            )
            try:
                def lost_ack():
                    raise TimeoutError("simulated lost ack")

                api_p.after = lost_ack
                confirmed = publish(owner_p, authorization=auth_p, proposal=prop_p, apply=True, push=True)
                self.assertEqual(confirmed["status"], "confirmed", confirmed)
                self.assertTrue(confirmed["current"])
                self.assertEqual(len(api_p.mutations), 1)
                mutation = api_p.mutations[0]
                self.assertEqual(mutation["expectedHeadOid"], self.head)
                self.assertEqual(mutation["fileChanges"]["additions"], [
                    {"path": "src/formatting.py", "contents": base64.b64encode(FORMATTING_FIX.encode()).decode()},
                    {"path": "src/pricing.py", "contents": base64.b64encode(PRICING_FIX.encode()).decode()},
                ])
                self.assertEqual(publish(owner_p, authorization=auth_p, proposal=prop_p, apply=False, push=False), confirmed)
                self.assertEqual(publish(owner_p, authorization=auth_p, proposal=prop_p, apply=True, push=True), confirmed)
                self.assertEqual(len(api_p.mutations), 1)
                self.assertIn("history", api_p.reads)
            finally:
                store_p.close()

        # --- Stage 3: #123 hosted controller restart recovery -> #124 publisher ---
        host_case = host_mod.ControllerTests()
        host_case.setUp()
        self.addCleanup(host_case.doCleanups)
        host_before = host_case.before()
        self.assertEqual(host_before["status"], "reproduced")
        host_case.interrupt(after_generation=True)
        self.assertEqual(host_case.count(), 1)
        recovered = host_case.call("read", job=host_case.second)
        self.assertEqual(recovered["state"], "proposal_ready")
        self.assertEqual(host_case.call("propose", job=host_case.second), recovered)
        self.assertEqual(host_case.count(), 1)
        host_proof = host_case.call("verify", job=host_case.second)
        self.assertEqual(host_proof["status"], "verified")
        self.assertEqual(host_case.count(), 1)

        with closing(Store(host_case.paths["state"], _lookup_only=True)) as host_store:
            evidence = verified_evidence(
                host_store, host_case.paths["document"],
                controller=host_case.paths["controller"],
                repository=host_case.paths["repository"],
            )
            frame_123 = fixture_body | {
                "request": host_case.paths["document"],
                "result": evidence["result"],
                "verification": evidence["verification"],
            }
            postimages_123 = export_verified(
                host_store, frame_123,
                repository=host_case.paths["repository"],
                controller=host_case.paths["controller"],
                evidence_key=publish_mod.KEYS.evidence,
            )

        with tempfile.TemporaryDirectory() as tmp_host_pub:
            hp_root = Path(tmp_host_pub).resolve()
            store_h, owner_h, api_h, auth_h, prop_h = _setup_publish_owner(
                hp_root, host_case.paths["document"], evidence["result"], evidence["verification"],
                postimages_123,
                head_sha=host_case.paths["document"]["head_sha"],
                tree_sha=evidence["verification"]["tree_sha"],
                changed_paths=["rules.json"],
            )
            try:
                api_h.after = lambda: (_ for _ in ()).throw(TimeoutError("simulated lost ack"))
                confirmed_h = publish(owner_h, authorization=auth_h, proposal=prop_h, apply=True, push=True)
                self.assertEqual(confirmed_h["status"], "confirmed", confirmed_h)
                self.assertEqual(len(api_h.mutations), 1)
                self.assertEqual(api_h.mutations[0]["expectedHeadOid"], host_case.paths["document"]["head_sha"])
                self.assertEqual(publish(owner_h, authorization=auth_h, proposal=prop_h, apply=False, push=False), confirmed_h)
                self.assertEqual(publish(owner_h, authorization=auth_h, proposal=prop_h, apply=True, push=True), confirmed_h)
                self.assertEqual(len(api_h.mutations), 1)
            finally:
                store_h.close()


if __name__ == "__main__":
    unittest.main()
