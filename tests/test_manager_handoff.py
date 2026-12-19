"""Offline state transition controls; the installed peer test lives with Manager."""
from copy import deepcopy
from pathlib import Path
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from unittest.mock import patch

import test_frozen_handoff as fixture
from code_sensei.api import RunService
from code_sensei.errors import CodeSenseiError
from code_sensei.integrations.review_install import (
    WHEEL_SHA256, installed_review, installed_typed_review,
)
from code_sensei import manager_handoff as importer
from code_sensei.validation import canonical_bytes, digest, loads

sha = fixture.sha
POLICY = "2020dafacc81c79e02f134fc66d5b0f2c64a5e9c53cff1e5e66d364d3d7b3e9f"


def managed_proposal():
    return {"schema": "sensei.manager.proposal-owner/1.0", "destination": "trusted_local_synthetic",
            "command_id": "propose-addition", "handoff_operation_id": "proposal",
            "identity_sha256": "c" * 64, "launcher_sha256": "d" * 64,
            "installation": {"version": "0.1.0a1", "wheel_sha256": "e" * 64, "payload_sha256": "f" * 64},
            "reader_policy_sha256": "a" * 64, "max_controller_submissions": 1}


def packet(candidate, raw, run_id, admission, state):
    """Synthetic peer boundary only. No supplied packet is a public API."""
    checks = [{"criterion": "sum", "path": "arithmetic.py", "sha256": sha(fixture.AFTER.encode())}]
    fixture_sha = sha(canonical_bytes({"summary": "Checked.", "candidates": []}))
    pin = {**admission, "expectations": checks, "fixture_sha256": fixture_sha}

    def location(path):
        return [path.stat().st_dev, path.stat().st_ino]

    return {"schema": "sensei.manager.keyed-review/1", "state_identity": location(state),
            "checkout_identity": location(Path(candidate["repository"])), "patch": raw,
            "settings": {"run_id": run_id, "admission": pin, "candidate": candidate, "state_dir": str(state)},
            "binding": {"operation_id": "proposal", "candidate_sha256": digest(candidate),
                        "workflow_id": "wf", "task_id": "task", "attempt_id": "task.1", "journal_sha256": "5" * 64,
                        "approval_sha256": "7" * 64, "dispatch_sha256": "4" * 64, "baseline_sha256": "8" * 64,
                        "admission_sha256": digest(pin), "behavior_digest": "1" * 64},
            "snapshot_sha256": digest({"arithmetic.py": fixture.AFTER}), "launcher_sha256": "2" * 64,
            "inventory": {"schema_version": "1.0", "paths": ["arithmetic.py"],
                          "diff_sha256": sha(raw), "hunks": [{"index": 1, "path": "arithmetic.py"}]}}


def review(p, *, required=False, partial=False, omitted=False, exit_code=0, other_head=False,
           hidden=False, held=False, swapped=False):
    """Rehash all three documents even for contradictory or incomplete cases."""
    c = p["settings"]["candidate"]
    fixture_sha = p["settings"]["admission"]["fixture_sha256"]
    request = {"schema": "review-sensei.evidence-request/1", "invocation_id": "3" * 64,
               "base_sha": c["base_commit"], "head_sha": c["commit"], "diff_sha256": c["diff_sha256"],
               "snapshot_sha256": p["snapshot_sha256"], "config_sha256": sha(b"schema: 1\n"),
               "provider": "fixture", "model": "fixture-v1", "fixture_sha256": fixture_sha}
    verdict = {"schema_version": "1.0", "policy_digest": POLICY, "selected_admission": "",
               "selected_comments_sha256": sha(b"[]"), "unselected_blocking_defect": hidden,
               "unselected_human_decision": held}
    common = {"summary": "Checked.", "comments": [], "review_status": "complete",
              "model": "fixture-v1", "provider": "fixture", "learning_proposals": []}
    verified = {**common, "evidence_policy": "confirmed", "review_verdict": verdict}
    coverage = {"schema_version": "1.0", "enumeration_complete": True, "fully_reviewed": True,
                "enumerated_paths": ["arithmetic.py"], "files": [{"path": "arithmetic.py", "outcome": "reviewed"}],
                "hunks": [] if partial else [{"path": "arithmetic.py", "index": 1, "outcome": "reviewed"}]}
    result = {**common, "evidence_policy": "legacy", "coverage": coverage, "continuation_scope_digest": "4" * 64}
    outcome = {"schema_version": "1.0", "status": "reviewed", "base_sha": c["base_commit"],
               "head_sha": "0" * 40 if other_head else c["commit"], "repository": None, "pull_request_number": None,
               "stage_summary": {"typed-correctness-v1": "complete"}, "diagnostic": None, "provider_calls": 1,
               "retry_attempts": 0, "structural_retries": 0, "prompt_bytes": 123, "response_bytes": 38, "elapsed_ms": 0}
    stage = {"summary": "Checked."}
    if not omitted:
        stage["candidates"] = [{"blocking": True}] if required else []
    typed = {"schema": "review-sensei.evidence/1",
             "admission": request | ({"invocation_id": "7" * 64} if swapped else {}),
             "inventory": p["inventory"], "coverage": coverage, "stage": "typed-correctness-v1", "stage_output": stage,
             "stage_output_sha256": digest(stage), "response_sha256": fixture_sha, "result_sha256": digest(result),
             "outcome_sha256": digest(outcome), "exit_code": 0,
             "verification": {"decisions": [], "result": verified, "unpublished": 0, "policy_sha256": POLICY}}
    raw = {"result": canonical_bytes(result), "outcome": canonical_bytes(outcome), "typed": canonical_bytes(typed)}
    capture = {"revision": 7, "exit_code": exit_code, **{k: sha(v) for k, v in raw.items()}}
    info = {"task_id": "review", "attempt_id": "review.1", "operation_id": "independent", "admission": request,
            "launcher_sha256": p["launcher_sha256"], "receipt_sha256": "8" * 64,
            "wheel_sha256": WHEEL_SHA256, "capture": capture}
    return {**p, "review": info, "documents": raw}


class ProposalSubject(unittest.TestCase):
    def test_documented_utf8_digest_excludes_later_observations(self):
        # A serialization vector, independent of admission. The literal SHA
        # covers compact sorted UTF-8 bytes with no trailing newline.
        binding = {"workflow_id": "café", "task_id": "task", "operation_id": "proposal",
                   "attempt_id": "task.1", "behavior_digest": "1" * 64, "approval_sha256": "7" * 64,
                   "baseline_sha256": "8" * 64, "journal_sha256": "5" * 64, "admission_sha256": "a" * 64}
        expected = "9f40e8bbacbc8117e30ae8ff66977f7629642eb5a33890e3b50e50a4b902befa"
        self.assertEqual(importer._subject_digest(binding), expected)
        frozen = binding | {"dispatch_sha256": "d" * 64, "candidate_sha256": "c" * 64}
        self.assertEqual(importer._subject_digest(frozen), expected)
        for key in binding:
            with self.subTest(field=key):
                self.assertNotEqual(importer._subject_digest(frozen | {key: "0" * 64}), expected)


@unittest.skipUnless(sys.platform in {"linux", "darwin"}, "configured owner requires Linux or macOS")
class ManagerTransfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        python = os.getenv("CODE_SENSEI_REVIEW_PYTHON", sys.executable)
        exe = os.getenv("CODE_SENSEI_REVIEW_EXECUTABLE") or shutil.which("review-sensei")
        if not exe:
            raise unittest.SkipTest("requires the installed Review schema controls")
        cls.launcher = sha(Path(exe).read_bytes())
        cls.python = python
        cls.installed = installed_review(exe, python, cls.launcher)

    def test_both_routes_require_the_same_published_wheel(self):
        self.assertEqual(self.installed.wheel_sha256, WHEEL_SHA256)
        self.assertEqual(installed_typed_review(self.python, self.launcher), self.installed)
        with self.assertRaises(CodeSenseiError) as refusal:
            installed_typed_review(self.python, "0" * 64)
        self.assertEqual(refusal.exception.code, "review_artifact_mismatch")

    def applied_proposal(self):
        f = fixture.FrozenHandoffTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        run = f.cli(*f.run_args)["data"]
        run_id = run["run_id"]
        f.git("apply", "--index", run["proposal_path"])
        f.target.chmod(0o644)
        f.git("commit", "-m", "Applied fixture")
        raw = f.git("diff", "--binary", f.base, "HEAD", "--", raw=True)
        state = f.root / "state"
        p = packet(f.candidate(), raw, run_id, {"command_id": "proposal-1", "request_digest": run["request_digest"],
                                              "configuration_digest": run["configuration_digest"]}, state)
        p["launcher_sha256"] = self.launcher
        return f, run, p

    def test_revalidated_transfer_holds_bad_captures_and_never_dispatches_again(self):
        f, run, p = self.applied_proposal()
        run_id, state = run["run_id"], f.root / "state"
        opts = {"run_id": run_id, "journal": "operator.db", "operation_id": "proposal"}
        with (RunService(state) as service,
              patch.object(importer, "_manager", return_value=p) as manager,
              patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=AssertionError("new review")),
              patch("code_sensei.local_provider_runtime.run", side_effect=AssertionError("new proposal"))):
            for changed in ({"command_id": "other"}, {"configuration_digest": "0" * 64},
                            {"request_digest": "1" * 64}, {"expectations": []},
                            {"proposal_owner": managed_proposal()}, {"proposal_owner": None}):
                invalid = deepcopy(p)
                invalid["settings"]["admission"].update(changed)
                invalid["binding"]["admission_sha256"] = digest(invalid["settings"]["admission"])
                manager.return_value = invalid
                with self.subTest(changed=changed):
                    with self.assertRaises(CodeSenseiError) as refusal:
                        service.manager_handoff("freeze", **opts)
                    self.assertEqual(refusal.exception.code, "manager_handoff_mismatch")
            with self.assertRaises(CodeSenseiError):
                service.manager_handoff("read", run_id=run_id)
            manager.return_value = p
            frozen = service.manager_handoff("freeze", **opts)
            p["frozen_sha256"] = digest(frozen)
            self.assertFalse(frozen["independently_accepted"])
            self.assertEqual(service.manager_handoff("read", run_id=run_id), frozen)
            for mutation in ({"exit_code": False}, {"exit_code": 1}, {"required": True}, {"partial": True},
                             {"omitted": True}, {"other_head": True}, {"hidden": True}, {"held": True},
                             {"swapped": True}):
                manager.return_value = review(p, **mutation)
                with self.subTest(mutation=mutation), self.assertRaises(CodeSenseiError):
                    service.manager_handoff("settle", **opts)
            manager.return_value = review(p)
            # A valid capture from the retired development wheel is ineligible.
            manager.return_value["review"]["wheel_sha256"] = "22cdce4c28e4ba2a0b8bf092cd08908b5a39a935cda9b68972005a254df9d377"
            with self.assertRaises(CodeSenseiError):
                service.manager_handoff("settle", **opts)
            self.assertEqual(service.manager_handoff("read", run_id=run_id), frozen)
            manager.return_value = review(p)
            manager.return_value["documents"]["typed"] += b"\n"
            with self.assertRaises(CodeSenseiError):
                service.manager_handoff("settle", **opts)
            manager.return_value = review(p)
            f.target.write_text(fixture.BEFORE)
            with self.assertRaises(CodeSenseiError):
                service.manager_handoff("settle", **opts)
            self.assertEqual(service.manager_handoff("read", run_id=run_id), frozen)
            f.target.write_text(fixture.AFTER)
            accepted = service.manager_handoff("settle", **opts)
            self.assertEqual(service.manager_handoff("settle", **opts), accepted)
            self.assertEqual(accepted["qualification"], "synthetic")
            self.assertEqual(accepted["frozen_sha256"], digest(frozen))
            self.assertIsNone(accepted["publication"])
            self.assertEqual(accepted["native_app_approval"], "not_observed")
            manager.return_value["review"]["operation_id"] = "other"
            with self.assertRaises(CodeSenseiError):
                service.manager_handoff("settle", **opts)
        self.assertEqual(f.cli("manager-handoff", "read", "--run-id", run_id)["data"], accepted)
        self.assertEqual(f.cli(*f.run_args)["data"], run)
        self.assertEqual(f.calls.read_text().splitlines(), [run["request_digest"]])

    def test_standalone_cli_reads_retained_handoffs_and_refuses_changes_without_manager(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        f, run, p = self.applied_proposal()
        state, journal = f.root / "state", work / "operator.db"
        opts = {"run_id": run["run_id"], "journal": str(journal), "operation_id": "proposal"}

        # Only the producer uses the synthetic exchange. Copy quiescent State
        # after closing each service, preserving both stages of the same run.
        with RunService(state) as service, patch.object(importer, "_manager", return_value=p):
            frozen = service.manager_handoff("freeze", **opts)
        shutil.copytree(state, work / "frozen")
        p["frozen_sha256"] = digest(frozen)
        with RunService(state) as service, patch.object(importer, "_manager", return_value=review(p)):
            accepted = service.manager_handoff("settle", **opts)
        shutil.copytree(state, work / "accepted")
        self.assertEqual((frozen["state"], accepted["state"]), ("candidate_observed", "accepted"))
        self.assertEqual(accepted["frozen_sha256"], digest(frozen))
        self.assertEqual(accepted["binding"], frozen["binding"])
        self.assertEqual(f.calls.read_text().splitlines(), [run["request_digest"]])
        self.assertTrue(f.doCleanups())
        self.assertFalse(f.root.exists())

        # The producer job supplies a second, Code-only wheel installation.
        # Installed wheel and sdist suites also exercise their own console.
        scripts = Path(os.environ.get("CODE_SENSEI_STANDALONE_BIN", sysconfig.get_path("scripts")))
        env = {"PATH": str(scripts) + os.pathsep + os.defpath, "HOME": str(work), "TMPDIR": str(work),
               "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
               # Give unexpected warnings a traceback in the installed console.
               "PYTHONWARNINGS": "error"}

        def snapshot():
            entries = {}
            for path in (work, *work.rglob("*")):
                info = path.stat()
                content = "directory" if path.is_dir() else sha(path.read_bytes())
                # Same-name replacements can preserve both mode and contents.
                entries[path.relative_to(work)] = (info.st_mode, content, info.st_dev, info.st_ino)
            return entries

        retained = snapshot()
        self.assertFalse(journal.exists())

        def invoke(name, phase, *extra, code=0):
            command = [scripts / "code-sensei", "--state-dir", work / name, "--json", "manager-handoff",
                       phase, "--run-id", run["run_id"], *extra]
            result = subprocess.run(command, cwd=work, env=env, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(result.stderr, b"")
            self.assertEqual(snapshot(), retained)
            self.assertFalse(f.root.exists())
            value = loads(result.stdout)
            self.assertEqual(result.stdout, canonical_bytes(value) + b"\n")
            return value

        for name, receipt in (("frozen", frozen), ("accepted", accepted)):
            with self.subTest(stage=name):
                observed = invoke(name, "read")
                self.assertTrue(observed["ok"])
                self.assertEqual(observed["data"], receipt)
                self.assertIs(receipt["independently_accepted"], name == "accepted")
                self.assertEqual(receipt["qualification"], "synthetic")
                self.assertIsNone(receipt["publication"])
                self.assertEqual(receipt["native_app_approval"], "not_observed")
                for phase in ("freeze", "settle"):
                    refused = invoke(name, phase, "--journal", journal, "--operation-id", opts["operation_id"], code=3)
                    self.assertFalse(refused["ok"])
                    error, = refused["errors"]
                    self.assertEqual((error["code"], error["effect_outcome"]),
                                     ("manager_exchange_unavailable", "not_sent"))
                self.assertEqual(invoke(name, "read"), observed)

    def test_bound_operation_checks_the_manager_subject_before_freeze(self):
        self.check_bound_operation(managed=False)

    def test_managed_proposal_uses_the_same_binding_for_freeze_and_settlement(self):
        self.check_bound_operation(managed=True)

    def test_managed_declaration_must_match_the_supported_operation(self):
        valid = managed_proposal()
        importer._check_proposal_owner(valid, "proposal")
        for edit in ({"schema": "other"}, {"destination": "other"}, {"future": True},
                     {"handoff_operation_id": "another"}, {"command_id": "proposal"}, {"command_id": ""},
                     {"command_id": "Receipt.other"}, {"identity_sha256": None}, {"launcher_sha256": "abc"},
                     {"reader_policy_sha256": 1}, {"max_controller_submissions": True},
                     {"installation": valid["installation"] | {"version": "other"}},
                     {"installation": valid["installation"] | {"wheel_sha256": "g" * 64}},
                     {"installation": {}}, {"installation": None}):
            with self.subTest(edit=edit):
                with self.assertRaises(CodeSenseiError) as invalid:
                    importer._check_proposal_owner(valid | edit, "proposal")
                self.assertEqual(invalid.exception.code, "manager_handoff_mismatch")

    def test_binding_a_null_owner_before_dispatch_cannot_authorize_a_managed_freeze(self):
        self.check_bound_operation(managed=True, invalid_owner=True)

    def check_bound_operation(self, *, managed, invalid_owner=False):
        f = fixture.FrozenHandoffTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        config = f.profile["configuration_digest"]
        plan = f.cli("prepare-provider-task", "codex", "--request", f.req)["data"]["digest"]
        approval = {"command_id": "proposal-1", "request_digest": plan, "configuration_digest": config}
        if managed:
            approval["proposal_owner"] = None if invalid_owner else managed_proposal()
        # This is the exact approved subset available before Code has a run ID
        # or a candidate. No post-application observation enters the key.
        pin = approval | {"expectations": [{"criterion": "sum", "path": "arithmetic.py",
                                           "sha256": sha(fixture.AFTER.encode())}],
                          "fixture_sha256": sha(canonical_bytes({"summary": "Checked.", "candidates": []}))}
        subject = {"schema": "sensei.manager.proposal/1.0", "workflow_id": "wf", "task_id": "task",
                   "task_revision": 1, "operation_id": "proposal", "attempt_id": "task.1",
                   "behavior_digest": "1" * 64, "approval_sha256": "7" * 64,
                   "baseline_sha256": "8" * 64, "journal_sha256": "5" * 64, "admission_sha256": digest(pin)}
        pins = ["--expected-plan-digest", plan, "--expected-configuration-digest", config,
                "--handoff-digest", digest(subject)]
        run = f.cli(*f.run_args, *pins)["data"]
        self.assertEqual(run, f.lookup(*f.run_args[1:], *pins)["data"])
        f.git("apply", "--index", run["proposal_path"])
        f.target.chmod(0o644)
        f.git("commit", "-m", "Application in fixture")
        state = f.root / "state"
        p = packet(f.candidate(), f.git("diff", "--binary", f.base, "HEAD", "--", raw=True),
                   run["run_id"], approval, state)
        p["launcher_sha256"] = self.launcher
        opts = {"run_id": run["run_id"], "journal": "operator.db", "operation_id": "proposal"}
        with RunService(state) as service, patch.object(importer, "_manager", return_value=p) as manager:
            if invalid_owner:
                # Even a correctly sealed reservation cannot turn a null
                # declaration into a supported owner or a legacy operator.
                with self.assertRaises(CodeSenseiError) as refusal:
                    service.manager_handoff("freeze", **opts)
                self.assertEqual(refusal.exception.code, "manager_handoff_mismatch")
                with self.assertRaises(CodeSenseiError):
                    service.manager_handoff("read", run_id=run["run_id"])
                self.assertEqual(f.calls.read_text().splitlines(), [plan])
                return
            for field in ("workflow_id", "operation_id", "behavior_digest", "approval_sha256",
                          "journal_sha256", "baseline_sha256"):
                changed = deepcopy(p)
                changed["binding"][field] = "f" * 64
                manager.return_value = changed
                with self.subTest(field=field), self.assertRaises(CodeSenseiError):
                    service.manager_handoff("freeze", **opts)
            owner = managed_proposal()
            variants = [owner] if not managed else [
                owner | {"command_id": "different"},
                owner | {"identity_sha256": "0" * 64},
                owner | {"installation": owner["installation"] | {"version": "changed"}},
            ]
            for variant in variants:
                # Both operator and managed reservations here carry a digest.
                # Rehashing a new owner on the peer cannot change that digest.
                changed = deepcopy(p)
                changed["settings"]["admission"]["proposal_owner"] = variant
                changed["binding"]["admission_sha256"] = digest(changed["settings"]["admission"])
                manager.return_value = changed
                with self.subTest(managed=managed, owner=variant):
                    with self.assertRaises(CodeSenseiError) as conflict:
                        service.manager_handoff("freeze", **opts)
                    self.assertEqual(conflict.exception.code, "manager_handoff_mismatch")
            manager.return_value = p
            frozen = service.manager_handoff("freeze", **opts)
            self.assertFalse(frozen["independently_accepted"])
            p["frozen_sha256"] = digest(frozen)
            manager.return_value = review(p)
            accepted = service.manager_handoff("settle", **opts)
            self.assertEqual(accepted["state"], "accepted")
            self.assertIsNone(accepted["publication"])
        self.assertEqual(f.calls.read_text().splitlines(), [plan])
