"""Configured selection visibility conformance using only original offline fixtures."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import partial
from hashlib import sha256
from pathlib import Path
from threading import Barrier
from time import time
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from code_sensei import configured_selection
from code_sensei import local_provider_runtime as owner
from code_sensei import local_provider_workspace as workspace_owner
from code_sensei import workspace_checkpoint
from code_sensei.api import RunService
from code_sensei.cli import main
from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory, SelectionManifest
from code_sensei.context_preflight import StagePacket, _project
from code_sensei.errors import CodeSenseiError
from code_sensei.local_provider_tasks import validate_plan
from code_sensei.process import ProcessReceipt
from code_sensei.sanitization import SanitizationSession
from code_sensei.staged_api import _request
from code_sensei.staged_evidence import StageInputBudget, project_source_batches
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes, digest, stage_projection_digest
from test_local_provider_adapters import configuration, wire

OMITTED = "privacy-canary-synthetic-only"
PAST = "previous-revision-synthetic-only"
SELECTED = "Visible fixture reference.\n"
ORIGINAL = "value = 1\n"
CREATED = "ready = True\n"
REFERENCE_MAIL = "synthetic-example@privacy.invalid"


@unittest.skipUnless(os.name == "posix", "Configured owner requires POSIX")
class ConfiguredVisibilityTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.output = self.root / "proposal"
        self.service = RunService(self.root / "state")
        self.addCleanup(self.service.close)
        environment = patch.dict(os.environ, {key: value for key, value in os.environ.items()
            if not key.startswith(("GIT_", "SENSEI_")) and key != "CODEX_HOME"}
            | {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1"}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        # A clock-dependent commit ID can contain a card-like run of digits.
        # Keep these visibility fixtures reproducible under the real sanitizer.
        os.environ["GIT_AUTHOR_DATE"] = os.environ["GIT_COMMITTER_DATE"] = "2000-01-01T00:00:00+0000"
        self.git(self.repo, "init", "--template=", "-b", "main")
        self.git(self.repo, "config", "user.name", "Synthetic Tester")
        self.git(self.repo, "config", "user.email", "synthetic@example.invalid")
        (self.repo / "past.txt").write_text(PAST, encoding="utf-8")
        self.git(self.repo, "add", ".")
        self.git(self.repo, "commit", "-m", "Synthetic history")
        self.past = self.git(self.repo, "rev-parse", "HEAD")
        self.git(self.repo, "rm", "past.txt")
        for name, text in {"reference.txt": SELECTED, "omitted.txt": OMITTED,
                           "existing.py": ORIGINAL, "private-reference.txt": REFERENCE_MAIL}.items():
            (self.repo / name).write_text(text, encoding="utf-8")
        self.git(self.repo, "add", ".")
        self.git(self.repo, "commit", "-m", "Synthetic base")
        self.base = self.git(self.repo, "rev-parse", "HEAD")
        self.tree = self.git(self.repo, "rev-parse", "HEAD^{tree}")
        self.exe = self.root / "inert-fixture-descriptor"
        self.exe.write_bytes(b"Test-only inert identity")
        self.exe.chmod(0o700)
        self.profile = self.configure()
        self.calls = []

    def git(self, directory, *args, required=True, raw=False):
        cmd = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "commit.gpgSign=false",
               "-c", "core.attributesFile=" + os.devnull, "-c", "core.excludesFile=" + os.devnull,
               "-C", str(directory), *args]
        result = subprocess.run(cmd, capture_output=True, check=required, timeout=12)
        if raw:
            return result.stdout
        return result.stdout.decode("utf-8").strip() if required else result

    def test_fixture_git_stages_source_despite_user_ignore(self):
        config = self.root / "xdg"
        ignore = config / "git" / "ignore"
        ignore.parent.mkdir(parents=True)
        ignore.write_text("*.py\n", encoding="utf-8")
        source = CREATED.encode("utf-8")
        (self.repo / "additional.py").write_bytes(source)
        with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(config)}):
            self.git(self.repo, "add", ".")
            self.assertEqual(self.git(self.repo, "diff", "--cached", "--name-only"), "additional.py")
            self.assertEqual(self.git(self.repo, "show", ":additional.py", raw=True), source)

    def configure(self, *, policy="native-only", provider="codex"):
        config = configuration(provider)
        config["adapter_configuration"]["context"] = policy
        config["adapter_configuration"]["executable"] = {
            "path": str(self.exe), "version": "synthetic", "sha256": sha256(self.exe.read_bytes()).hexdigest(),
        }
        return self.service.configure_provider(provider, config)

    def choose(self, *, artifact_format="file-replacements/1", private=False, max_input_bytes=1048576,
               existing_operation="modify", task="Update the synthetic code.", include_optional=False):
        request = {
            "repository": str(self.repo), "base_commit": self.base, "task": task,
            "read_paths": ["reference.txt", "omitted.txt"], "writable_paths": ["existing.py", "new.py"],
            "artifact_format": artifact_format,
        }
        if private:
            request["read_paths"].append("private-reference.txt")
            request["sanitization_mode"] = "sanitize-and-continue"
        seed = self.service.prepare_provider_task("codex", request={**request, "read_paths": []})
        reads = ["private-reference.txt"] if private else ["reference.txt"]
        selected_reasons = dict.fromkeys(reads, "required_read") | {"existing.py": "edit_baseline"}
        if include_optional:
            selected_reasons["omitted.txt"] = "selected_for_task"
        candidates = set(request["read_paths"]) | {"existing.py"}
        context = ContextRequest.seal({
            "mode": "selected", "repo": seed["repository_identity"], "base_commit": self.base, "base_tree": self.tree,
            "task_digest": digest({"task": request["task"]}), "acceptance_digest": "a" * 64,
            "stage": "proposal", "attempt": 1,
            "policy": {"digest": "b" * 64, "scope_digest": digest({
                "read_paths": sorted(request["read_paths"]), "writable_paths": sorted(request["writable_paths"]),
            })},
            "budget": {"max_source_bytes": 1024, "max_input_bytes": max_input_bytes, "max_evidence_items": 8},
            "algorithms": {"selection": "synthetic", "coverage": "code-coverage.v1"},
            "read_scopes": request["read_paths"], "required_reads": reads, "write_scopes": request["writable_paths"],
            "candidates": sorted(candidates), "edit_targets": [
                {"path": "existing.py", "operation": existing_operation}, {"path": "new.py", "operation": "create"},
            ],
            "include_hints": [], "input_refs": [], "allow_partial": False,
        })
        pins = {name: PinnedFile(sha256(raw).hexdigest(), len(raw)) for name in candidates
                if (raw := (self.repo / name).read_bytes())}
        rows = []
        for name in sorted(candidates):
            selected = name in selected_reasons
            rows.append({
                "path": name, "sha256": pins[name].sha256 if selected else None,
                "bytes": pins[name].bytes if selected else 0, "origin": "observed",
                "provenance": "pinned_git", "confidence": "exact", "reference_digest": None,
                "reason": selected_reasons.get(name, "not_selected"),
                "coverage": "complete" if selected else "omitted", "disposition": "selected" if selected else "excluded",
            })
        manifest = SelectionManifest.seal(rows, request=context,
                                          inventory=PinnedInventory(seed["repository_identity"], self.base, self.tree, pins))
        request["context_selection"] = {
            "format": "configured-provider-selection/1", "context_request": context.to_document(),
            "selection_manifest": manifest.to_document(),
        }
        return request

    def prepare(self, request):
        return self.service.prepare_provider_task("codex", request=request)

    def execute(self, request, plan, *, key="selected", configuration_digest=None):
        return self.service.run_provider("codex", request=request, output=str(self.output), operation_key=key,
            expected_plan_digest=plan["digest"],
            expected_configuration_digest=configuration_digest or self.profile["configuration_digest"])

    def fixture(self, plan, answer):
        return configured_selection.selection_fixture(answer, plan_digest=plan["digest"],
            configuration_digest=self.profile["configuration_digest"])

    def assert_no_calls(self):
        self.assertEqual(self.calls, [])
        rows = self.service._store.db.execute(
            "SELECT count(*) FROM settings WHERE name LIKE ? OR name LIKE ?",
            ("configured-provider-claim:%", "configured-provider-mode-claim:%"),
        ).fetchone()
        self.assertEqual(rows[0], 0)

    def inspect_and_reply(self, prompt, *, max_response_bytes, expected_path="reference.txt"):
        self.calls.append(prompt)
        self.assertGreater(max_response_bytes, 0)
        packet = json.loads(prompt.split(b"\n", 1)[1])
        self.assertEqual(packet["request"]["edit_operations"], {"existing.py": "modify", "new.py": "create"})
        (workspace,) = self.output.glob(".selected-workspace-*")
        self.assertFalse((workspace / "omitted.txt").exists())
        self.assertFalse((workspace / "new.py").exists())
        self.assertFalse((workspace / ".git/objects/info/alternates").exists())
        self.assertFalse((workspace / ".git/shallow").exists())
        self.assertEqual(self.git(workspace, "rev-list", "--count", "--all"), "1")
        for source_commit in (self.base, self.past):
            self.assertNotEqual(self.git(workspace, "cat-file", "-e", source_commit, required=False).returncode, 0)
        excluded_preimages = ((self.base, "omitted.txt"), (self.past, "past.txt"),
                              (self.base, "private-reference.txt"))
        for revision, path in excluded_preimages:
            source_blob = self.git(self.repo, "rev-parse", "--verify", f"{revision}:{path}")
            lookup = self.git(workspace, "cat-file", "-e", source_blob, required=False)
            self.assertNotEqual(lookup.returncode, 0, f"staged Git contains the source blob for {path}")
        visible = packet["request"]["read_context"]
        self.assertEqual(set(visible), {expected_path})
        for path, snapshot in visible.items():
            expected = snapshot["content"].encode("utf-8")
            self.assertEqual((workspace / path).read_bytes(), expected)
            self.assertEqual(self.git(workspace, "show", f"HEAD:{path}", raw=True), expected)
        self.assertEqual((workspace / "existing.py").read_bytes(), ORIGINAL.encode("utf-8"))
        self.assertEqual(self.git(workspace, "show", "HEAD:existing.py", raw=True), ORIGINAL.encode("utf-8"))
        self.assertNotIn(OMITTED.encode(), prompt)
        self.assertNotIn(REFERENCE_MAIL.encode(), prompt)
        self.assertNotIn(PAST.encode(), prompt)
        result = {"bundle_digest": packet["bundle_digest"]}
        if packet["request"]["artifact_format"] == "unified-diff/1":
            result["patch"] = ("diff --git a/existing.py b/existing.py\n--- a/existing.py\n+++ b/existing.py\n"
                               "@@ -1 +1 @@\n-value = 1\n+value = 2\n"
                               "diff --git a/new.py b/new.py\nnew file mode 100644\n"
                               "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n"
                               f"+{CREATED}")
        else:
            result["changes"] = {"existing.py": "value = 2\n", "new.py": CREATED}
        return canonical_bytes(result)

    def assert_created_file_proposal(self, result):
        created, = (file for file in result["proposal"]["files"] if file["path"] == "new.py")
        self.assertIsNone(created["before"])
        self.assertEqual(created["after"]["sha256"], sha256(CREATED.encode()).hexdigest())
        self.assertIn(
            f"--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,1 @@\n+{CREATED}".encode(),
            (self.output / "proposed.patch").read_bytes(),
        )
        self.assertFalse((self.repo / "new.py").exists())

    def test_copy_receipt_and_keyed_replay_bind_selected_files(self):
        request = self.choose()
        plan = self.prepare(request)
        self.assertEqual(plan["format"], "configured-provider-task-plan/3")
        self.assertEqual(set(plan["read_context"]), {"reference.txt"})
        self.assertIsNone(plan["writable_outputs"]["new.py"])
        self.assertNotIn("omitted.txt", json.dumps(plan))
        with self.fixture(plan, self.inspect_and_reply), patch.object(owner, "_process") as native:
            result = self.execute(request, plan)
        native.assert_not_called()
        self.assertEqual(result["state"], "fixture_proposal_ready")
        self.assertEqual(result["remote_usage"], "not_sent")
        self.assertTrue(result["workspace_retired"])
        self.assertEqual(result["workspace_visibility"]["staged_files"], 2)
        self.assertEqual(result, self.execute(request, plan))
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(list(self.output.glob(".selected-workspace-*")))
        self.assertEqual((self.repo / "existing.py").read_text(encoding="utf-8"), ORIGINAL)
        self.assertEqual((self.repo / "omitted.txt").read_text(encoding="utf-8"), OMITTED)
        self.assert_created_file_proposal(result)
        self.assertIn(b"+value = 2", (self.output / "proposed.patch").read_bytes())
        control = Path(result["control_root"])
        self.assertTrue((control / "plan.json").is_file())
        for root in (Path(result["output"]), control):
            for evidence in root.rglob("*"):
                relative = evidence.relative_to(root).as_posix()
                self.assertNotIn("omitted.txt", relative)
                if evidence.is_file():
                    raw = evidence.read_bytes()
                    for marker in (OMITTED.encode(), PAST.encode(), b"omitted.txt"):
                        self.assertNotIn(marker, raw, relative)

    def test_new_key_and_selection_digest_cannot_redispatch_claimed_task(self):
        original = self.choose()
        plan = self.prepare(original)
        self.assertEqual(set(plan["read_context"]), {"reference.txt"})
        with self.fixture(plan, self.inspect_and_reply):
            self.execute(original, plan)
        for key, edited, expected_reads in (
            ("different", self.choose(max_input_bytes=1048575), {"reference.txt"}),
            ("different-read-context", self.choose(include_optional=True), {"reference.txt", "omitted.txt"}),
        ):
            with self.subTest(key=key):
                changed_plan = self.prepare(edited)
                self.assertEqual(set(changed_plan["read_context"]), expected_reads)
                for field in ("repository", "base_commit", "task", "read_paths", "writable_paths"):
                    self.assertEqual(edited[field], original[field])
                self.assertNotEqual(plan["selection"]["selection_digest"], changed_plan["selection"]["selection_digest"])
                self.assertEqual(plan["intent_digest"], changed_plan["intent_digest"])
                with (self.fixture(changed_plan, self.inspect_and_reply), patch.object(owner, "_process") as native,
                      self.assertRaises(CodeSenseiError) as replay):
                    self.execute(edited, changed_plan, key=key)
                native.assert_not_called()
                self.assertEqual(replay.exception.code, "provider_already_submitted")
        self.assertEqual(len(self.calls), 1)

    def test_keyed_replay_authenticates_retained_plan_before_prompt_check(self):
        request = self.choose()
        plan = self.prepare(request)
        standalone = self.prepare({key: value for key, value in request.items() if key != "context_selection"})
        different = self.prepare(self.choose(task="Review another synthetic change."))
        self.assertNotIn("selection", standalone)
        self.assertEqual(different["format"], plan["format"])
        self.assertNotEqual(different["digest"], plan["digest"])
        with self.fixture(plan, self.inspect_and_reply):
            result = self.execute(request, plan)
        self.assertEqual(result, self.execute(request, plan))
        retained = Path(result["control_root"]) / "plan.json"
        with patch.object(configured_selection, "check_projected_prompt",
                          wraps=configured_selection.check_projected_prompt) as check_prompt:
            for replacement in (standalone, different):
                with self.subTest(format=replacement["format"]):
                    retained.chmod(0o600)
                    retained.write_bytes(canonical_bytes(replacement))
                    retained.chmod(0o400)
                    with self.assertRaises(CodeSenseiError) as refused:
                        self.execute(request, plan)
                    self.assertEqual(refused.exception.code, "provider_history_conflict")
        check_prompt.assert_not_called()
        self.assertEqual(len(self.calls), 1)

    def test_selected_claim_blocks_legacy_retry_even_without_a_mode_record(self):
        selected = self.choose()
        plan = self.prepare(selected)
        with self.fixture(plan, self.inspect_and_reply):
            first = self.execute(selected, plan)
        legacy = {key: value for key, value in selected.items() if key != "context_selection"}
        legacy_plan = self.prepare(legacy)
        self.assertNotEqual(legacy_plan["intent_digest"], plan["intent_digest"])
        self.output = self.root / "legacy-retry"

        for key in ("legacy-retry", "historical-selected-retry"):
            with self.subTest(key=key), patch.object(owner, "_process") as native:
                with self.assertRaises(CodeSenseiError) as caught:
                    self.execute(legacy, legacy_plan, key=key)
                self.assertEqual(caught.exception.code, "provider_already_submitted")
                native.assert_not_called()
            self.assertFalse(self.output.exists())
            with self.service._store.transaction() as db:
                db.execute("DELETE FROM settings WHERE name LIKE 'configured-provider-mode-claim:%'")

        self.assertEqual(len(self.calls), 1)
        claim = self.service._store.setting("configured-provider-claim:" + plan["intent_digest"])
        self.assertEqual(claim["run_id"], first["run_id"])
        self.assertIsNone(self.service._store.setting("configured-provider-claim:" + legacy_plan["intent_digest"]))

    def test_missing_control_root_for_unrelated_unknown_claim_uses_mode_claim(self):
        import shutil

        store = self.service._store
        first_request = self.choose(task="First synthetic task.")
        first_plan = self.prepare(first_request)
        with self.fixture(first_plan, self.inspect_and_reply):
            first = self.execute(first_request, first_plan, key="first-unknown")
        claim_key = "configured-provider-claim:" + first_plan["intent_digest"]
        claim = store.setting(claim_key)
        claim["remote_usage"] = "unknown"
        store.set_setting(claim_key, claim)
        shutil.rmtree(Path(first["control_root"]))

        self.output = self.root / "second-unrelated"
        second_request = self.choose(task="Second unrelated synthetic task.")
        second_plan = self.prepare(second_request)
        with self.fixture(second_plan, self.inspect_and_reply):
            second = self.execute(second_request, second_plan, key="second-unrelated")
        self.assertNotEqual(second["run_id"], first["run_id"])

        # Same task with missing control_root still holds.
        self.output = self.root / "first-retry"
        with self.fixture(first_plan, self.inspect_and_reply), self.assertRaises(CodeSenseiError) as blocked:
            self.execute(first_request, first_plan, key="first-retry")
        self.assertEqual(blocked.exception.code, "provider_already_submitted")

        # Without a mode-claim record, missing control_root still fails closed.
        with store.transaction() as db:
            db.execute("DELETE FROM settings WHERE name LIKE 'configured-provider-mode-claim:%'")
        self.output = self.root / "third-unknown"
        third_request = self.choose(task="Third synthetic task.")
        third_plan = self.prepare(third_request)
        with self.fixture(third_plan, self.inspect_and_reply), self.assertRaises(CodeSenseiError):
            self.execute(third_request, third_plan, key="third-unknown")

    def reply_to_legacy_process(self, config, prepared, invocation, *, output_chunk, cancelled, spawned):
        receipt = ProcessReceipt("synthetic-invocation", 100, 100, 101, 1234567,
                                 sha256(self.exe.read_bytes()).hexdigest())
        spawned(receipt)
        output = wire({"type": "thread.started", "thread_id": "synthetic-session"},
                      {"type": "turn.completed", "usage": {"input_tokens": 3}})
        output_chunk("stdout", output)
        result = Path(prepared["result_file"])
        result.write_bytes(canonical_bytes({"bundle_digest": prepared["bundle_digest"],
                                            "changes": {"existing.py": "value = 2\n"}}))
        result.chmod(0o600)
        return {"receipt": receipt.to_dict(), "root_exit_code": 0, "root_exit_observed": True,
                "group_termination_confirmed": True, "descendant_cessation": "unknown",
                "timed_out": False, "cancelled": False, "output_limited": False,
                "observed_output_bytes": len(output), "termination_confirmed": False}

    def test_concurrent_legacy_and_selected_runs_share_one_claim(self):
        selected = self.choose()
        legacy = {key: value for key, value in selected.items() if key != "context_selection"}
        selected_plan, legacy_plan = self.prepare(selected), self.prepare(legacy)
        self.assertNotEqual(selected_plan["intent_digest"], legacy_plan["intent_digest"])
        at_claim = Barrier(2)
        claim = owner._claim

        def claim_together(store, record, plan, *, task):
            at_claim.wait(timeout=10)
            return claim(store, record, plan, task=task)

        def execute(mode, request, plan, output):
            fixture = self.fixture(plan, self.inspect_and_reply) if mode == "selected" else contextlib.nullcontext()
            with RunService(self.root / "state") as service, fixture:
                try:
                    result = service.run_provider(
                        "codex", request=request, output=str(output), operation_key=f"concurrent-{mode}",
                        expected_plan_digest=plan["digest"],
                        expected_configuration_digest=self.profile["configuration_digest"],
                    )
                except CodeSenseiError as error:
                    return error.code
                return result["state"]

        with (patch.object(owner, "_claim", side_effect=claim_together) as claims,
              patch.object(owner, "_process", side_effect=self.reply_to_legacy_process) as native,
              ThreadPoolExecutor(max_workers=2) as pool):
            selected_run = pool.submit(execute, "selected", selected, selected_plan, self.output)
            legacy_run = pool.submit(execute, "legacy", legacy, legacy_plan, self.root / "legacy-concurrent")
            outcomes = selected_run.result(timeout=30), legacy_run.result(timeout=30)

        self.assertEqual(claims.call_count, 2)
        self.assertIn(outcomes, (("fixture_proposal_ready", "provider_already_submitted"),
                                 ("provider_already_submitted", "proposal_ready")))
        self.assertEqual((len(self.calls), native.call_count),
                         (int(outcomes[0] == "fixture_proposal_ready"), int(outcomes[1] == "proposal_ready")))
        winner, loser = (selected_plan, legacy_plan) if self.calls else (legacy_plan, selected_plan)
        self.assertIsNotNone(self.service._store.setting("configured-provider-claim:" + winner["intent_digest"]))
        self.assertIsNone(self.service._store.setting("configured-provider-claim:" + loser["intent_digest"]))

    def test_legacy_claim_blocks_selected_retry_and_keeps_its_historical_identity(self):
        selected = self.choose()
        selected_plan = self.prepare(selected)
        legacy = {key: value for key, value in selected.items() if key != "context_selection"}
        legacy_plan = self.prepare(legacy)
        self.assertEqual(legacy_plan["intent_digest"], digest({key: legacy_plan[key] for key in (
            "repository_identity", "base_commit", "task", "provider", "backend", "model", "reasoning_effort",
            "context_policy", "read_context", "writable_outputs",
        )}))

        with patch.object(owner, "_process", side_effect=self.reply_to_legacy_process) as native:
            first = self.execute(legacy, legacy_plan, key="legacy-original")
        native.assert_called_once()
        self.assertEqual(first["state"], "proposal_ready")
        self.output = self.root / "selected-retry"
        with self.fixture(selected_plan, self.inspect_and_reply), patch.object(owner, "_process") as native:
            with self.assertRaises(CodeSenseiError) as caught:
                self.execute(selected, selected_plan, key="selected-retry")
            self.assertEqual(caught.exception.code, "provider_already_submitted")
            native.assert_not_called()
        self.assertFalse(self.output.exists())
        self.assertEqual(self.calls, [])
        claim = self.service._store.setting("configured-provider-claim:" + legacy_plan["intent_digest"])
        self.assertEqual(claim["run_id"], first["run_id"])
        self.assertIsNone(self.service._store.setting("configured-provider-claim:" + selected_plan["intent_digest"]))
        with self.service._store.transaction() as db:
            db.execute("DELETE FROM settings WHERE name LIKE 'configured-provider-mode-claim:%'")
        with patch.object(owner, "_process") as native, self.assertRaises(CodeSenseiError) as old:
            self.execute(legacy, legacy_plan, key="historical-legacy-retry")
        self.assertEqual(old.exception.code, "provider_already_submitted")
        native.assert_not_called()
        with self.fixture(selected_plan, self.inspect_and_reply), patch.object(owner, "_process") as native:
            with self.assertRaises(CodeSenseiError) as historical_selected:
                self.execute(selected, selected_plan, key="historical-legacy-to-selected")
            self.assertEqual(historical_selected.exception.code, "provider_already_submitted")
            native.assert_not_called()
        self.assertEqual(self.calls, [])
        self.assertFalse(self.output.exists())
        operation, _ = owner._operation_identity("codex", selected, str(self.output), "historical-legacy-to-selected")
        self.assertIsNone(self.service._store.setting(operation))
        independent = self.choose(task="Run a separate synthetic task.")
        independent_plan = self.prepare(independent)
        with self.fixture(independent_plan, self.inspect_and_reply), patch.object(owner, "_process") as native:
            result = self.execute(independent, independent_plan, key="independent-selected")
        self.assertEqual(result["state"], "fixture_proposal_ready")
        self.assertEqual(len(self.calls), 1)
        native.assert_not_called()

    def test_cooperative_fixture_timeout_retires_workspace_and_keeps_claim(self):
        request = self.choose()
        plan = self.prepare(request)
        observed = {}

        def stalled(prompt, *, max_response_bytes):
            self.calls.append(prompt)
            deadline = configured_selection.fixture_deadline_ms()
            observed["deadline"] = deadline
            observed["active"] = self.execute(request, plan)
            clock.side_effect = None
            clock.return_value = deadline / 1000 + 0.001
            raise TimeoutError("synthetic wait reached the fixture deadline")

        with (patch.object(configured_selection, "time", side_effect=time) as clock,
              self.fixture(plan, stalled), patch.object(owner, "_process") as native):
            with self.assertRaises(CodeSenseiError) as expired:
                self.execute(request, plan)
            self.assertEqual(expired.exception.code, "provider_deadline_expired")
            self.assertIsNone(configured_selection.fixture_deadline_ms())
            failed = self.execute(request, plan)
            with self.assertRaises(CodeSenseiError) as retry:
                self.execute(request, plan, key="second-key")
        native.assert_not_called()
        self.assertEqual(observed["active"]["native_state"], "starting")
        self.assertFalse(observed["active"]["automatic_retry_allowed"])
        self.assertEqual(retry.exception.code, "provider_already_submitted")
        operation, _ = owner._operation_identity("codex", request, str(self.output), "selected")
        reservation = self.service._store.setting(operation)
        self.assertEqual(observed["deadline"], reservation["deadline_ms"])
        claim = self.service._store.setting("configured-provider-claim:" + plan["intent_digest"])
        self.assertEqual(failed["run_id"], claim["run_id"])
        self.assertEqual(failed["state"], "failed")
        self.assertEqual(failed["error"], "provider_deadline_expired")
        self.assertEqual(failed["remote_usage"], "not_sent")
        self.assertEqual(claim["reserved_controller_submissions"], 1)
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(list(self.output.glob(".selected-workspace-*")))
        self.assertFalse((self.output / "proposed.patch").exists())

    def test_failed_starting_event_preserves_claim_and_event_history(self):
        store = self.service._store
        write = owner._write

        for published in (False, True):
            with self.subTest(published=published):
                key = f"starting-write-{published}"
                self.output = self.root / key
                request = self.choose(task=f"Synthetic {key} task.")
                plan = self.prepare(request)
                claim_key = "configured-provider-claim:" + plan["intent_digest"]

                def fail_starting(root, name, data, *, claim_key=claim_key, published=published):
                    if name == "events/0002.json" and json.loads(data)["state"] == "starting":
                        self.assertEqual(store.setting(claim_key)["reserved_controller_submissions"], 1)
                        if published:
                            write(root, name, data)
                        raise OSError("Synthetic starting event write failure.")
                    return write(root, name, data)

                with self.fixture(plan, self.inspect_and_reply), patch.object(owner, "_write", side_effect=fail_starting):
                    with self.assertRaises(CodeSenseiError) as failure:
                        self.execute(request, plan, key=key)
                    with self.assertRaises(CodeSenseiError) as retry:
                        self.execute(request, plan, key=f"{key}-retry")

                self.assertEqual(retry.exception.code, "provider_already_submitted")
                self.assertEqual(self.calls, [])
                claim = store.setting(claim_key)
                self.assertEqual(claim["reserved_controller_submissions"], 1)
                self.assertEqual(claim["remote_usage"], "not_sent")
                retained = store.setting("provider-run:" + claim["run_id"])
                events = sorted((self.output / "events").iterdir())
                self.assertEqual([entry.name for entry in events], ["0001.json", "0002.json"])
                if published:
                    self.assertEqual((failure.exception.code, failure.exception.effect_outcome),
                                     ("provider_history_conflict", "uncertain"))
                    self.assertEqual((retained["revision"], retained["state"]), (1, "preflight"))
                    self.assertEqual(json.loads(events[0].read_bytes()), retained)
                    self.assertEqual(json.loads(events[1].read_bytes())["state"], "starting")
                else:
                    self.assertEqual((failure.exception.code, failure.exception.effect_outcome),
                                     ("provider_local_io", "not_sent"))
                    self.assertEqual((retained["revision"], retained["state"], retained["controller_submissions"]),
                                     (2, "failed", 1))
                    self.assertEqual(json.loads(events[1].read_bytes()), retained)
                self.assertFalse(list(self.output.glob(".selected-workspace-*")))

    def test_unified_diff_and_sanitized_workspace_remain_manual(self):
        request = self.choose(artifact_format="unified-diff/1", private=True)
        plan = self.prepare(request)
        self.assertNotIn(REFERENCE_MAIL, plan["read_context"]["private-reference.txt"]["content"])
        inspect_prompt = partial(self.inspect_and_reply, expected_path="private-reference.txt")
        with self.fixture(plan, inspect_prompt):
            result = self.execute(request, plan)
        self.assertEqual(result["proposal"]["artifact_format"], "unified-diff/1")
        self.assertTrue(result["proposal"]["manual_application_required"])
        self.assertFalse(result["patch_applied"])
        self.assert_created_file_proposal(result)
        self.assertEqual((self.repo / "private-reference.txt").read_text(encoding="utf-8"), REFERENCE_MAIL)
        retained = {
            file for root in (Path(result["output"]), Path(result["control_root"]))
            for file in root.rglob("*") if file.is_file()
        }
        self.assertTrue(retained)
        for file in retained:
            self.assertNotIn(REFERENCE_MAIL.encode(), file.read_bytes(), file.name)

    def test_selected_proposals_enforce_approved_operations_in_both_formats(self):
        replace_fields = {"modify": {"existing.py": "value = 2\n"}, "delete": {"existing.py": None}}
        patch_fields = {
            "modify": "--- a/existing.py\n+++ b/existing.py\n@@ -1 +1 @@\n-value = 1\n+value = 2\n",
            "delete": "--- a/existing.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-value = 1\n",
        }
        for artifact_format, field, proposals in (
            ("file-replacements/1", "changes", replace_fields),
            ("unified-diff/1", "patch", patch_fields),
        ):
            for approved, proposed in (("modify", "delete"), ("delete", "modify"), ("delete", "delete")):
                with self.subTest(artifact_format=artifact_format, approved=approved, proposed=proposed):
                    example = f"{field}-{approved}-{proposed}"
                    self.output = self.root / example
                    request = self.choose(artifact_format=artifact_format, existing_operation=approved,
                                          task=f"Synthetic {example} example.")
                    plan = self.prepare(request)
                    expected_ops = {"existing.py": approved, "new.py": "create"}
                    self.assertEqual(plan["selection"]["edit_operations"], expected_ops)

                    def reply(prompt, *, max_response_bytes):
                        packet = json.loads(prompt.split(b"\n", 1)[1])
                        return canonical_bytes({"bundle_digest": packet["bundle_digest"], field: proposals[proposed]})

                    with self.fixture(plan, reply), patch.object(owner, "_process") as native:
                        if approved == proposed:
                            result = self.execute(request, plan, key=example)
                            change, = result["proposal"]["files"]
                            self.assertIsNotNone(change["before"])
                            self.assertIsNone(change["after"])
                        else:
                            with self.assertRaises(CodeSenseiError) as denied:
                                self.execute(request, plan, key=example)
                            self.assertEqual(denied.exception.code, "provider_selection_operation_denied")
                            self.assertFalse((self.output / "proposed.patch").exists())
                    native.assert_not_called()
                    self.assertFalse(list(self.output.glob(".selected-workspace-*")))
                    self.assertEqual((self.repo / "existing.py").read_text(encoding="utf-8"), ORIGINAL)

    def test_changed_base_and_substituted_plan_fail_without_claim(self):
        request = self.choose()
        plan = self.prepare(request)
        with self.fixture(plan, self.inspect_and_reply), self.assertRaises(CodeSenseiError) as substituted:
            self.execute(request, {**plan, "digest": "0" * 64})
        self.assertEqual(substituted.exception.code, "provider_approval_mismatch")
        self.git(self.repo, "commit", "--allow-empty", "-m", "Different synthetic base")
        with self.fixture(plan, self.inspect_and_reply), self.assertRaises(CodeSenseiError) as stale:
            self.execute(request, plan)
        self.assertEqual(stale.exception.code, "provider_task_base_changed")
        self.assert_no_calls()

    def test_changed_roles_invalid_path_and_feature_disabled_hold(self):
        request = self.choose()
        plan = self.prepare(request)
        for errors, altered in (
            ({"provider_selection_scope_denied"}, {**request, "writable_paths": ["existing.py"]}),
            ({"invalid_path", "unsafe_path"}, {**request, "writable_paths": [".git/config"]}),
            ({"provider_selection_invalid"}, {**request, "context_selection": None}),
        ):
            with self.subTest(errors=errors), self.assertRaises(CodeSenseiError) as denied:
                self.execute(altered, plan)
            self.assertIn(denied.exception.code, errors)
        with self.assertRaises(CodeSenseiError) as no_fixture:
            self.execute(request, plan)
        self.assertEqual(no_fixture.exception.code, "provider_selection_transport_unsupported")
        self.assert_no_calls()

    def test_workspace_and_prompt_bounds_hold_before_submission(self):
        request = self.choose()
        plan = self.prepare(request)
        with patch.object(workspace_owner, "_MAX_ENTRIES", 8), self.fixture(plan, self.inspect_and_reply):
            with self.assertRaises(CodeSenseiError) as excessive:
                self.execute(request, plan)
        self.assertEqual(excessive.exception.code, "provider_capacity_insufficient")
        with self.assertRaises(CodeSenseiError) as overflow:
            self.prepare(self.choose(max_input_bytes=1))
        self.assertEqual(overflow.exception.code, "provider_capacity_insufficient")
        self.assertFalse(self.output.exists())
        self.assert_no_calls()

    def test_generated_workspace_is_rechecked_before_send(self):
        request = self.choose()
        plan = self.prepare(request)
        original = workspace_owner.prepare_owned_workspace

        def change_snapshot(*args, **kwargs):
            receipt = original(*args, **kwargs)
            workspace = Path(kwargs["workspace"])
            workspace.chmod(0o700)
            (workspace / "unexpected").write_text("staged-file mutation", encoding="utf-8")
            return receipt

        with self.fixture(plan, self.inspect_and_reply), patch.object(
            workspace_owner, "prepare_owned_workspace", side_effect=change_snapshot
        ), self.assertRaises(CodeSenseiError) as changed:
            self.execute(request, plan)
        self.assertEqual(changed.exception.code, "provider_workspace_invalid")
        self.assertFalse(list(self.output.glob(".selected-workspace-*")))
        self.assert_no_calls()

    def test_workspace_rejects_metadata_changed_during_final_git_inventory(self):
        plan = self.prepare(self.choose())
        workspace = self.root / "projected"
        control = self.root / "workspace-control"
        workspace.mkdir(mode=0o700)
        control.mkdir(mode=0o700)
        receipt = workspace_owner.prepare_owned_workspace(plan, workspace=workspace, control_root=control)
        run_git = workspace_owner.run_bounded
        changed = []

        def observe(argv, **kwargs):
            result = run_git(argv, **kwargs)
            if "--batch-all-objects" in argv:
                config = workspace / ".git" / "config"
                config.chmod(0o600)
                config.write_bytes(config.read_bytes() + b"\n# Changed after Git read the object inventory.\n")
                config.chmod(0o400)
                changed.append(config)
            return result

        with (
            patch.object(workspace_owner, "run_bounded", side_effect=observe),
            self.assertRaises(CodeSenseiError) as refused,
        ):
            workspace_owner.verify_owned_workspace(plan, workspace=workspace, receipt=receipt)
        self.assertEqual(refused.exception.code, "provider_workspace_invalid")
        self.assertEqual(changed, [workspace / ".git" / "config"])

    def test_context_policy_and_legacy_plan_behavior(self):
        request = self.choose()
        legacy = {key: value for key, value in request.items() if key != "context_selection"}
        unselected = self.prepare(legacy)
        limited = self.prepare({**legacy, "task_limits": {"max_read_paths": 3}})
        self.assertEqual(unselected["format"], "configured-provider-task-plan/1")
        self.assertEqual(limited["format"], "configured-provider-task-plan/2")
        self.assertEqual(unselected["intent_digest"], limited["intent_digest"])
        self.assertEqual(set(unselected["read_context"]), {"omitted.txt", "reference.txt"})
        self.assertEqual(validate_plan(unselected), unselected)
        self.assertEqual(validate_plan(limited), limited)
        self.profile = self.configure(policy="include")
        plan = self.prepare(request)
        with self.fixture(plan, self.inspect_and_reply), self.assertRaises(CodeSenseiError) as context:
            self.execute(request, plan)
        self.assertEqual(context.exception.code, "provider_selection_transport_unsupported")
        with self.assertRaises(CodeSenseiError):
            self.configure(policy="exclude")
        self.assert_no_calls()

    def test_cli_prepares_selected_task_without_dispatch(self):
        request = self.choose()
        request_file = self.root / "request.json"
        request_file.write_bytes(canonical_bytes(request))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(["--state-dir", str(self.root / "state"), "--json", "prepare-provider-task",
                           "codex", "--existing-state", "--request", str(request_file)])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["data"]["format"], "configured-provider-task-plan/3")
        self.assertNotIn("omitted.txt", output.getvalue())
        self.assert_no_calls()


@unittest.skipUnless(os.name == "posix", "Workspace owner requires POSIX")
class StagedContextWireTests(unittest.TestCase):
    def test_native_render_rejects_same_sized_source_substitution(self):
        from code_sensei.staged_runner import _format_stage_prompt

        stage = "ImplementationPlanner"
        subject = {"stage": stage, "repo": "fixture", "base_commit": "a" * 40}
        source = 'caption = "café"\n'
        rows = [{"path": "sample.py", "content": source, "sha256": sha256(source.encode()).hexdigest()}]
        limit = 8192
        budget = StageInputBudget(limit)

        def project(snippets, _targets, _session, _budget):
            pages, coverage = project_source_batches(snippets)
            envelope = {
                "stage": stage,
                "subject": {"repo": subject["repo"], "base": subject["base_commit"]},
                "payload": {"source_snippets": pages, "source_coverage": coverage},
            }
            return {**envelope, "request_digest": stage_projection_digest(envelope)}

        def wire_for(envelope, provider):
            prompt = _format_stage_prompt(stage, envelope, system_instruction="Review the sample.")
            if provider == "codex":
                return prompt.encode("utf-8")
            body = _request(provider, "fixture-model", prompt, {}, output_limit=None,
                            effort=None, upstream="fixture" if provider == "openrouter" else None)
            return json.dumps(body, ensure_ascii=True, indent=2).encode("utf-8")

        for provider in ("codex", "openai", "gemini", "openrouter", "cloud-ollama"):
            with self.subTest(provider=provider):
                def render(envelope):
                    return wire_for(envelope, provider)

                packet = StagePacket(provider, budget, project, render)
                session = SanitizationSession(task_scope="fixture")
                final, _ = _project(subject, packet, session, rows, (), limit)
                self.assertEqual(final.envelope, project(rows, (), session, budget))

                def substitute(envelope):
                    replaced = source.replace("café", "bafé")
                    modified = project(
                        [{**rows[0], "content": replaced, "sha256": sha256(replaced.encode()).hexdigest()}],
                        (), session, budget,
                    )
                    rendered = wire_for(modified, provider)
                    self.assertEqual(len(rendered), len(render(envelope)))
                    return rendered

                with self.assertRaises(CodeSenseiError) as refused:
                    _project(subject, replace(packet, render=substitute), session, rows, (), limit)
                self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                                 ("context_projection_mismatch", "not_sent"))


class WorkspacePrivacyMarkerTests(unittest.TestCase):
    def test_existing_marker_blocks_export_without_loading_staged_runner(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory).resolve() / "workspace"
            run_id = "synthetic-protected-run"
            registered = workspace_checkpoint.init_code_run_workspace(
                workspace, repository_id="github:fixture/synthetic", native_run_id=run_id, subject_ref="f" * 64,
            )
            # Simulate a run admitted before the marker helper moved.
            with Store(registered["state_dir"]) as store:
                store.set_setting(f"staged-outbound-privacy:{run_id}", {"mode": "required"})

            original_import = __import__

            def guard_import(name, *args, **kwargs):
                self.assertNotIn(name, {"staged_runner", "code_sensei.staged_runner"})
                return original_import(name, *args, **kwargs)

            with (patch("builtins.__import__", side_effect=guard_import),
                  patch.object(workspace_checkpoint, "_map_staged_export") as prepare_export,
                  self.assertRaises(CodeSenseiError) as caught):
                workspace_checkpoint.export_code_run_to_workspace(workspace, run_namespace=registered["run_namespace"])
            self.assertEqual(caught.exception.code, "outbound_privacy_unsupported")
            self.assertEqual(caught.exception.message, "Protected runs cannot export through this workspace route.")
            self.assertEqual(caught.exception.exit_code, 3)
            prepare_export.assert_not_called()
