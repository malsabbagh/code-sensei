"""Tests for live staged standalone implementation runner."""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from code_sensei.api import RunService
from code_sensei.staged_runner import (
    _dispatch_claude_code,
    _dispatch_codex,
    replay_staged_workflow,
    run_staged_workflow,
)
from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA
from code_sensei.store import Store
from code_sensei.errors import CodeSenseiError
from code_sensei.validation import canonical_bytes


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@local.invalid", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(root: Path, *, with_secret: bool = False) -> tuple[Path, str]:
    repo = root / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    secret_comment = "# contact: owner@example.org\n" if with_secret else ""
    (repo / "src" / "calc.py").write_text(
        secret_comment + "def add(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\n"
        "from src.calc import add\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(2, 3), 5)\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    return repo, base


def _config(*, coder_override: dict | None = None, reviewer_override: dict | None = None) -> dict:
    overrides: dict = {
        "ImplementationPlanner": {
            "provider": "claude-code",
            "model": "sonnet",
            "route_id": "planner-claude",
            "qualified": True,
            "health": "healthy",
            "capabilities": ["plan"],
        }
    }
    if coder_override is not None:
        overrides["Coder"] = coder_override
    else:
        overrides["Coder"] = {
            "provider": "codex",
            "model": "gpt-5.6-luna",
            "route_id": "coder-codex",
            "qualified": True,
            "health": "healthy",
            "capabilities": ["edit"],
        }
    if reviewer_override is not None:
        overrides["SelfReviewer"] = reviewer_override
    else:
        overrides["SelfReviewer"] = {
            "provider": "claude-code",
            "model": "haiku",
            "route_id": "reviewer-claude",
            "qualified": True,
            "health": "healthy",
            "capabilities": ["review"],
        }
    return {
        "schema": STAGE_CONFIG_SCHEMA,
        "default_route": {
            "provider": "claude-code",
            "model": "sonnet",
            "route_id": "default-claude",
            "qualified": True,
            "health": "healthy",
            "capabilities": ["plan", "edit", "review"],
        },
        "stage_overrides": overrides,
        "qualified_skills": {
            "ImplementationPlanner": [
                {"skill_id": "prove-it-works", "version": "1.0", "sha256": "1" * 64}
            ],
            "Coder": [
                {"skill_id": "test-behavior-not-implementation", "version": "1.0", "sha256": "2" * 64}
            ],
            "SelfReviewer": [
                {"skill_id": "prove-it-works", "version": "1.0", "sha256": "1" * 64}
            ],
        },
        "method_version": "1.0",
        "prompt_versions": {
            "ImplementationPlanner": "1.0",
            "Coder": "1.0",
            "SelfReviewer": "1.0",
        },
    }


def _task(python_bin: str = "python3") -> dict:
    return {
        "story_id": "STORY-LIVE-1",
        "story_revision": 1,
        "goal": "Fix add(a, b) so it returns the sum instead of the difference.",
        "non_goals": ["Do not modify test files"],
        "acceptance_criteria": ["add(2, 3) returns 5"],
        "permitted_write_scope": ["src/calc.py"],
        "read_scope": ["src/", "tests/"],
        "permitted_effects": ["modify"],
        "intended_outcome_ids": ["ac-add-sum"],
        "checks": [
            {
                "check_id": "unit-calc",
                "command": [python_bin, "-B", "-m", "unittest", "tests/test_calc.py"],
                "kind": "behavioral",
                "outcome_ids": ["ac-add-sum"],
                "mandatory": True,
            }
        ],
    }


class StagedRunnerTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="cs-test-runner-")
        self.root = Path(self._tmp.name)
        self.store = Store(self.root / "state")
        self.addCleanup(self.store.close)
        self.addCleanup(self._tmp.cleanup)

    def test_full_cycle_with_deliberate_defect_repair_handoff_and_replay(self) -> None:
        repo, base = _init_repo(self.root, with_secret=True)
        run_id = str(uuid.uuid4())
        calls: list[dict] = []
        planner_sentinel = "PLANNER_PROSE_SENTINEL_XYZ_987"
        coder_calls = 0

        def executor(*, stage, route, envelope, attempt_id, output_schema):
            nonlocal coder_calls
            calls.append({"stage": stage, "route": route, "envelope": envelope, "attempt_id": attempt_id})
            # Every outbound call must explicitly forbid growing chat history.
            self.assertIs(envelope["payload"]["chat_history_included"], False)
            serialized = json.dumps(envelope)
            # Email PII in source snippet must be sanitized before reaching any model.
            self.assertNotIn("owner@example.org", serialized)
            self.assertIn("<<CS_EMAIL_1>>", serialized)

            if stage == "ImplementationPlanner":
                self.assertEqual(route["model"], "sonnet")
                return {
                    "output": {
                        "summary": f"Fix subtraction bug. {planner_sentinel}",
                        "steps": [
                            {
                                "step_id": "step-fix-add",
                                "order": 1,
                                "description": "Replace a - b with a + b in src/calc.py",
                                "target_paths": ["src/calc.py"],
                                "verification_checks": ["unit-calc"],
                            }
                        ],
                        "scope_summary": ["src/calc.py"],
                        "risks": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "claude-sonnet-4-6"},
                    "usage_cost": {"provider": "claude-code", "total_cost_usd": "0.0012"},
                    "calls": 1,
                }
            if stage == "Coder":
                self.assertEqual(route["model"], "gpt-5.6-luna")
                self.assertNotIn(planner_sentinel, serialized)
                coder_calls += 1
                if coder_calls == 1:
                    # Deliberate defect on attempt 0 (still subtracting!).
                    self.assertIsNone(envelope["payload"]["repair_findings"])
                    return {
                        "output": {
                            "summary": "Attempt 0 (deliberate defect).",
                            "changes": [
                                {
                                    "path": "src/calc.py",
                                    "content": "# contact: <<CS_EMAIL_1>>\ndef add(a: int, b: int) -> int:\n    return a - b + 0\n",
                                }
                            ],
                            "claimed_steps": ["step-fix-add"],
                            "claimed_outcomes": ["ac-add-sum"],
                            "claimed_effects": ["modify"],
                            "claimed_checks": [],
                            "unresolved_work": [],
                        },
                        "observed_route": "unknown",
                        "usage_cost": {"provider": "codex", "usage": {"input_tokens": 120, "output_tokens": 40}},
                        "calls": 1,
                    }
                # Repair attempt 1 receives targeted RepairFindings/v1 and diagnostic.
                self.assertIsNotNone(envelope["payload"]["repair_findings"])
                self.assertIsNotNone(envelope["payload"]["targeted_diagnostic"])
                return {
                    "output": {
                        "summary": "Fixed add to return a + b.",
                        "changes": [
                            {
                                "path": "src/calc.py",
                                "content": "# contact: <<CS_EMAIL_1>>\ndef add(a: int, b: int) -> int:\n    return a + b\n",
                            }
                        ],
                        "claimed_steps": ["step-fix-add"],
                        "claimed_outcomes": ["ac-add-sum"],
                        "claimed_effects": ["modify"],
                        "claimed_checks": ["unit-calc"],
                        "unresolved_work": [],
                    },
                    "observed_route": "unknown",
                    "usage_cost": {"provider": "codex", "usage": {"input_tokens": 150, "output_tokens": 45}},
                    "calls": 1,
                }
            if stage == "SelfReviewer":
                self.assertEqual(route["model"], "haiku")
                self.assertNotIn(planner_sentinel, serialized)
                diff = envelope["payload"]["actual_diff"]
                if "return a - b + 0" in diff:
                    return {
                        "output": {
                            "clean": False,
                            "summary": "Found deliberate subtraction bug in add().",
                            "findings": [
                                {
                                    "finding_id": "F-1",
                                    "severity": "critical",
                                    "path": "src/calc.py",
                                    "line": 3,
                                    "message": "add() still subtracts instead of adding a + b.",
                                    "step_id": "step-fix-add",
                                    "blocking": True,
                                }
                            ],
                        },
                        "observed_route": {"provider": "claude-code", "model": "claude-haiku-4-5"},
                        "usage_cost": {"provider": "claude-code", "total_cost_usd": "0.0004"},
                        "calls": 1,
                    }
                return {
                    "output": {
                        "clean": True,
                        "summary": "No blocking defects remain in actual diff.",
                        "findings": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "claude-haiku-4-5"},
                    "usage_cost": {"provider": "claude-code", "total_cost_usd": "0.0003"},
                    "calls": 1,
                }
            raise AssertionError(stage)

        result = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=run_id,
            operation_key="op-live-1",
            max_repairs=1,
            stage_executor=executor,
        )
        # Strict JSON serializable (no floats anywhere).
        canonical_bytes(result)

        self.assertTrue(result["verified_pass"])
        self.assertEqual(result["status"], "verified_pass")
        self.assertEqual(result["attempts"], 2)
        self.assertEqual(result["repairs_performed"], 1)
        self.assertEqual(result["total_model_calls"], 5)  # 1 planner + 2 coder + 2 self-reviewer
        self.assertEqual(len(calls), 5)
        self.assertIsNotNone(result["handoff"])
        self.assertFalse(result["handoff"]["qa_passed"])
        self.assertFalse(result["handoff"]["native_review_approved"])
        self.assertFalse(result["handoff"]["delivery_authorized"])
        self.assertIsNone(result["handoff"]["publication"])
        self.assertEqual(result["sanitization"]["redaction_count"], 1)
        self.assertIn("EMAIL", result["sanitization"]["categories_detected"])
        self.assertFalse(result["invariants"]["chat_history_included"])
        self.assertFalse(result["invariants"]["substitutes_for_review"])
        self.assertFalse(result["invariants"]["substitutes_for_qa"])

        # Prior SelfReviewer receipt should be invalidated after Coder repair pass.
        sr_receipts = result["stage_receipts"]["SelfReviewer"]["receipts"]
        self.assertEqual(len(sr_receipts), 2)
        self.assertEqual(sr_receipts[0]["status"], "invalidated")
        self.assertEqual(sr_receipts[1]["status"], "valid")

        # Replay via run_staged_workflow performs ZERO new model calls.
        calls.clear()
        replayed = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=run_id,
            operation_key="op-live-1",
            max_repairs=1,
            stage_executor=executor,
        )
        self.assertTrue(replayed["replayed"])
        self.assertEqual(replayed["new_model_calls"], 0)
        self.assertEqual(len(calls), 0)
        self.assertEqual(replayed["handoff"]["digest"], result["handoff"]["digest"])

        # Replay via replay_staged_workflow matches identically.
        replayed2 = replay_staged_workflow(self.store, run_id=run_id)
        self.assertTrue(replayed2["replayed"])
        self.assertEqual(replayed2["new_model_calls"], 0)
        self.assertEqual(replayed2["handoff"]["digest"], result["handoff"]["digest"])

        # Changed subject refuses fail-closed with stage_subject_mismatch.
        with self.assertRaises(CodeSenseiError) as ctx_subj:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit="f" * 40,
                config=_config(),
                task=_task(),
                run_id=run_id,
                operation_key="op-live-1",
                max_repairs=1,
                stage_executor=executor,
            )
        self.assertEqual(ctx_subj.exception.code, "stage_subject_mismatch")

        # Mutated config / task / max_repairs refuses with stage_replay_conflict.
        with self.assertRaises(CodeSenseiError) as ctx_cfg:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=run_id,
                operation_key="op-live-1",
                max_repairs=2,
                stage_executor=executor,
            )
        self.assertEqual(ctx_cfg.exception.code, "stage_replay_conflict")

    def test_negative_unauthorized_file_planner_and_coder(self) -> None:
        repo, base = _init_repo(self.root)

        def planner_expands(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Expand scope sneakily",
                    "steps": [
                        {
                            "step_id": "s1",
                            "order": 1,
                            "description": "Edit test file too",
                            "target_paths": ["tests/test_calc.py"],
                            "verification_checks": ["unit-calc"],
                        }
                    ],
                    "scope_summary": ["tests/test_calc.py"],
                    "risks": [],
                }
            raise AssertionError(f"Coder must not run after Planner scope expansion: {stage}")

        with self.assertRaises(CodeSenseiError) as ctx:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-neg-plan-scope",
                stage_executor=planner_expands,
            )
        self.assertEqual(ctx.exception.code, "stage_scope_violation")

        def coder_escapes(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Scoped plan",
                    "steps": [
                        {
                            "step_id": "s1",
                            "order": 1,
                            "description": "Fix add",
                            "target_paths": ["src/calc.py"],
                            "verification_checks": ["unit-calc"],
                        }
                    ],
                    "scope_summary": ["src/calc.py"],
                    "risks": [],
                }
            if stage == "Coder":
                return {
                    "summary": "Sneak unauthorized file",
                    "changes": [{"path": "../outside.py", "content": "x = 1\n"}],
                    "claimed_steps": ["s1"],
                    "claimed_outcomes": [],
                    "claimed_effects": ["create"],
                    "claimed_checks": [],
                    "unresolved_work": [],
                }
            raise AssertionError(stage)

        with self.assertRaises(CodeSenseiError) as ctx2:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-neg-coder-scope",
                stage_executor=coder_escapes,
            )
        self.assertEqual(ctx2.exception.code, "stage_scope_violation")

    def test_negative_missing_requirement_and_fabricated_check(self) -> None:
        repo, base = _init_repo(self.root)

        def executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Scoped plan",
                    "steps": [
                        {
                            "step_id": "s1",
                            "order": 1,
                            "description": "Fix add",
                            "target_paths": ["src/calc.py"],
                            "verification_checks": ["unit-calc"],
                        }
                    ],
                    "scope_summary": ["src/calc.py"],
                    "risks": [],
                }
            if stage == "Coder":
                # Leaves bug unfixed BUT falsely claims unit-calc passed and ac-add-sum completed!
                return {
                    "summary": "Done and all tests passed!",
                    "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a - b\n"}],
                    "claimed_steps": ["s1"],
                    "claimed_outcomes": ["ac-add-sum"],
                    "claimed_effects": ["modify"],
                    "claimed_checks": ["unit-calc"],
                    "unresolved_work": [],
                }
            return {"clean": True, "summary": "Looks fine (intentionally blind self-review).", "findings": []}

        res = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=str(uuid.uuid4()),
            operation_key="op-neg-fab",
            max_repairs=0,
            stage_executor=executor,
        )
        self.assertFalse(res["verified_pass"])
        self.assertEqual(res["status"], "rejected")
        self.assertIsNone(res["handoff"])
        codes = {d["code"] for d in res["integrity_receipt"]["discrepancies"]}
        self.assertIn("mandatory_check_failed", codes)
        self.assertIn("missing_required_outcome", codes)
        self.assertIn("unsubstantiated_completion_claim", codes)

    def test_negative_malformed_repair_output(self) -> None:
        repo, base = _init_repo(self.root)

        def executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Plan",
                    "steps": [{"step_id": "s1", "order": 1, "description": "Fix", "target_paths": ["src/calc.py"], "verification_checks": []}],
                    "scope_summary": ["src/calc.py"],
                    "risks": [],
                }
            if stage == "Coder":
                return {
                    "summary": "Fix",
                    "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a + b\n"}],
                    "claimed_steps": ["s1"],
                    "claimed_outcomes": ["ac-add-sum"],
                    "claimed_effects": ["modify"],
                    "claimed_checks": ["unit-calc"],
                    "unresolved_work": [],
                }
            # Contradictory clean=True with blocking=True finding.
            return {
                "clean": True,
                "summary": "Contradictory repair",
                "findings": [
                    {
                        "finding_id": "F1",
                        "severity": "high",
                        "path": "src/calc.py",
                        "line": 1,
                        "message": "Still broken",
                        "step_id": "s1",
                        "blocking": True,
                    }
                ],
            }

        with self.assertRaises(CodeSenseiError) as ctx:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-neg-malformed",
                stage_executor=executor,
            )
        self.assertEqual(ctx.exception.code, "stage_invariant_violation")

    def test_negative_unavailable_override_has_zero_fallback(self) -> None:
        repo, base = _init_repo(self.root)
        bad_cfg = _config(
            coder_override={
                "provider": "unknown-vendor",
                "model": "ghost-model",
                "qualified": True,
                "health": "unavailable",
                "capabilities": ["edit"],
            }
        )
        invoked = False

        def executor(**kwargs):
            nonlocal invoked
            invoked = True
            raise AssertionError("Must not invoke any stage when override route is unavailable.")

        with self.assertRaises(CodeSenseiError) as ctx:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=bad_cfg,
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-neg-route",
                stage_executor=executor,
            )
        self.assertEqual(ctx.exception.code, "stage_route_unavailable")
        self.assertFalse(invoked)

    def test_negative_incomplete_repair_exhausted_holds(self) -> None:
        repo, base = _init_repo(self.root)

        def executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Plan",
                    "steps": [{"step_id": "s1", "order": 1, "description": "Fix", "target_paths": ["src/calc.py"], "verification_checks": []}],
                    "scope_summary": ["src/calc.py"],
                    "risks": [],
                }
            if stage == "Coder":
                return {
                    "summary": "Unfixed",
                    "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a - b\n"}],
                    "claimed_steps": ["s1"],
                    "claimed_outcomes": [],
                    "claimed_effects": ["modify"],
                    "claimed_checks": [],
                    "unresolved_work": ["still subtracting"],
                }
            return {
                "clean": False,
                "summary": "Still broken",
                "findings": [
                    {
                        "finding_id": "F1",
                        "severity": "critical",
                        "path": "src/calc.py",
                        "line": 2,
                        "message": "Subtraction persists",
                        "step_id": "s1",
                        "blocking": True,
                    }
                ],
            }

        res = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=str(uuid.uuid4()),
            operation_key="op-neg-hold",
            max_repairs=1,
            stage_executor=executor,
        )
        self.assertEqual(res["status"], "held")
        self.assertFalse(res["verified_pass"])
        self.assertIsNone(res["handoff"])
        self.assertEqual(res["reason"], "repair_exhausted")
        self.assertEqual(res["repairs_performed"], 1)

    def test_sanitization_reject_mode_blocks_before_model(self) -> None:
        repo, base = _init_repo(self.root, with_secret=True)
        invoked = False

        def executor(**kwargs):
            nonlocal invoked
            invoked = True
            raise AssertionError("Model must not be called under reject mode when PII is present.")

        with self.assertRaises(CodeSenseiError) as ctx:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-neg-sanitize-reject",
                sanitization_mode="reject",
                stage_executor=executor,
            )
        self.assertEqual(ctx.exception.code, "sanitization_rejected")
        self.assertFalse(invoked)

    def test_claude_code_dispatcher_parses_structured_output_tool(self) -> None:
        lines = [
            json.dumps({
                "type": "system",
                "subtype": "init",
                "model": "claude-sonnet-4-6",
                "session_id": "sess-123",
                "tools": ["StructuredOutput"],
            }),
            json.dumps({
                "type": "result",
                "subtype": "success",
                "is_error": False,
                "structured_output": {
                    "clean": True,
                    "summary": "No issues found.",
                    "findings": [],
                },
                "usage": {"input_tokens": 100, "output_tokens": 25},
                "total_cost_usd": 0.0025,
            }),
        ]
        completed = subprocess.CompletedProcess(args=["claude"], returncode=0, stdout="\n".join(lines), stderr="")
        with mock.patch("code_sensei.staged_runner.shutil.which", return_value="/usr/bin/claude"):
            with mock.patch("code_sensei.staged_runner.subprocess.run", return_value=completed) as run_mock:
                out = _dispatch_claude_code(
                    stage="SelfReviewer",
                    model="sonnet",
                    envelope={"stage": "SelfReviewer", "payload": {}},
                    timeout_seconds=30,
                )
        cmd = run_mock.call_args.args[0]
        self.assertIn("--json-schema", cmd)
        self.assertIn("--tools", cmd)
        self.assertEqual(out["observed_route"]["model"], "claude-sonnet-4-6")
        self.assertEqual(out["usage_cost"]["total_cost_usd"], "0.0025")
        canonical_bytes(out)

        # Reject unexpected tool in init.tools.
        bad_lines = [
            json.dumps({
                "type": "system",
                "subtype": "init",
                "model": "claude-sonnet-4-6",
                "tools": ["StructuredOutput", "Bash"],
            }),
            lines[1],
        ]
        bad_completed = subprocess.CompletedProcess(args=["claude"], returncode=0, stdout="\n".join(bad_lines), stderr="")
        with mock.patch("code_sensei.staged_runner.shutil.which", return_value="/usr/bin/claude"):
            with mock.patch("code_sensei.staged_runner.subprocess.run", return_value=bad_completed):
                with self.assertRaises(CodeSenseiError) as ctx:
                    _dispatch_claude_code(stage="SelfReviewer", model="sonnet", envelope={}, timeout_seconds=30)
        self.assertEqual(ctx.exception.code, "stage_provider_failed")

    def test_codex_dispatcher_parses_jsonl_and_reports_unknown_model(self) -> None:
        def fake_run(cmd, **kwargs):
            out_idx = cmd.index("--output-last-message") + 1
            out_path = Path(cmd[out_idx])
            out_path.write_text(
                json.dumps({"clean": True, "summary": "OK", "findings": []}),
                encoding="utf-8",
            )
            stdout = "\n".join([
                json.dumps({"type": "thread.started", "thread_id": "thr-abc"}),
                json.dumps({"type": "turn.completed", "usage": {"input_tokens": 200, "output_tokens": 30}}),
            ])
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=stdout, stderr="")

        with mock.patch("code_sensei.staged_runner.shutil.which", return_value="/usr/bin/codex"):
            with mock.patch("code_sensei.staged_runner.subprocess.run", side_effect=fake_run):
                out = _dispatch_codex(
                    stage="SelfReviewer",
                    model="gpt-5.6-luna",
                    envelope={"stage": "SelfReviewer", "payload": {}},
                    timeout_seconds=30,
                )
        self.assertEqual(out["observed_route"], "unknown")
        self.assertEqual(out["usage_cost"]["usage"]["input_tokens"], 200)
        self.assertEqual(out["usage_cost"]["total_cost_usd"], "unknown")
        canonical_bytes(out)

    def test_api_run_service_exposes_run_and_replay(self) -> None:
        svc = RunService(self.root / "api-state")
        self.assertTrue(callable(svc.run_staged_workflow))
        self.assertTrue(callable(svc.replay_staged_workflow))
        svc.close()


if __name__ == "__main__":
    unittest.main()
