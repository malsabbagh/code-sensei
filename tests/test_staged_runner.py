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
from code_sensei.cli import main as cli_main
from code_sensei.process import ProcessReceipt, ProcessResult
from code_sensei.staged_runner import (
    _dispatch_claude_code,
    _dispatch_codex,
    _remove_worktree,
    _run_independent_checks,
    reconcile_staged_workflow,
    replay_staged_workflow,
    run_staged_workflow,
)
from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA, STAGE_CONFIG_SCHEMA_V2
from code_sensei.store import Store
from code_sensei.errors import CodeSenseiError
from code_sensei.validation import canonical_bytes
import io
import os
import stat
from contextlib import nullcontext, redirect_stderr, redirect_stdout


def _proc_result(stdout: str, *, exit_code: int = 0, stderr: str = "", timed_out: bool = False) -> ProcessResult:
    return ProcessResult(
        exit_code=exit_code,
        stdout=stdout.encode("utf-8"),
        stderr=stderr.encode("utf-8"),
        timed_out=timed_out,
        cancelled=False,
        termination_confirmed=True,
        group_termination_confirmed=True,
        output_limited=False,
        receipt=ProcessReceipt("inv-1", 100, 100, 99, 0, "0" * 64),
        duration_ms=5,
        output_bytes=len(stdout.encode("utf-8")),
        lifetime_backend="test",
        unaccounted_descendants=False,
    )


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

    def test_pinned_source_covers_large_file_and_late_paths(self):
        from code_sensei.staged_runner import _read_pinned_source_snippets

        repo, _ = _init_repo(self.root)
        wide = ("é" * 117_184).encode("utf-8")
        (repo / "src" / "a.txt").write_bytes(wide)
        for index in range(100):
            (repo / "src" / f"z-{index:03}.txt").write_text(str(index), encoding="utf-8")
        _git(repo, "add", "src")
        _git(repo, "commit", "-m", "Large source fixture")
        base = _git(repo, "rev-parse", "HEAD")
        (repo / "src" / "a.txt").write_bytes(b"uncommitted")
        rows = _read_pinned_source_snippets(repo, base, ["src", "src/a.txt"])
        self.assertEqual(len(rows), 102)
        self.assertEqual(rows[0]["content"].encode(), wide)
        self.assertEqual(rows[0]["sha256"], hashlib.sha256(wide).hexdigest())
        self.assertEqual(rows[-1]["content"], "99")

    def test_incomplete_source_refuses_before_any_stage(self):
        repo, _ = _init_repo(self.root)
        selected = repo / "src" / "a.txt"
        dispatch = mock.Mock(side_effect=AssertionError("no partial dispatch"))
        for raw, code in (
            (b"x" * (256 * 1024 + 1), "stage_input_capacity"),
            (b"not\x00text", "stage_source_unsupported"),
            (b"invalid \xff", "stage_source_unsupported"),
        ):
            with self.subTest(code=code, size=len(raw)):
                selected.write_bytes(raw)
                _git(repo, "add", "src")
                _git(repo, "commit", "-m", "Unsupported source fixture")
                with self.assertRaises(CodeSenseiError) as caught:
                    run_staged_workflow(
                        self.store, repository=repo, base_commit=_git(repo, "rev-parse", "HEAD"),
                        config=_config(), task=_task(), run_id=str(uuid.uuid4()),
                        operation_key=f"source-{len(raw)}", stage_executor=dispatch,
                    )
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(caught.exception.effect_outcome, "not_sent")
                dispatch.assert_not_called()

    def test_one_multibyte_source_over_the_whole_field_bound_stops_before_paging(self):
        repo, _ = _init_repo(self.root)
        raw = ("é" * 524288 + "\n").encode("utf-8")
        (repo / "src" / "large.txt").write_bytes(raw)
        _git(repo, "add", "src")
        _git(repo, "commit", "-m", "One oversized source field")
        executor = mock.Mock(side_effect=AssertionError("an incomplete request must not be sent"))
        with self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(
                self.store, repository=repo, base_commit=_git(repo, "rev-parse", "HEAD"),
                config=_config(), task=_task(), run_id=str(uuid.uuid4()),
                operation_key="whole-source-field", stage_executor=executor,
                invocation={"max_source_bytes": 2097152, "max_input_bytes": 3145728},
            )
        error = caught.exception
        self.assertEqual((error.code, error.effect_outcome), ("stage_input_capacity", "not_sent"))
        self.assertEqual(error.recovery[0]["field"], "whole_source_utf8_bytes")
        self.assertEqual(error.recovery[0]["required_bytes"], 1048577)
        self.assertEqual(error.recovery[0]["allowed_bytes"], 1048576)
        self.assertEqual(error.recovery[0]["max_source_bytes"], 2097152)
        self.assertIn("before paging", error.message)
        executor.assert_not_called()

    def test_stage_operational_fields_resolve_independently(self):
        from code_sensei.persona_workflow import explain_staged_workflow

        cfg = _config()
        cfg["schema"] = STAGE_CONFIG_SCHEMA_V2
        cfg["default_route"]["max_input_bytes"] = 600_000
        cfg["stage_overrides"]["Coder"]["timeout_seconds"] = 900
        (self.root / ".sensei.yml").write_text(
            "schema: 1\nllm:\n  default:\n    timeout_seconds: 801\n"
            "  tools:\n    code:\n      default:\n        max_source_bytes: 500000\n"
            "      stages:\n        coder:\n          timeout_seconds: 802\n"
            "          max_calls: 1\n", encoding="utf-8",
        )
        env = {"SENSEI_TIMEOUT_SECONDS": "803", "SENSEI_CODE_TIMEOUT_SECONDS": "804",
               "SENSEI_CODE_CODER_TIMEOUT_SECONDS": "3601", "SENSEI_CODE_MAX_RETRIES": "0"}
        with mock.patch.dict(os.environ, env, clear=True):
            wf = explain_staged_workflow(cfg, repository=self.root, workflow_version=2)
            plan, coder, review = [s["route"]["budget"] for s in wf["stages"]]
            self.assertEqual(plan["timeout_seconds"]["effective"], 804)
            self.assertEqual(coder["timeout_seconds"]["effective"], 3601)
            self.assertEqual(coder["max_source_bytes"]["source"], "shared.tool")
            self.assertEqual(coder["max_input_bytes"]["source"], "native.tool")
            self.assertEqual(coder["max_calls"]["effective"], 1)
            self.assertEqual(review["max_retries"]["effective"], 0)
            other = explain_staged_workflow(cfg, repository=self.root, invocation={"timeout_seconds": 3602},
                                            workflow_version=2)
            self.assertNotEqual(other["effective_workflow_digest"], wf["effective_workflow_digest"])
            budget = other["stages"][1]["route"]["budget"]
            self.assertEqual(budget["timeout_seconds"], {
                "requested": 3602, "effective": 3602, "default": 300, "source": "invocation",
            })

    def test_large_context_reaches_one_complete_planner_launch_with_opt_in(self):
        repo, _ = _init_repo(self.root)
        for n in range(5):
            (repo / "src" / f"wide{n}.txt").write_text("some fixture lines\n" * 12_000, encoding="utf-8")
        _git(repo, "add", "src")
        _git(repo, "commit", "-m", "Selected source pages")
        settings = {"max_source_bytes": 2_000_000, "max_input_bytes": 2_000_000}
        executor = mock.Mock(side_effect=RuntimeError("stop after inspection"))
        with self.assertRaisesRegex(RuntimeError, "stop after inspection"):
            run_staged_workflow(
                self.store, repository=repo, base_commit=_git(repo, "rev-parse", "HEAD"),
                config=_config(), task=_task(), run_id=str(uuid.uuid4()),
                operation_key="many-sources", stage_executor=executor, invocation=settings,
            )
        executor.assert_called_once()
        payload = executor.call_args.kwargs["envelope"]["payload"]
        seen = {row["path"] for row in payload["source_snippets"]}
        self.assertTrue({f"src/wide{n}.txt" for n in range(5)} <= seen)
        self.assertEqual(payload["source_coverage"]["files"], len(seen))
        self.assertGreater(len(payload["source_coverage"]["batches"]), 1)

    def test_prompt_limit_uses_the_complete_projected_source_not_raw_json(self):
        repo, _ = _init_repo(self.root)
        local_part = "synthetic-contact-atlas-long-sample"
        raw = f"{local_part}@example.invalid\n" * 600
        limit = 24000
        self.assertEqual(len(raw.encode()), 31200)
        self.assertGreater(len(raw.encode()), limit)
        (repo / "src" / "contacts.txt").write_text(raw, encoding="utf-8")
        _git(repo, "add", "src")
        _git(repo, "commit", "-m", "Public placeholder fixture")
        executor = mock.Mock(side_effect=RuntimeError("stop after measured prompt"))
        with self.assertRaisesRegex(RuntimeError, "stop after measured prompt"):
            run_staged_workflow(
                self.store, repository=repo, base_commit=_git(repo, "rev-parse", "HEAD"),
                config=_config(), task=_task(), run_id=str(uuid.uuid4()), operation_key="projected-budget",
                stage_executor=executor, invocation={"max_input_bytes": limit},
            )
        executor.assert_called_once()
        payload = executor.call_args.kwargs["envelope"]["payload"]
        self.assertTrue(payload["source_coverage"]["complete"])
        projected = next(r for r in payload["source_snippets"] if r["path"] == "src/contacts.txt")
        self.assertNotIn("example.invalid", projected["content"])
        self.assertEqual(len(projected["content"].splitlines()), 600)

    def test_wire_limit_applies_after_whole_source_projection(self):
        from code_sensei.staged_runner import _format_stage_prompt, _packet_budget
        from code_sensei.staged_workflow import _build_envelope
        from code_sensei.validation import MAX_STAGE_WIRE_BYTES, stage_wire_bytes

        content = "\n" * 800000
        snippets = [{"path": f"file{i}", "content": content,
                     "sha256": hashlib.sha256(content.encode()).hexdigest()} for i in range(6)]
        payload = {"source_snippets": snippets, "chat_history_included": False}
        self.assertLess(sum(len(s["content"].encode()) for s in snippets), MAX_STAGE_WIRE_BYTES)
        self.assertGreater(len(json.dumps(payload).encode()), MAX_STAGE_WIRE_BYTES)

        def project(full):
            for index, item in enumerate(full["source_snippets"]):
                self.assertEqual(item["content"], content)
                item["content"] = f"projected {index}"
            return full

        args = dict(stage="ImplementationPlanner", subject={}, upstream=[], payload=payload, input_version=2)
        envelope = _build_envelope(**args, sanitizer=project)
        self.assertEqual(envelope["payload"]["source_coverage"]["files"], 6)
        self.assertLess(len(stage_wire_bytes(envelope)), MAX_STAGE_WIRE_BYTES)
        with self.assertRaises(CodeSenseiError) as overflow:
            _build_envelope(**args, sanitizer=lambda full: full)
        self.assertEqual(overflow.exception.code, "stage_input_capacity")
        detail = overflow.exception.recovery[0]
        self.assertEqual(detail["field"], "stage_wire_bytes")
        self.assertEqual(detail["allowed_bytes"], MAX_STAGE_WIRE_BYTES)
        self.assertGreater(detail["required_bytes"], 9600000)
        self.assertFalse(detail["complete"])
        route = {"budget": {"max_input_bytes": {"effective": 7500000}}}
        runtime = {"prompt_text": "π instruction"}
        budget = _packet_budget(args["stage"], route, runtime)
        with self.assertRaises(CodeSenseiError) as framed:
            _build_envelope(**args, sanitizer=lambda full: full, _packet_budget=budget)
        prompt = _format_stage_prompt(args["stage"], {}, system_instruction=runtime["prompt_text"])
        expected = detail["required_bytes"] + len(prompt.encode()) - 2
        recovery = framed.exception.recovery[0]
        self.assertEqual((recovery["field"], recovery["required_bytes"], recovery["allowed_bytes"]),
                         ("max_input_bytes", expected, 7500000))

    def test_source_preflight_cannot_overestimate_reused_outbound_labels(self):
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_evidence import StageInputBudget
        from code_sensei.staged_workflow import _build_envelope, preflight_source_input
        from code_sensei.validation import stage_wire_size

        labels = [f"item{i}@example.invalid" for i in range(10)]
        text = "\n".join(labels + [labels[-1]] * 200)
        rows = [{"path": "src/fixture", "content": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}]
        for stage, advisory in (("ImplementationPlanner", False), ("Coder", False), ("Audit", True)):
            with self.subTest(stage=stage):
                outbound = SanitizationSession(task_scope="outbound")
                outbound.sanitize_text(labels[-1], path_label="earlier-stage")
                payload = {"chat_history_included": False}
                if advisory:
                    payload["projected_reads"] = {"source.snippets": rows}
                else:
                    payload["source_snippets" if stage == "ImplementationPlanner" else "read_context"] = rows
                args = dict(stage=stage, is_advisory=advisory, input_version=2, subject={}, upstream=[],
                            payload=payload, sanitizer=outbound)
                actual = _build_envelope(**args)
                self.assertIn("<<CS_EMAIL_1>>", json.dumps(actual))
                limit = stage_wire_size(actual)
                self.assertEqual(_build_envelope(**args, _packet_budget=StageInputBudget(limit)), actual)
                with self.assertRaises(CodeSenseiError) as exc:
                    _build_envelope(**args, _packet_budget=StageInputBudget(limit - 1))
                self.assertEqual(exc.exception.code, "stage_input_capacity")
                preflight_source_input(stage, rows, is_advisory=advisory,
                                       sanitizer=SanitizationSession(task_scope="preview"),
                                       budget=StageInputBudget(limit, lower_bound=True))

    def test_preview_cannot_charge_a_bare_value_already_masked_in_task_metadata(self):
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_evidence import StageInputBudget
        from code_sensei.staged_workflow import _build_envelope, preflight_source_input
        from code_sensei.validation import stage_wire_size

        value = "ordinary synthetic fixture value"
        text = (value + "\n") * 100
        rows = [{"path": "src/file", "content": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}]
        live = SanitizationSession(task_scope="outbound")
        live.sanitize_text(f'password = "{value}"', path_label="earlier-stage")
        packet = _build_envelope(stage="Coder", subject={}, upstream=[], input_version=2, sanitizer=live,
                                 payload={"read_context": rows, "chat_history_included": False})
        self.assertNotIn(value, json.dumps(packet))
        preflight_source_input("Coder", rows, is_advisory=False,
                               sanitizer=SanitizationSession(task_scope="preview"),
                               budget=StageInputBudget(stage_wire_size(packet), lower_bound=True))

    def test_preview_accepts_short_utf8_lines_near_page_boundary_with_seeded_session(self):
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_evidence import DEFAULT_SOURCE_BYTES, StageInputBudget
        from code_sensei.staged_workflow import _build_envelope, preflight_source_input
        from code_sensei.validation import stage_wire_size

        short_line = "café αβ\n"
        # Fill just past one page boundary using short literal UTF-8 lines that preflight retains.
        count = (DEFAULT_SOURCE_BYTES // len(short_line.encode("utf-8"))) + 10
        text = short_line * count
        rows = [{"path": "src/short.txt", "content": text, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}]
        live = SanitizationSession(task_scope="outbound")
        for idx in range(5):
            live.sanitize_text(f"seed{idx}@example.invalid", path_label="earlier-stage")
        actual = _build_envelope(
            stage="Coder", subject={}, upstream=[], input_version=2, sanitizer=live,
            payload={"read_context": rows, "chat_history_included": False},
        )
        self.assertGreater(len(actual["payload"]["source_coverage"]["batches"]), 1)
        preflight_source_input(
            "Coder", rows, is_advisory=False,
            sanitizer=SanitizationSession(task_scope="preview"),
            budget=StageInputBudget(stage_wire_size(actual), lower_bound=True),
        )

    def test_coder_source_alone_can_block_before_planner_without_raw_size_guess(self):
        repo, _ = _init_repo(self.root)
        raw = ("π line\n" * 6000).encode()
        (repo / "src" / "complete.txt").write_bytes(raw)
        _git(repo, "add", "src")
        _git(repo, "commit", "-m", "Complete source must fit downstream reader")
        cfg = _config()
        cfg["schema"] = STAGE_CONFIG_SCHEMA_V2
        cfg["stage_overrides"]["Coder"]["max_input_bytes"] = 24000
        executor = mock.Mock(side_effect=AssertionError("unexpected planner launch"))
        run_id = str(uuid.uuid4())
        with self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(
                self.store, repository=repo, base_commit=_git(repo, "rev-parse", "HEAD"), config=cfg, task=_task(),
                run_id=run_id, operation_key="downstream-budget", stage_executor=executor,
            )
        self.assertEqual(caught.exception.code, "stage_input_capacity")
        detail = caught.exception.recovery[0]
        self.assertEqual((detail["stage"], detail["field"], detail["allowed_bytes"]),
                         ("Coder", "max_input_bytes", 24000))
        self.assertGreater(detail["required_bytes"], len(raw))
        self.assertTrue(detail["lower_bound"])
        executor.assert_not_called()

    def test_stage_limits_fail_before_launch_and_turns_follow_the_profile(self):
        from code_sensei.persona_workflow import explain_staged_workflow

        cfg = _config()
        cfg["stage_overrides"]["ImplementationPlanner"]["provider_options"] = {"claude-code": {"max_turns": 7}}
        wf = explain_staged_workflow(cfg, workflow_version=2)
        limits = [row["route"]["budget"] for row in wf["stages"]]
        self.assertEqual(limits[0]["max_turns"]["effective"], 7)
        self.assertNotIn("max_turns", limits[1])
        self.assertEqual(limits[2]["max_turns"]["effective"], 3)
        repo, base = _init_repo(self.root)
        executor = mock.Mock(side_effect=AssertionError("unexpected launch"))
        for index, (limits, error) in enumerate((
            ({"max_calls": 0}, "stage_call_capacity"),
            ({"max_input_bytes": 1}, "stage_input_capacity"),
            ({"max_output_tokens": 1024}, "llm_route_incompatible"),
            ({"max_retries": -1}, "llm_route_invalid"),
            ({"max_input_bytes": True}, "llm_route_invalid"),
        )):
            with self.subTest(limits=limits), self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(
                    self.store, repository=repo, base_commit=base, config=cfg, task=_task(),
                    run_id=str(uuid.uuid4()), operation_key=f"capacity-{index}", stage_executor=executor,
                    invocation=limits,
                )
            self.assertEqual(caught.exception.code, error)
        executor.assert_not_called()

    def test_completed_stage_rejects_different_input_or_finish_reason(self):
        from code_sensei.staged_runner import _completion, _read_completed_wire

        wire_sha = self.store.put_blob(b'{"clean":true,"findings":[],"summary":"clean"}')["sha256"]
        fp = "a" * 64
        entry = {"wire_blob_sha": wire_sha, **_completion(fp, wire_sha, "end_turn")}
        self.assertEqual(_read_completed_wire(self.store, entry, fp)[0]["findings"], [])
        qualified = "structured_output.tool_use"
        saved = {**entry, **_completion(fp, wire_sha, qualified)}
        self.assertEqual(_read_completed_wire(self.store, saved, fp)[1], qualified)
        with self.assertRaises(CodeSenseiError) as bare:
            _read_completed_wire(self.store, {**entry, **_completion(fp, wire_sha, "tool_use")}, fp)
        self.assertEqual(bare.exception.code, "stage_output_incomplete")
        for change, expected in (({}, "b" * 64), ({"finish_reason": "length"}, fp),
                                 ({"completion_digest": "0"*64}, fp)):
            with self.assertRaises(CodeSenseiError):
                _read_completed_wire(self.store, {**entry, **change}, expected)

    def test_source_paging_stops_before_appending_a_row_over_the_wire_limit(self):
        from code_sensei import staged_evidence as evidence
        from code_sensei.errors import CodeSenseiError

        content = "é" * 4
        rows = [{"content": content, "path": str(i), "sha256": "a" * 64} for i in range(3)]
        with mock.patch.object(evidence, "MAX_STAGE_WIRE_BYTES", 16), mock.patch.object(
            evidence, "projected_utf8_pages", wraps=evidence.projected_utf8_pages,
        ) as pages:
            with self.assertRaises(CodeSenseiError) as failure:
                evidence.project_source_batches(rows)
            self.assertEqual(failure.exception.code, "stage_input_capacity")
            self.assertTrue(failure.exception.recovery[0]["lower_bound"])
            self.assertEqual(pages.call_count, 2)
        with mock.patch.object(evidence, "MAX_STAGE_WIRE_BYTES", 16):
            with self.assertRaises(CodeSenseiError) as staged_failure:
                evidence.project_source_batches(rows, stage="Coder", max_input_bytes=10)
            detail = staged_failure.exception.recovery[0]
            self.assertEqual((detail["field"], detail["stage"], detail["lower_bound"], detail["allowed_bytes"]),
                             ("max_input_bytes", "Coder", True, 10))

    def test_stage_budget_separates_raw_source_limit_from_wire_ceiling(self):
        from code_sensei.llm_routing import SelectedRoute
        from code_sensei.staged_evidence import stage_budget
        from code_sensei.validation import MAX_STAGE_WIRE_BYTES

        raw_ok = SelectedRoute(
            provider="openai", model="synthetic", provider_source="native.stage", model_source="native.stage",
            operational={"max_source_bytes": (MAX_STAGE_WIRE_BYTES + 1024, "invocation")},
        )
        budget = stage_budget(raw_ok, launches=1)
        self.assertEqual(budget["max_source_bytes"]["effective"], MAX_STAGE_WIRE_BYTES + 1024)
        from code_sensei.staged_evidence import MAX_RETAINED_SOURCE_BYTES

        raw_capped = SelectedRoute(
            provider="openai", model="synthetic", provider_source="native.stage", model_source="native.stage",
            operational={"max_source_bytes": (MAX_RETAINED_SOURCE_BYTES + 1024, "invocation")},
        )
        capped = stage_budget(raw_capped, launches=1)["max_source_bytes"]
        self.assertEqual(capped["requested"], MAX_RETAINED_SOURCE_BYTES + 1024)
        self.assertEqual(capped["effective"], MAX_RETAINED_SOURCE_BYTES)
        wire_bad = SelectedRoute(
            provider="openai", model="synthetic", provider_source="native.stage", model_source="native.stage",
            operational={"max_input_bytes": (MAX_STAGE_WIRE_BYTES + 1, "invocation")},
        )
        with self.assertRaises(CodeSenseiError) as caught:
            stage_budget(wire_bad, launches=1)
        self.assertEqual(caught.exception.code, "stage_input_capacity")

    def test_read_pinned_sources_enforces_peak_retained_source_ceiling_before_reading(self):
        from code_sensei import staged_evidence as evidence

        repo, _ = _init_repo(self.root)
        (repo / "src" / "a.txt").write_text("x" * 20, encoding="utf-8")
        (repo / "src" / "b.txt").write_text("y" * 20, encoding="utf-8")
        _git(repo, "add", "src")
        _git(repo, "commit", "-m", "Two small files")
        head = _git(repo, "rev-parse", "HEAD")
        real_git = evidence.git

        def no_cat_file(repo_path, *args, **kwargs):
            if args and args[0] == "cat-file":
                raise AssertionError("must reject before reading blobs")
            return real_git(repo_path, *args, **kwargs)

        with (mock.patch.object(evidence, "MAX_RETAINED_SOURCE_BYTES", 30),
              mock.patch.object(evidence, "git", side_effect=no_cat_file)):
            with self.assertRaises(CodeSenseiError) as caught:
                evidence.read_pinned_sources(repo, head, ["src/a.txt", "src/b.txt"], max_source_bytes=1024)
        self.assertEqual(caught.exception.code, "stage_input_capacity")
        self.assertEqual(caught.exception.recovery[0]["field"], "max_retained_source_bytes")

    def test_retained_evidence_verifier_checks_store_blob_and_meta(self):
        from code_sensei.staged_runner import _retained_evidence_verifier, _retain_check_diagnostics

        report = {
            "schema": "sensei.code.assertion-failure/1.0", "check_id": "chk-1", "outcome_ids": ["O1"],
            "expected": {"messages": ["ok"]}, "observed": {"messages": ["bad"]},
        }
        meta = {"chk-1": {"classification": "repairable_product_failure", "mandatory": True,
                          "reason": "assertion_report", "excerpt": "", "assertion_data": report}}
        _retain_check_diagnostics(self.store, meta, task_scope="verify-retained")
        sha = meta["chk-1"]["diagnostic_sha256"]
        verifier = _retained_evidence_verifier(self.store, meta)
        self.assertTrue(verifier({"check_id": "chk-1", "diagnostic_sha256": sha}))
        self.assertFalse(verifier({"check_id": "chk-1", "diagnostic_sha256": "0" * 64}))
        self.assertFalse(verifier({"check_id": "unknown", "diagnostic_sha256": sha}))
        meta["chk-1"]["mandatory"] = False
        self.assertFalse(verifier({"check_id": "chk-1", "diagnostic_sha256": sha}))

    def test_check_diagnostic_capacity_preserves_observation_and_blocks_repair(self):
        from code_sensei.staged_runner import _ASSERTION_REPORT, _run_independent_checks_with_diagnostics

        repo, _ = _init_repo(self.root)
        script = repo / "tests" / "fail_report.py"
        script.write_text(
            "import json\n"
            "print(json.dumps({'schema': 'sensei.code.assertion-failure/1.0', 'check_id': 'chk-cap', "
            "'outcome_ids': ['O1'], 'expected': 1, 'observed': 2}))\n"
            "raise SystemExit(1)\n", encoding="utf-8",
        )
        _git(repo, "add", "tests/fail_report.py")
        _git(repo, "commit", "-m", "Failing assertion report")
        head = _git(repo, "rev-parse", "HEAD")
        tree = _git(repo, "rev-parse", "HEAD^{tree}")
        checks = [{
            "check_id": "chk-cap", "kind": "test", "phase": "candidate", "mandatory": True,
            "outcome_ids": ["O1"], "command": ["python3", "tests/fail_report.py"],
            "repair_evidence": _ASSERTION_REPORT,
        }]
        with mock.patch(
            "code_sensei.staged_runner._retain_check_diagnostics",
            side_effect=CodeSenseiError("document_too_large", "expanded past limit"),
        ):
            obs, meta = _run_independent_checks_with_diagnostics(
                repo, checks, phase="candidate", commit=head, tree=tree, diagnostic_store=self.store,
            )
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0]["check_id"], "chk-cap")
        self.assertEqual(meta["chk-cap"]["classification"], "nonrepairable_product_failure")
        self.assertEqual(meta["chk-cap"]["reason"], "assertion_evidence_capacity")

    def test_assertion_failure_evidence_rejects_non_object_json(self):
        from code_sensei.staged_runner import _ASSERTION_REPORT, _assertion_failure_evidence

        chk = {"check_id": "chk-1", "outcome_ids": ["O1"], "repair_evidence": _ASSERTION_REPORT}
        for raw in (b"null", b"[{}]", b"[]", b"123"):
            with self.subTest(raw=raw):
                self.assertEqual(
                    _assertion_failure_evidence(chk, entry=None, exit_code=1, stdout=raw, stderr=b""),
                    (None, None),
                )
        for fake in (None, [{}]):
            with self.subTest(decoded=fake), mock.patch(
                "code_sensei.staged_runner.loads_stage_wire", return_value=fake,
            ):
                self.assertEqual(
                    _assertion_failure_evidence(chk, entry=None, exit_code=1, stdout=b"{}", stderr=b""),
                    (None, None),
                )

    def test_source_batches_cover_one_request_with_no_duplicate_bytes(self):
        from code_sensei.staged_evidence import project_source_batches

        files = {"a": "first\n", "b": "ب" * 160_001, "c": "", "d": "last\n"}
        snippets = [
            {"path": path, "content": body, "sha256": hashlib.sha256(body.encode()).hexdigest()}
            for path, body in files.items()
        ]
        pieces, manifest = project_source_batches(snippets)
        self.assertTrue(manifest["complete"])
        self.assertEqual(manifest["files"], 4)
        self.assertEqual(manifest["source_bytes"], sum(len(t.encode()) for t in files.values()))
        self.assertGreater(len(manifest["batches"]), 1)
        self.assertEqual(
            [i for b in manifest["batches"] for i in range(b["start"], b["stop"])],
            list(range(len(pieces))),
        )
        for path, content in files.items():
            selected = [piece for piece in pieces if piece["path"] == path]
            self.assertTrue(selected)
            self.assertEqual("".join(row["content"] for row in selected), content)
            self.assertTrue(all(row["sha256"] == hashlib.sha256(row["content"].encode()).hexdigest() for row in selected))
        self.assertEqual(manifest, project_source_batches(snippets)[1])
        changed = copy.deepcopy(snippets)
        changed[-1]["content"] = "new"
        self.assertNotEqual(manifest["digest"], project_source_batches(changed)[1]["digest"])

    def test_native_qualification_omission_preserves_original_replay_identity(self):
        from code_sensei.staged_workflow import validate_stage_config
        from code_sensei.validation import digest

        repo, base = _init_repo(self.root)
        config = _config()
        config["named_routes"] = {"other": {"provider": "codex", "model": "other"}}
        named = [config["default_route"], config["stage_overrides"]["Coder"], config["named_routes"]["other"]]
        for i, route in enumerate(named):
            route["profile_id"] = f"native-{i}"
            route["qualified"] = True
        # Prior receipts normalized an omitted flag to true. That shape is
        # still needed when matching a historical native-only operation.
        expected = digest(validate_stage_config(config), exclude_digest=False)
        for route in named:
            del route["qualified"]
        with mock.patch("code_sensei.staged_runner._check_replay", return_value={"replayed": True}) as check:
            result = run_staged_workflow(
                self.store, repository=repo, base_commit=base, config=config, task=_task(),
                run_id=str(uuid.uuid4()), operation_key="original-native-qualification",
            )
        self.assertTrue(result["replayed"])
        self.assertEqual(check.call_args.kwargs["config_digest"], expected)

    def test_explicit_reasoning_requires_exact_stage_capability(self):
        from code_sensei.llm_routing import CodeRouteOverrides
        from code_sensei.staged_workflow import resolve_stage_route
        config = _config()
        coder = config["stage_overrides"]["Coder"]
        chosen = CodeRouteOverrides.load(environ={"SENSEI_CODE_CODER_REASONING": "xhigh"})
        with self.assertRaises(CodeSenseiError) as caught:
            resolve_stage_route(config, "Coder", routing=chosen)
        self.assertEqual(caught.exception.code, "llm_route_incompatible")
        self.assertEqual(caught.exception.effect_outcome, "not_sent")
        coder["capabilities"].append("reasoning:xhigh")
        resolved = resolve_stage_route(config, "Coder", routing=chosen)
        self.assertEqual(resolved["requested_route"]["reasoning"], "xhigh")
        self.assertEqual(resolved["requested_route"]["native_reasoning_effort"], "xhigh")
        coder["capabilities"].append("reasoning:off")
        off = CodeRouteOverrides.load(environ={"SENSEI_CODE_CODER_REASONING": "off"})
        with self.assertRaises(CodeSenseiError) as unsupported:
            resolve_stage_route(config, "Coder", routing=off)
        self.assertEqual(unsupported.exception.code, "llm_route_incompatible")

    def test_new_staged_pair_cannot_inherit_former_capabilities(self):
        repo, base = _init_repo(self.root)
        config = _config()
        (repo / ".sensei.yml").write_text(
            "schema: 1\nllm:\n  tools:\n    code:\n      stages:\n"
            "        coder: {provider: codex, model: another-coder}\n",
            encoding="utf-8",
        )
        with mock.patch("code_sensei.staged_runner._invoke_stage") as dispatch:
            with self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(
                    self.store, repository=repo, base_commit=base, config=config, task=_task(),
                    run_id=str(uuid.uuid4()), operation_key="missing-exact-capability",
                )
        dispatch.assert_not_called()
        self.assertEqual(caught.exception.code, "stage_route_unavailable")

    @unittest.skipUnless(os.name == "posix", "native stage process ownership requires POSIX")
    def test_held_native_cli_protocols_with_counted_fixture_and_checkpoint_replay(self):
        import sys
        from code_sensei.process import fingerprint

        # No PATH search or operator profile can open this gate. The private
        # test binding selects a synthetic executable for the real argv and
        # output decoders. No native vendor login is used.
        launcher = """
import json, sys
from pathlib import Path

def opt(name):
    return sys.argv[sys.argv.index(name)+1]

if PROVIDER == "muse":
    session = opt("--session-id")
    model = opt("--model")
    assert opt("--provider") == "meta"
    assert opt("--reasoning-effort") == "high"
    assert opt("--max-model-steps") == "1"
    assert opt("--permission-profile") == ":read-only"
    assert {"--disable-shell", "--disable-write", "--no-foreign-personal-context"} <= set(sys.argv)
    header = Path(opt("--prompt-file")).read_text()
    received_schema = json.loads(Path(opt("--output-schema")).read_text())
else:
    assert opt("--output-format") == "json"
    assert opt("-p") == "Use the supplied stdin context only. Return one JSON object matching the supplied stage schema."
    model = opt("--model")
    header = sys.stdin.read()
    received_schema = json.loads(header.rsplit("\\nJSON output schema:\\n", 1)[1])
stage = json.JSONDecoder().raw_decode(header.split("STAGE_INPUT_ENVELOPE_JSON:\\n", 1)[1])[0]["stage"]
assert model == (REVIEW_MODEL if stage == "SelfReviewer" else MODEL)
stage_schemas = json.loads(Path(__file__).with_name("stage-schemas.json").read_text())
assert received_schema == stage_schemas[stage]
with (Path(__file__).parent / "launches").open("a") as f:
    f.write(stage + "\\n")
outputs = {
 "ImplementationPlanner": {"summary":"Fix addition","scope_summary":["src/calc.py"],"risks":[],
   "steps":[{"step_id":"fix-add","description":"Add operands","order":1,"target_paths":["src/calc.py"],
             "verification_checks":["unit-calc"]}]},
 "protocol-advice": {"summary":"Check addition","notes":["Use existing unit check"],"risks":[],"constraints":[],
                     "questions":[],"limitations":[]},
 "Coder": {"summary":"Add operands","changes":[{"path":"src/calc.py","content":"def add(a: int, b: int) -> int:\\n    return a + b\\n"}],
           "claimed_steps":["fix-add"],"claimed_outcomes":["ac-add-sum"],"claimed_effects":["modify"],
           "claimed_checks":[],"unresolved_work":[]},
 "SelfReviewer": {"summary":"Addition implemented","clean":True,"findings":[]},
}
if stage == "Coder" and (Path(__file__).parent / "mutate-code-capture").exists():
    outputs[stage]["changes"][0]["content"] += "# " + "sk-" + "fixtureonlynotacredential" + "\\n"
result = json.dumps(outputs[stage])
if PROVIDER == "muse":
    run = {"kind":"run","id":"synthetic-test-run"}
    base = {"schema_version":1,"stream":{"kind":"session","id":session}}
    print(json.dumps(base | {"sequence":1,"payload_type":"session.run.linked","payload":{"run_stream":run}}))
    print(json.dumps(base | {"sequence":2,"payload_type":"run.terminal.completed","payload":{
        "kind":"run_terminal","terminal":"completed","run_stream":run,"text": result,"model":model,
    }}))
else:
    print(json.dumps({"response":result,"stats":{
        "models":{model:{"api":{"totalRequests":1,"totalErrors":0},"tokens":{"prompt":32,"candidates":16}}},
        "tools":{"totalCalls":0,"byName":{}},"files":{"totalLinesAdded":0,"totalLinesRemoved":0},
    }}))
if stage == "Coder" and (Path(__file__).parent / "exit-nonzero").exists():
    raise SystemExit(7)
"""
        from code_sensei.persona_workflow import ADVISORY_OUTPUT_WIRE_SCHEMA, DEFAULT_RECIPE_ID, OVERLAY_SCHEMA, explain_staged_workflow
        from code_sensei.staged_runner import STAGE_OUTPUT_SCHEMAS

        class Crash(BaseException):
            pass

        for provider, model, error in (
            ("gemini-cli", "example/synthetic-plan@v1", "stage_route_unavailable"),
            ("muse", "example/synthetic-plan@v1", "provider_context_exclusion_unsupported"),
        ):
            with self.subTest(provider=provider):
                root = self.root / provider
                root.mkdir()
                repo, base = _init_repo(root)
                fixture = root / "fixture-cli"
                review_model = "example/synthetic-review@v2+test"
                fixture.write_text(f"#!{sys.executable}\nPROVIDER = {provider!r}\nMODEL = {model!r}\n"
                                   f"REVIEW_MODEL = {review_model!r}\n" + launcher)
                fixture.chmod(0o700)
                (root / "stage-schemas.json").write_text(json.dumps({
                    **STAGE_OUTPUT_SCHEMAS, "protocol-advice": ADVISORY_OUTPUT_WIRE_SCHEMA,
                }))
                launches = root / "launches"
                route = {
                    "provider": provider, "model": model, "profile_id": provider + "-fixture",
                    "qualified": True, "route_mode": "live_provider",
                    "capabilities": ["plan", "edit", "review", "structured_output"]
                                    + (["reasoning:high"] if provider == "muse" else []),
                    **({"reasoning": "high"} if provider == "muse" else {}),
                }
                cfg = {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route,
                       "stage_overrides": {"SelfReviewer": dict(route, model=review_model,
                                                               profile_id=provider + "-review-fixture")}}
                overlay = {
                    "schema": OVERLAY_SCHEMA, "recipe": DEFAULT_RECIPE_ID,
                    "add": [{"id": "protocol-advice", "before": "Coder", "kind": "advisory/1",
                             "reads": ["prepared.acceptance"], "deliver_to": "Coder.advice"}],
                }
                for legacy_version in (1, 2):
                    with self.assertRaises(CodeSenseiError) as legacy_err:
                        explain_staged_workflow(cfg, overlay=overlay, workflow_version=legacy_version)
                    self.assertEqual(legacy_err.exception.code, "stage_projection_invalid")
                    self.assertIn("workflow_version=3", str(legacy_err.exception))
                desc = explain_staged_workflow(cfg, overlay=overlay, workflow_version=3)
                self.assertEqual(desc["schema"], "sensei.code.effective-workflow/3.0")
                self.assertTrue(all(s["route"]["cli_live_admission"] == "held" for s in desc["stages"]))
                self.assertEqual({s["id"]: s["route"]["model"] for s in desc["stages"]}, {
                    "ImplementationPlanner": model, "protocol-advice": model,
                    "Coder": model, "SelfReviewer": review_model,
                })
                self.assertEqual(desc["invariants"]["calls_performed"], 0)
                kwargs = dict(repository=repo, base_commit=base, config=cfg, task=_task(),
                              run_id=str(uuid.uuid4()), operation_key="native", max_repairs=0, overlay=overlay)
                with Store(root / "state") as store, self.assertRaises(CodeSenseiError) as caught:
                    run_staged_workflow(store, **kwargs)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome), (error, "not_sent"))
                self.assertFalse(launches.exists())

                def stop(event, _entry):
                    if event == "after_result_before_receipt:Coder":
                        raise Crash

                with mock.patch("code_sensei.staged_cli.native_cli_binding", return_value=(str(fixture), fingerprint(fixture))):
                    with Store(root / "state") as store, self.assertRaises(Crash):
                        run_staged_workflow(store, **kwargs, _checkpoint_hook=stop)
                self.assertEqual(launches.read_text().splitlines(),
                                 ["ImplementationPlanner", "protocol-advice", "Coder"])
                # With Coder retained, this recovery still owes a mandatory
                # SelfReviewer. The real held binder must refuse that call.
                with Store(root / "state") as store, self.assertRaises(CodeSenseiError) as blocked:
                    reconcile_staged_workflow(store, **kwargs)
                self.assertEqual((blocked.exception.code, blocked.exception.effect_outcome), (error, "not_sent"))
                self.assertEqual(launches.read_text().splitlines(),
                                 ["ImplementationPlanner", "protocol-advice", "Coder"])
                with (mock.patch("code_sensei.staged_cli.native_cli_binding",
                                 return_value=(str(fixture), fingerprint(fixture))),
                      Store(root / "state") as store):
                    result = reconcile_staged_workflow(store, **kwargs)
                self.assertTrue(result["verified_pass"], result)
                self.assertEqual(result["new_model_calls"], 1)
                self.assertEqual(launches.read_text().splitlines(),
                                 ["ImplementationPlanner", "protocol-advice", "Coder", "SelfReviewer"])
                self.assertEqual(_git(repo, "diff", "--name-only", base, result["subject"]["candidate_commit"]),
                                 "src/calc.py")
                self.assertFalse(result["handoff"]["delivery_authorized"])
                receipt = result["stage_receipts"]["Coder"]["receipts"][-1]
                self.assertEqual(receipt["requested_route"]["model"], model)
                self.assertEqual(receipt["observed_route"], "unknown")
                reviewer_receipt = result["stage_receipts"]["SelfReviewer"]["receipts"][-1]
                self.assertEqual(reviewer_receipt["requested_route"]["model"], review_model)
                self.assertEqual(reviewer_receipt["observed_route"], "unknown")
                with Store(root / "state") as store, mock.patch(
                    "code_sensei.staged_cli.native_cli_binding", side_effect=AssertionError("must not resolve or relaunch")
                ):
                    for _ in range(2):
                        replay = replay_staged_workflow(store, run_id=kwargs["run_id"])
                        self.assertEqual(replay["new_model_calls"], 0)
                        self.assertEqual(replay["handoff"]["digest"], result["handoff"]["digest"])
                self.assertEqual(len(launches.read_text().splitlines()), 4)

                # Valid typed JSON is not a successful observation if the
                # process exits nonzero or the supervisor has to redact it.
                expected_launches = 4
                for marker, code in (("mutate-code-capture", "stage_output_incomplete"),
                                     ("exit-nonzero", "stage_provider_failed")):
                    with self.subTest(provider=provider, terminal=marker):
                        control = root / marker
                        control.touch()
                        output = root / f"candidate-{marker}"
                        other = kwargs | {"run_id": str(uuid.uuid4()), "operation_key": marker,
                                          "worktree_output": output}
                        with (mock.patch("code_sensei.staged_cli.native_cli_binding",
                                         return_value=(str(fixture), fingerprint(fixture))),
                              Store(root / "state") as store, self.assertRaises(CodeSenseiError) as held):
                            run_staged_workflow(store, **other)
                        control.unlink()
                        self.assertEqual((held.exception.code, held.exception.effect_outcome), (code, "unknown"))
                        self.assertNotIn("fixtureonlynotacredential", str(held.exception))
                        self.assertEqual(launches.read_text().splitlines()[expected_launches:],
                                         ["ImplementationPlanner", "protocol-advice", "Coder"])
                        expected_launches += 3
                        self.assertFalse(output.exists())
                        with (mock.patch("code_sensei.staged_cli.native_cli_binding",
                                         side_effect=AssertionError("must not relaunch the held request")),
                              Store(root / "state") as store):
                            for _ in range(2):
                                quarantined = reconcile_staged_workflow(store, **other)
                                self.assertEqual(quarantined["held_stage"], "attempt:0")
                                self.assertEqual(quarantined["acknowledgment_state"], "unknown")
                                self.assertEqual(quarantined["next_safe_action"], "hold")
                                self.assertEqual(quarantined["new_model_calls"], 0)
                        self.assertEqual(len(launches.read_text().splitlines()), expected_launches)
                        self.assertFalse(output.exists())

                # A receipt-only recovery after the final result must not
                # require an executable or authorize any additional launch.
                receipt_only = kwargs | {"run_id": str(uuid.uuid4()), "operation_key": "final-receipt",
                                         "worktree_output": None}

                def stop_final(event, _entry):
                    if event == "after_result_before_receipt:SelfReviewer":
                        raise Crash

                with (mock.patch("code_sensei.staged_cli.native_cli_binding",
                                 return_value=(str(fixture), fingerprint(fixture))),
                      Store(root / "state") as store, self.assertRaises(Crash)):
                    run_staged_workflow(store, **receipt_only, _checkpoint_hook=stop_final)
                expected_launches += 4
                self.assertEqual(len(launches.read_text().splitlines()), expected_launches)
                with (mock.patch("code_sensei.staged_cli.native_cli_binding",
                                 side_effect=AssertionError("receipt-only recovery has no executable binding")),
                      Store(root / "state") as store):
                    recovered = reconcile_staged_workflow(store, **receipt_only)
                self.assertTrue(recovered["verified_pass"], recovered)
                self.assertEqual(recovered["new_model_calls"], 0)
                self.assertEqual(len(launches.read_text().splitlines()), expected_launches)

                # A retained native planner does not require rebinding when
                # the remaining stages can run on other selected adapters.
                mixed_config = _config()
                mixed_config["schema"] = STAGE_CONFIG_SCHEMA_V2
                mixed_config["stage_overrides"]["ImplementationPlanner"] = route
                mixed = dict(repository=repo, base_commit=base, config=mixed_config, task=_task(),
                             run_id=str(uuid.uuid4()), operation_key="retained-native-plan", max_repairs=0)

                def stop_after_native_plan(event, _entry):
                    if event == "after_result_before_receipt:ImplementationPlanner":
                        raise Crash

                with (mock.patch("code_sensei.staged_cli.native_cli_binding",
                                 return_value=(str(fixture), fingerprint(fixture))),
                      Store(root / "state") as store, self.assertRaises(Crash)):
                    run_staged_workflow(store, **mixed, _checkpoint_hook=stop_after_native_plan)
                self.assertEqual(launches.read_text().splitlines()[expected_launches:], ["ImplementationPlanner"])
                coder_wire = {"summary": "Add operands",
                              "changes": [{"path": "src/calc.py", "content": "def add(a, b):\n    return a + b\n"}],
                              "claimed_steps": ["fix-add"], "claimed_outcomes": ["ac-add-sum"],
                              "claimed_effects": ["modify"], "claimed_checks": [], "unresolved_work": []}
                reviewer_wire = {"summary": "Addition implemented", "clean": True, "findings": []}
                with (mock.patch("code_sensei.staged_cli.native_cli_binding",
                                 side_effect=AssertionError("retained native planner must not be rebound")),
                      mock.patch("code_sensei.staged_runner._dispatch_codex",
                                 return_value={"output": coder_wire, "observed_route": "unknown",
                                               "usage_cost": "unknown", "calls": 1}) as coder,
                      mock.patch("code_sensei.staged_runner._dispatch_claude_code",
                                 return_value={"output": reviewer_wire, "observed_route": "unknown",
                                               "usage_cost": "unknown", "calls": 1}) as reviewer,
                      Store(root / "state") as store):
                    mixed_finished = reconcile_staged_workflow(store, **mixed)
                self.assertTrue(mixed_finished["verified_pass"], mixed_finished)
                self.assertEqual(mixed_finished["new_model_calls"], 2)
                self.assertEqual(coder.call_args.kwargs["stage"], "Coder")
                self.assertEqual(reviewer.call_args.kwargs["stage"], "SelfReviewer")
                self.assertEqual(len(launches.read_text().splitlines()), expected_launches + 1)

    def test_v3_explanation_requires_exact_held_metadata_only_for_native_previews(self):
        from importlib.resources import files
        from jsonschema import Draft202012Validator
        from code_sensei.persona_workflow import explain_staged_workflow

        schema = files("code_sensei.resources").joinpath("schemas/v2.14/effective-workflow-v3.schema.json")
        validator = Draft202012Validator(json.loads(schema.read_text()))
        variants = (("gemini-cli", "example/fixture@revision-1", "gemini.cli.headless-json.v1"),
                    ("muse", "example/fixture@revision-2+test", "muse.cli.staged-jsonl.v1"))
        for i, (provider, model, profile) in enumerate(variants):
            route = {"provider": provider, "model": model, "profile_id": "synthetic-preview",
                     "qualified": True, "route_mode": "live_provider", "capabilities": ["plan", "edit", "review"]}
            if provider == "muse":
                route["reasoning"] = "high"
                route["capabilities"].append("reasoning:high")
            doc = explain_staged_workflow({"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route},
                                          workflow_version=3)
            validator.validate(doc)
            self.assertEqual(doc["stages"][0]["route"]["cli_profile"], profile)
            mutations = ["missing_hold", "missing_profile", "swapped_profile", "unknown_profile",
                         "ordinary_route", "unnamed", "unqualified", "local_mode", "output_tokens", "turn_limit",
                         "null_timeout", "zero_timeout",
                         "missing_model", "model_with_newline", "model_with_flag", "model_too_long",
                         "api_profile", "api_upstream"]
            mutations += (["missing_effort", "unsupported_effort", "missing_effort_capability", "conflicting_reasoning"]
                          if provider == "muse" else ["unexpected_effort"])
            for mutation in mutations:
                with self.subTest(provider=provider, mutation=mutation):
                    changed = copy.deepcopy(doc)
                    wire = changed["stages"][0]["route"]
                    if mutation == "missing_hold":
                        wire.pop("cli_live_admission")
                    elif mutation == "missing_profile":
                        wire.pop("cli_profile")
                    elif mutation == "swapped_profile":
                        wire["cli_profile"] = variants[1-i][2]
                    elif mutation == "unknown_profile":
                        wire["cli_profile"] = "unknown.protocol"
                    elif mutation == "ordinary_route":
                        wire["provider"] = "claude-code"
                    elif mutation == "unnamed":
                        wire.pop("profile_id")
                    elif mutation == "unqualified":
                        wire["qualified"] = False
                    elif mutation == "local_mode":
                        wire["route_mode"] = "deterministic_local"
                    elif mutation == "output_tokens":
                        wire["budget"]["max_output_tokens"]["requested"] = 12
                    elif mutation == "turn_limit":
                        wire["budget"]["max_turns"] = {
                            "requested": 5, "effective": 5, "default": 5, "source": "default",
                        }
                    elif mutation in ("null_timeout", "zero_timeout"):
                        wire["budget"]["timeout_seconds"]["effective"] = None if mutation == "null_timeout" else 0
                    elif mutation == "missing_model":
                        wire.pop("model")
                    elif mutation == "model_with_newline":
                        wire["model"] += "\n"
                    elif mutation == "model_with_flag":
                        wire["model"] = "-fixture"
                    elif mutation == "model_too_long":
                        wire["model"] = "x" * 257
                    elif mutation == "api_profile":
                        wire["api_profile"] = "openai.responses.v1"
                    elif mutation == "api_upstream":
                        wire["api_upstream"] = "deepseek"
                    elif mutation == "missing_effort":
                        wire.pop("native_reasoning_effort")
                    elif mutation == "unsupported_effort":
                        wire["native_reasoning_effort"] = "unsupported"
                    elif mutation == "missing_effort_capability":
                        wire["capabilities"].remove("reasoning:high")
                    elif mutation == "conflicting_reasoning":
                        wire["reasoning"] = "low"
                    else:
                        wire["native_reasoning_effort"] = "high"
                    self.assertFalse(validator.is_valid(changed))
        for non_held_version in (1, 2, 3):
            explain_staged_workflow(_config(), workflow_version=non_held_version)
        validator.validate(explain_staged_workflow(_config(), workflow_version=3))
        mixed_cfg = {
            "schema": STAGE_CONFIG_SCHEMA_V2,
            "default_route": {
                "provider": "openrouter",
                "model": "deepseek/deepseek-chat",
                "profile_id": "openrouter.chat.text.v1",
                "provider_options": {"openrouter": {"upstream": "deepseek"}},
                "qualified": True,
                "route_mode": "live_provider",
                "capabilities": ["plan", "edit", "review"],
            },
            "stage_overrides": {
                "SelfReviewer": {
                    "provider": "gemini-cli",
                    "model": "example/fixture@revision-1",
                    "profile_id": "synthetic-preview",
                    "qualified": True,
                    "route_mode": "live_provider",
                    "capabilities": ["review"],
                },
            },
        }
        for legacy_version in (1, 2):
            with self.assertRaises(CodeSenseiError) as legacy_err:
                explain_staged_workflow(mixed_cfg, workflow_version=legacy_version)
            self.assertEqual(legacy_err.exception.code, "stage_projection_invalid")
            self.assertIn("workflow_version=3", str(legacy_err.exception))
        mixed_doc = explain_staged_workflow(mixed_cfg, workflow_version=3)
        validator.validate(mixed_doc)
        api_stages = [row for row in mixed_doc["stages"] if row["id"] != "SelfReviewer"]
        self.assertTrue(api_stages)
        for row in api_stages:
            self.assertEqual(row["route"]["api_profile"], "openrouter.chat.text.v1")
            self.assertEqual(row["route"]["api_upstream"], "deepseek")
        reviewer_stage = next(row for row in mixed_doc["stages"] if row["id"] == "SelfReviewer")
        self.assertEqual(reviewer_stage["route"]["cli_profile"], "gemini.cli.headless-json.v1")
        self.assertEqual(reviewer_stage["route"]["cli_live_admission"], "held")

    def test_staged_native_explicit_output_token_limit_refuses_before_any_launch(self):
        repo, base = _init_repo(self.root)
        for provider, model in (("gemini-cli", "gemini-2.5-flash"), ("muse", "muse-wonder-full-1.0")):
            route = {"provider": provider, "model": model, "profile_id": "synthetic-held-reviewer",
                     "qualified": True, "route_mode": "live_provider", "capabilities": ["review"]}
            if provider == "muse":
                route["reasoning"] = "high"
                route["capabilities"].append("reasoning:high")
            cfg = _config()
            cfg["schema"] = STAGE_CONFIG_SCHEMA_V2
            for source in ("stage", "invocation"):
                if source == "stage":
                    cfg["stage_overrides"]["SelfReviewer"] = route | {"max_output_tokens": 12}
                    invocation = None
                else:
                    cfg = {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route | {
                        "capabilities": [*route["capabilities"], "plan", "edit"],
                    }}
                    invocation = {"max_output_tokens": 12}
                with (self.subTest(route=provider, source=source),
                      mock.patch("code_sensei.staged_runner._invoke_stage") as any_stage,
                      mock.patch("code_sensei.staged_cli.native_cli_binding") as native_binding,
                      self.assertRaises(CodeSenseiError) as refused):
                    run_staged_workflow(self.store, repository=repo, base_commit=base, config=cfg,
                                        task=_task(), run_id=str(uuid.uuid4()),
                                        operation_key="unsupported-token-budget", invocation=invocation)
                self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                                 ("llm_route_incompatible", "not_sent"))
                self.assertIn("max_output_tokens", str(refused.exception))
                any_stage.assert_not_called()
                native_binding.assert_not_called()

    def test_held_mandatory_native_cli_later_stage_blocks_runnable_planner(self):
        from code_sensei.staged_cli import preflight_cli_route

        repo, base = _init_repo(self.root)
        cfg = _config()
        cfg["stage_overrides"]["SelfReviewer"] = {
            "provider": "gemini-cli", "model": "gemini-2.5-flash", "profile_id": "synthetic-native",
            "qualified": True, "route_mode": "live_provider", "capabilities": ["review"],
        }
        with (mock.patch("code_sensei.staged_runner._dispatch_claude_code") as earlier,
              mock.patch("code_sensei.staged_runner.preflight_cli_route", wraps=preflight_cli_route) as preflight,
              self.assertRaises(CodeSenseiError) as caught):
            run_staged_workflow(self.store, repository=repo, base_commit=base, config=cfg,
                                task=_task(), run_id=str(uuid.uuid4()), operation_key="late-held-cli")
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("stage_route_unavailable", "not_sent"))
        preflight.assert_called_once_with("gemini-cli")
        earlier.assert_not_called()

    def test_reconcile_later_held_cli_prevents_earlier_runnable_coder_or_advisory(self):
        from code_sensei.persona_workflow import DEFAULT_RECIPE_ID, OVERLAY_SCHEMA
        from code_sensei.staged_cli import preflight_cli_route
        from code_sensei.staged_runner import _execute_advisory_stage

        class Crash(BaseException):
            pass

        repo, base = _init_repo(self.root)
        cfg = _config()
        cfg["stage_overrides"]["SelfReviewer"] = {
            "provider": "gemini-cli", "model": "gemini-2.5-flash", "profile_id": "synthetic-native",
            "qualified": True, "route_mode": "live_provider", "capabilities": ["review"],
        }

        def executor(*, stage, **_):
            self.assertEqual(stage, "ImplementationPlanner")
            return {"summary": "Fix addition", "scope_summary": ["src/calc.py"], "risks": [],
                    "steps": [{"step_id": "fix-add", "description": "Add operands", "order": 1,
                               "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}]}

        advisory_id = "pending-advice"
        advisory_overlay = {
            "schema": OVERLAY_SCHEMA, "recipe": DEFAULT_RECIPE_ID,
            "add": [{"id": advisory_id, "before": "Coder", "kind": "advisory/1",
                     "reads": ["prepared.acceptance"], "deliver_to": "Coder.advice",
                     "optional": True, "route": dict(cfg["stage_overrides"]["Coder"],
                                                    capabilities=["structured_output"])}],
        }
        for pending_stage, overlay in (("Coder", None), (advisory_id, advisory_overlay)):
            with self.subTest(pending_stage=pending_stage):
                kwargs = dict(repository=repo, base_commit=base, config=cfg, task=_task(),
                              run_id=str(uuid.uuid4()), operation_key=f"mixed-held-resume-{pending_stage}",
                              overlay=overlay)

                def stop(event, _entry):
                    if event == f"before_launch:{pending_stage}":
                        raise Crash(event)

                with self.assertRaisesRegex(Crash, f"before_launch:{pending_stage}"):
                    run_staged_workflow(self.store, **kwargs, stage_executor=executor, _checkpoint_hook=stop)

                with (mock.patch("code_sensei.staged_runner._dispatch_codex",
                                 side_effect=AssertionError("held reviewer must block earlier Codex dispatch")) as earlier,
                      mock.patch("code_sensei.staged_runner._dispatch_claude_code",
                                 side_effect=AssertionError("retained planner must replay without dispatch")) as planner,
                      mock.patch("code_sensei.staged_runner._execute_advisory_stage",
                                 wraps=_execute_advisory_stage) as advisory,
                      mock.patch("code_sensei.staged_runner.preflight_cli_route", wraps=preflight_cli_route) as preflight,
                      self.assertRaises(CodeSenseiError) as caught):
                    reconcile_staged_workflow(self.store, **kwargs)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("stage_route_unavailable", "not_sent"))
                preflight.assert_called_once_with("gemini-cli")
                earlier.assert_not_called()
                planner.assert_not_called()
                if overlay is not None:
                    advisory.assert_called_once()
                    advisory_call = advisory.call_args.kwargs
                    self.assertEqual(advisory_call["stage_spec"]["id"], advisory_id)
                    self.assertEqual(advisory_call["runtime_info"]["resolved_route"]["provider"], "codex")

    def test_native_cli_decoders_hold_on_extra_route_or_incomplete_terminal(self):
        from code_sensei.staged_cli import _parse_gemini, _parse_muse

        model = "gemini-2.5-flash"
        headless = {"response": '{"clean":true}', "stats": {
            "models": {model: {"api": {"totalRequests": 1, "totalErrors": 0}, "tokens": {"prompt": 3}}},
            "tools": {"totalCalls": 0, "totalSuccess": 0, "totalFail": 0, "byName": {}},
            "files": {"totalLinesAdded": 0, "totalLinesRemoved": 0},
        }}
        self.assertEqual(_parse_gemini(json.dumps(headless).encode(), model), ({"clean": True}, {"input_tokens": 3}))
        for mutation in (
            "extra_model", "wrong_model", "retry", "tool", "tool_success", "tool_fail", "tool_bool", "tool_tokens",
            "deleted_files", "unknown_tool_metric", "unknown_token_metric", "roles", "error", "malformed",
        ):
            value = copy.deepcopy(headless)
            if mutation == "extra_model":
                value["stats"]["models"]["other-model"] = {}
            elif mutation == "wrong_model":
                value["stats"]["models"]["other-model"] = value["stats"]["models"].pop(model)
            elif mutation == "retry":
                value["stats"]["models"][model]["api"]["totalRequests"] = 2
            elif mutation == "tool":
                value["stats"]["tools"]["totalCalls"] = 1
            elif mutation == "tool_success":
                value["stats"]["tools"]["totalSuccess"] = 1
            elif mutation == "tool_fail":
                value["stats"]["tools"]["totalFail"] = 1
            elif mutation == "tool_bool":
                value["stats"]["tools"]["totalSuccess"] = False
            elif mutation == "tool_tokens":
                value["stats"]["models"][model]["tokens"]["tool"] = 8
            elif mutation == "deleted_files":
                value["stats"]["files"]["deletedFiles"] = ["src/calc.py"]
            elif mutation == "unknown_tool_metric":
                value["stats"]["tools"]["unrecognized"] = 0
            elif mutation == "unknown_token_metric":
                value["stats"]["models"][model]["tokens"]["unrecognized"] = 0
            elif mutation == "roles":
                value["stats"]["models"][model]["roles"] = {"unexpected": {"totalRequests": 1}}
            elif mutation == "error":
                value["error"] = {}
            else:
                value["response"] = '{"clean":'
            with self.subTest(mutation=mutation), self.assertRaises(CodeSenseiError):
                _parse_gemini(json.dumps(value).encode(), model)
        session = "test-session"
        frames = [
            {"sequence": 1, "payload_type": "session.run.linked", "payload": {
                "run_stream": {"kind": "run", "id": "bound-run"},
            }},
            {"sequence": 2, "payload_type": "run.terminal.completed", "payload": {
                "run_stream": {"kind": "run", "id": "bound-run"}, "kind": "run_terminal",
                "terminal": "completed", "text": '{"clean":true}',
            }},
        ]

        def stream(rows):
            return b"".join(canonical_bytes({"schema_version": 1, "stream": {"kind": "session", "id": session}}
                                            | row) + b"\n" for row in rows)

        complete = stream(frames)
        self.assertEqual(_parse_muse(complete, session, "muse-wonder-full-1.0"), {"clean": True})
        self.assertEqual(_parse_muse(complete.replace(b"\n", b"\r\n"), session, "muse-wonder-full-1.0"),
                         {"clean": True})
        missing_prefix = stream([dict(frames[0], sequence=7), dict(frames[1], sequence=8)])
        missing_middle = stream([frames[0], dict(frames[1], sequence=3)])
        for gap, incomplete_frames in (("prefix", missing_prefix), ("middle", missing_middle)):
            with self.subTest(gap=gap):
                with self.assertRaises(CodeSenseiError) as incomplete:
                    _parse_muse(incomplete_frames, session, "muse-wonder-full-1.0")
                self.assertEqual((incomplete.exception.code, incomplete.exception.effect_outcome),
                                 ("stage_output_incomplete", "unknown"))
        for malformed in (complete.replace(b"\n", b"\r", 1), complete + b"\n",
                          complete.replace(b"\n", b"\n\n", 1)):
            with self.assertRaises(CodeSenseiError):
                _parse_muse(malformed, session, "muse-wonder-full-1.0")
        for raw in (stream(frames[:1]), stream(frames)[:-1], stream(frames + [dict(frames[1], sequence=3)])):
            with self.assertRaises(CodeSenseiError):
                _parse_muse(raw, session, "muse-wonder-full-1.0")
        with self.assertRaises(CodeSenseiError):
            _parse_muse(stream(frames), "different-session", "muse-wonder-full-1.0")
        for terminal_stream in ("missing", None, {"kind": "run", "id": "different-run"}):
            rows = copy.deepcopy(frames)
            if terminal_stream == "missing":
                del rows[1]["payload"]["run_stream"]
            else:
                rows[1]["payload"]["run_stream"] = terminal_stream
            with self.subTest(terminal_stream=terminal_stream), self.assertRaises(CodeSenseiError):
                _parse_muse(stream(rows), session, "muse-wonder-full-1.0")
        for mutation in ("empty_run", "blank_run", "link_fields", "terminal_fields", "unknown_frame_fields",
                         "wrong_model"):
            rows = copy.deepcopy(frames)
            if mutation in {"empty_run", "blank_run"}:
                for row in rows:
                    row["payload"]["run_stream"]["id"] = "" if mutation == "empty_run" else "  "
            elif mutation == "link_fields":
                rows[0]["payload"]["unexpected"] = "link-effect"
            elif mutation == "terminal_fields":
                rows[1]["payload"]["unexpected"] = "terminal-effect"
            elif mutation == "wrong_model":
                rows[1]["payload"]["model"] = "example/different@r2"
            else:
                rows[1]["unexpected"] = {"status": "other"}
            with self.subTest(mutation=mutation), self.assertRaises(CodeSenseiError):
                _parse_muse(stream(rows), session, "muse-wonder-full-1.0")
        delta = {"sequence": 2, "payload_type": "run.output.delta", "payload": {"text": "unbound"}}
        for event in (delta, dict(delta, payload=delta["payload"] | {"run_stream": {"kind": "run", "id": "bound-run"}})):
            with self.assertRaises(CodeSenseiError):
                _parse_muse(stream([frames[0], event, dict(frames[1], sequence=3)]), session, "muse-wonder-full-1.0")

    def test_native_cli_staging_failure_is_proven_not_sent(self):
        from code_sensei.staged_cli import dispatch_stage_cli

        with (mock.patch("code_sensei.staged_cli.native_cli_binding", return_value=("synthetic", "fingerprint")),
              mock.patch("code_sensei.staged_cli._check_pin"),
              mock.patch("code_sensei.staged_cli.Path.write_bytes", side_effect=OSError("synthetic staging failure")),
              mock.patch("code_sensei.staged_cli.run_bounded") as launch,
              self.assertRaises(CodeSenseiError) as caught):
            dispatch_stage_cli("muse", "muse-wonder-full-1.0", "synthetic", {},
                               timeout_seconds=2, max_input_bytes=256, effort="high")
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("stage_provider_staging_failed", "not_sent"))
        launch.assert_not_called()

    def test_staged_api_privacy_projects_content_and_rebinds_wire_metadata(self):
        from types import SimpleNamespace

        from code_sensei import staged_api
        from code_sensei.outbound_privacy import outbound_privacy
        from code_sensei.staged_evidence import DEFAULT_SOURCE_BYTES, StageInputBudget
        from code_sensei.staged_runner import _dispatch_api
        from code_sensei.staged_workflow import _build_envelope
        from code_sensei.validation import stage_projection_digest

        stage = "ImplementationPlanner"
        source_path = "src/protocol.py"
        canary = "fixture-private-content"
        alias = "[redacted]"
        proof = "a" * 64
        output = {
            "summary": "Plan", "scope_summary": [source_path], "risks": [],
            "steps": [{"step_id": "edit", "description": "Edit", "order": 1,
                       "target_paths": [source_path], "verification_checks": []}],
        }

        def project(value):
            if isinstance(value, dict):
                return {key: project(item) for key, item in value.items()}
            if isinstance(value, list):
                return [project(item) for item in value]
            if isinstance(value, str):
                replacement = value.replace(canary, alias)
                if value == source_path or value == proof or value.startswith("For each file concatenate"):
                    return "invalid replacement"
                return replacement
            return value

        def sanitize(packet, *, native_action):
            self.assertEqual(native_action, "continue")
            return project(packet) if "instruction" in packet else packet

        def require_clean(packet, *, policy, native_action):
            self.assertNotIn(canary, json.dumps(packet))

        def refuse_path(packet, *, policy, native_action):
            require_clean(packet, policy=policy, native_action=native_action)
            if source_path in json.dumps(packet):
                raise ValueError("synthetic refusal for an immutable path")

        def send(provider, model, request, **kwargs):
            self.assertIsNotNone(kwargs.get("privacy_seal"))
            return json.dumps({
                "object": "response", "status": "completed", "model": model,
                "output": [{"type": "message", "role": "assistant", "status": "completed",
                            "content": [{"type": "output_text", "text": json.dumps(output)}]}],
            }).encode()

        for version in (1, 2):
            with self.subTest(version=version):
                line = canary + "\n"
                content = canary if version == 1 else line * (DEFAULT_SOURCE_BYTES // len(line) + 1)
                source_sha = hashlib.sha256(content.encode()).hexdigest()
                envelope = _build_envelope(
                    stage=stage, input_version=version, sanitizer=None,
                    _packet_budget=StageInputBudget(compact_coverage=True),
                    subject={"repo": "fixture/repo", "base": "b" * 40, "head": None},
                    upstream=[{"artifact_id": "fixture", "artifact_digest": proof, "projection_digest": proof}],
                    payload={
                        "goal": canary, "permitted_write_scope": [source_path], "chat_history_included": False,
                        "qualified_skills": [{"skill_id": "fixture", "version": "1", "sha256": proof}],
                        "source_snippets": [{"path": source_path, "content": content, "sha256": source_sha}],
                    },
                )
                original = copy.deepcopy(envelope)
                backend = SimpleNamespace(sanitize=sanitize)
                with (mock.patch.object(staged_api, "_credential", return_value="fixture-only-token"),
                      mock.patch.object(staged_api, "_exchange", side_effect=send) as transport,
                      outbound_privacy(nullcontext(backend), require_clean=require_clean)):
                    _dispatch_api(provider="openai", stage=stage, model="fixture-model", envelope=envelope,
                                  timeout_seconds=2)
                wire = transport.call_args.args[2]["input"]
                final = json.loads(wire.split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
                self.assertEqual(envelope, original)
                self.assertEqual(final["upstream"], original["upstream"])
                self.assertEqual(final["subject"], original["subject"])
                self.assertEqual(final["payload"]["permitted_write_scope"], [source_path])
                claimed_digest = final.pop("request_digest")
                self.assertNotEqual(claimed_digest, original["request_digest"])
                self.assertEqual(claimed_digest, stage_projection_digest(final))
                payload = final["payload"]
                self.assertEqual(payload["goal"], alias)
                self.assertEqual(payload["qualified_skills"], original["payload"]["qualified_skills"])
                rows = payload["source_snippets"]
                safe_content = content.replace(canary, alias)
                self.assertEqual("".join(row["content"] for row in rows), safe_content)
                for row in rows:
                    self.assertEqual(row["path"], source_path)
                    self.assertEqual(row["sha256"], hashlib.sha256(row["content"].encode()).hexdigest())
                if version == 2:
                    coverage = payload["source_coverage"]
                    self.assertEqual(coverage["assembly"], original["payload"]["source_coverage"]["assembly"])
                    self.assertEqual(coverage["source_bytes"], len(safe_content.encode()))
                    self.assertEqual(coverage["entries"], [{
                        "start": 0, "stop": len(rows), "bytes": len(safe_content.encode()), "source_sha256": source_sha,
                        "projected_sha256": hashlib.sha256(safe_content.encode()).hexdigest(),
                    }])
                    self.assertEqual(coverage["batches"], [
                        {"start": 0, "stop": len(rows), "bytes": len(safe_content.encode())},
                    ])
                    self.assertLess(len(rows), len(original["payload"]["source_snippets"]))
                    self.assertEqual(coverage["digest"], stage_projection_digest(
                        {key: item for key, item in coverage.items() if key != "digest"}
                    ))

                with (mock.patch.object(staged_api, "_credential", return_value="fixture-only-token"),
                      mock.patch.object(staged_api, "_exchange") as transport,
                      outbound_privacy(nullcontext(backend), require_clean=refuse_path),
                      self.assertRaises(CodeSenseiError) as caught):
                    _dispatch_api(provider="openai", stage=stage, model="fixture-model", envelope=envelope,
                                  timeout_seconds=2)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("outbound_privacy_unavailable", "not_sent"))
                transport.assert_not_called()

    def test_plain_api_records_prelaunch_staging_failure_as_not_sent(self):
        from code_sensei import staged_api
        from code_sensei.staged_runner import _ckpt_key

        repo, base = _init_repo(self.root)
        route = {
            "provider": "openai", "model": "gpt-6.2-sol",
            "profile_id": staged_api.API_ROUTES["openai"].profile,
            "qualified": True, "route_mode": "live_provider", "capabilities": ["plan", "edit", "review"],
        }
        config = {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route}
        run_id = str(uuid.uuid4())
        directory = mock.Mock(side_effect=OSError("synthetic staging failure"))
        with (
            mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-fixture-credential"}),
            mock.patch.object(staged_api, "tempfile", mock.Mock(TemporaryDirectory=directory)),
            mock.patch.object(staged_api, "run_bounded") as owner,
            self.assertRaises(CodeSenseiError) as caught,
        ):
            run_staged_workflow(self.store, repository=repo, base_commit=base, config=config, task=_task(),
                                run_id=run_id, operation_key="plain-api-staging")

        directory.assert_called_once()
        owner.assert_not_called()
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("stage_provider_staging_failed", "not_sent"))
        with Store(self.root / "state") as reopened:
            journal = reopened.setting(_ckpt_key(run_id))
        stage = journal["stages"]["plan"]
        self.assertEqual(
            (stage["acknowledgment_state"], stage["execution_state"], stage["effect_certainty"],
             stage["next_safe_action"], stage["dispatched"]),
            ("not_sent", "not_started", "not_sent", "hold", False),
        )
        self.assertEqual(stage["reason"], "stage_provider_staging_failed")
        self.assertEqual(journal["counters"]["model_calls"], 0)

    def test_standalone_privacy_api_staging_and_cleanup_have_distinct_checkpoints(self):
        from code_sensei import staged_api
        from code_sensei.outbound_privacy import outbound_privacy
        from code_sensei.process import ProcessBoundaryError
        from code_sensei.staged_runner import _ckpt_key

        repo, base = _init_repo(self.root)
        route = {
            "provider": "openai", "model": "gpt-6.2-sol",
            "profile_id": staged_api.API_ROUTES["openai"].profile,
            "qualified": True, "route_mode": "live_provider", "capabilities": ["plan", "edit", "review"],
        }
        config = {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route}

        def complete_owner(*_args, on_spawn, _capture_private_output, **_options):
            outcome = _proc_result("200\n{}")
            on_spawn(outcome.receipt)
            _capture_private_output(outcome.stdout, outcome.stderr)
            return outcome

        def refuse_release(*_args, on_spawn, **_options):
            nonlocal grant_current
            grant_current = False
            with self.assertRaises(CodeSenseiError) as refused:
                on_spawn(_proc_result("").receipt)
            self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                             ("outbound_privacy_grant_changed", "not_sent"))
            raise ProcessBoundaryError(
                "Synthetic owner kept the release gate closed.",
                code=refused.exception.code, effect_outcome="not_sent",
            )

        for cleanup, code, disposition, expected in (
            ("before_owner", "stage_provider_staging_failed", "not_sent",
             ("not_sent", "not_started", "not_sent", "hold", False)),
            ("closed_gate", "stage_provider_cleanup_failed", "not_sent",
             ("not_sent", "not_started", "not_sent", "hold", False)),
            ("after_release", "stage_provider_cleanup_failed", "unknown",
             ("dispatched_unacknowledged", "running", "unknown", "reconcile", True)),
        ):
            with self.subTest(cleanup=cleanup):
                grant_current = True
                backend = mock.Mock()
                backend.sanitize.side_effect = lambda packet, *, native_action: packet
                temporary_directory = mock.MagicMock()
                if cleanup == "before_owner":
                    temporary_directory.side_effect = OSError("synthetic staging failure")
                else:
                    temporary_directory.return_value.__enter__.return_value = str(self.root)
                    temporary_directory.return_value.__exit__.side_effect = OSError("synthetic cleanup failure")
                run = refuse_release if cleanup == "closed_gate" else complete_owner
                run_id = str(uuid.uuid4())

                with (
                    mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-fixture-credential"}),
                    mock.patch.object(staged_api, "tempfile", mock.Mock(TemporaryDirectory=temporary_directory)),
                    mock.patch.object(staged_api, "run_bounded", side_effect=run) as owner,
                    outbound_privacy(nullcontext(backend), require_clean=mock.Mock(return_value=None),
                                     authorize=lambda _channel, _destination: grant_current),
                    self.assertRaises(CodeSenseiError) as caught,
                ):
                    run_staged_workflow(
                        self.store, repository=repo, base_commit=base, config=config,
                        task=_task(), run_id=run_id, operation_key=f"api-staging-{run_id}",
                    )
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome), (code, disposition))
                self.assertEqual(owner.call_count, int(cleanup != "before_owner"))
                with Store(self.root / "state") as persisted:
                    stage = persisted.setting(_ckpt_key(run_id))["stages"]["plan"]
                self.assertEqual(
                    (stage["acknowledgment_state"], stage["execution_state"], stage["effect_certainty"],
                     stage["next_safe_action"], stage["dispatched"]),
                    expected,
                )
                if disposition == "not_sent":
                    self.assertEqual(stage["reason"], code)

    def test_standalone_privacy_api_uses_native_no_send_proof(self):
        from code_sensei import staged_api, staged_runner
        from code_sensei.outbound_privacy import outbound_privacy
        from code_sensei.process import ProcessBoundaryError

        repo, base = _init_repo(self.root)
        route = {
            "provider": "openai", "model": "gpt-6.2-sol",
            "profile_id": staged_api.API_ROUTES["openai"].profile,
            "qualified": True, "route_mode": "live_provider", "capabilities": ["plan", "edit", "review"],
        }
        config = {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route}
        backend = mock.Mock()
        backend.sanitize.side_effect = lambda packet, *, native_action: packet
        synthetic_secret = "sk-" + "SyntheticOnly" * 3

        def dispatch_with_rendered_secret(*args, **kwargs):
            render = kwargs["render_input"]
            kwargs["render_input"] = lambda packet: render(packet) + "\n" + synthetic_secret
            return staged_api.dispatch_stage_api(*args, **kwargs)

        for scenario, code, effect, expected in (
            ("screen", "sensitive_input", "not_sent", ("not_sent", "not_started", "not_sent", "hold", False)),
            ("closed_gate", "runtime_lifecycle_unsupported", "not_sent",
             ("not_sent", "not_started", "not_sent", "hold", False)),
            ("uncertain_gate", "stage_provider_failed", "unknown",
             ("dispatched_unacknowledged", "running", "unknown", "reconcile", True)),
        ):
            with self.subTest(scenario=scenario):
                def owner_failure(*_args, on_spawn, **_options):
                    if scenario == "uncertain_gate":
                        on_spawn(_proc_result("").receipt)
                    raise ProcessBoundaryError(
                        "Synthetic owner failed.", code="runtime_lifecycle_unsupported",
                        effect_outcome="not_sent" if scenario == "closed_gate" else "uncertain",
                    )

                run_id = str(uuid.uuid4())
                dispatch = dispatch_with_rendered_secret if scenario == "screen" else staged_api.dispatch_stage_api
                with (
                    mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-fixture-credential"}),
                    mock.patch.object(staged_runner, "dispatch_stage_api", dispatch),
                    mock.patch.object(staged_api, "run_bounded", side_effect=owner_failure) as owner,
                    outbound_privacy(nullcontext(backend), require_clean=mock.Mock(return_value=None)),
                    self.assertRaises(CodeSenseiError) as failure,
                ):
                    run_staged_workflow(
                        self.store, repository=repo, base_commit=base, config=config,
                        task=_task(), run_id=run_id, operation_key=f"api-no-send-{run_id}",
                    )
                self.assertEqual(owner.call_count, int(scenario != "screen"))
                self.assertEqual((failure.exception.code, failure.exception.effect_outcome), (code, effect))
                self.assertNotIn(synthetic_secret, failure.exception.message)
                with Store(self.root / "state") as persisted:
                    entry = persisted.setting(staged_runner._ckpt_key(run_id))["stages"]["plan"]
                self.assertEqual(
                    (entry["acknowledgment_state"], entry["execution_state"], entry["effect_certainty"],
                     entry["next_safe_action"], entry["dispatched"]),
                    expected,
                )
                if effect == "not_sent":
                    self.assertEqual(entry["reason"], code)

    def test_native_cli_cleanup_failure_does_not_mask_proven_closed_gate(self):
        from code_sensei.process import ProcessBoundaryError
        from code_sensei.staged_cli import dispatch_stage_cli

        with (mock.patch("code_sensei.staged_cli.native_cli_binding", return_value=("synthetic", "fingerprint")),
              mock.patch("code_sensei.staged_cli._check_pin"),
              mock.patch("code_sensei.staged_cli.tempfile.TemporaryDirectory") as tmp,
              mock.patch("code_sensei.staged_cli.run_bounded",
                         side_effect=ProcessBoundaryError("gate closed", effect_outcome="not_sent")),
              self.assertRaises(CodeSenseiError) as caught):
            tmp.return_value.__enter__.return_value = str(self.root)
            tmp.return_value.__exit__.side_effect = OSError("synthetic cleanup failure")
            dispatch_stage_cli("gemini-cli", "gemini-2.5-flash", "synthetic", {},
                               timeout_seconds=2, max_input_bytes=256, effort=None)
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("stage_provider_cleanup_failed", "not_sent"))

    def test_native_cli_preserves_process_owner_outcome(self):
        from code_sensei.process import ProcessBoundaryError
        from code_sensei.staged_cli import dispatch_stage_cli

        with (mock.patch("code_sensei.staged_cli.native_cli_binding", return_value=("synthetic", "fingerprint")),
              mock.patch("code_sensei.staged_cli._check_pin"),
              mock.patch("code_sensei.staged_cli.run_bounded") as launch):
            for process_outcome, expected in (("not_sent", "not_sent"), ("uncertain", "unknown")):
                with self.subTest(process_outcome=process_outcome), self.assertRaises(CodeSenseiError) as caught:
                    launch.side_effect = ProcessBoundaryError("synthetic gate outcome", effect_outcome=process_outcome)
                    dispatch_stage_cli("gemini-cli", "gemini-2.5-flash", "synthetic", {}, timeout_seconds=2,
                                       max_input_bytes=256, effort=None)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("stage_provider_failed", expected))
        self.assertEqual(launch.call_count, 2)

    def test_native_cli_requires_a_settled_process_even_with_a_complete_response(self):
        from dataclasses import replace
        from code_sensei.staged_cli import dispatch_stage_cli

        model = "fixture/model@r1"
        complete = _proc_result(json.dumps({
            "response": '{"clean":true}',
            "stats": {
                "models": {model: {"api": {"totalRequests": 1, "totalErrors": 0}, "tokens": {"prompt": 3}}},
                "tools": {"totalCalls": 0, "byName": {}},
                "files": {"totalLinesAdded": 0, "totalLinesRemoved": 0},
            },
        }))
        for condition in ({}, {"timed_out": True}, {"termination_confirmed": False},
                          {"group_termination_confirmed": False}, {"output_limited": True},
                          {"cancelled": True}):
            def result_with_capture(*_argv, _capture_private_output, **_options):
                _capture_private_output(complete.stdout, complete.stderr)
                return replace(complete, **condition)

            with (self.subTest(condition=condition),
                  mock.patch("code_sensei.staged_cli.native_cli_binding", return_value=("synthetic", "fingerprint")),
                  mock.patch("code_sensei.staged_cli._check_pin"),
                  mock.patch("code_sensei.staged_cli.run_bounded", side_effect=result_with_capture) as launch):
                args = ("gemini-cli", model, "synthetic", {})
                options = {"timeout_seconds": 2, "max_input_bytes": 1024, "effort": None}
                if condition:
                    with self.assertRaises(CodeSenseiError) as caught:
                        dispatch_stage_cli(*args, **options)
                    self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                     ("stage_provider_failed", "unknown"))
                else:
                    self.assertEqual(dispatch_stage_cli(*args, **options)["output"], {"clean": True})
                launch.assert_called_once()

    @unittest.skipUnless(os.name == "posix", "native stage process ownership requires POSIX")
    def test_native_cli_on_spawn_pin_mismatch_refuses_without_launching(self):
        import sys
        from code_sensei.process import fingerprint
        from code_sensei.staged_cli import dispatch_stage_cli

        launches = self.root / "on-spawn-launches"
        fixture = self.root / "on-spawn-fixture"
        fixture.write_text(
            f"#!{sys.executable}\n"
            f"from pathlib import Path\n"
            f"Path({str(launches)!r}).write_text('launched\\n')\n"
        )
        fixture.chmod(0o700)
        original_pin = fingerprint(fixture)
        mismatched_pin = "0" * 64 if original_pin != "0" * 64 else "1" * 64
        with (mock.patch("code_sensei.staged_cli.native_cli_binding",
                         return_value=(str(fixture), original_pin)),
              mock.patch("code_sensei.staged_cli.fingerprint",
                         side_effect=[original_pin, mismatched_pin]) as check_fp,
              self.assertRaises(CodeSenseiError) as caught):
            dispatch_stage_cli("gemini-cli", "gemini-2.5-flash", "synthetic", {},
                               timeout_seconds=10, max_input_bytes=1024, effort=None)
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("stage_provider_failed", "unknown"))
        self.assertEqual(check_fp.call_count, 2)
        self.assertFalse(launches.exists())

    @unittest.skipUnless(os.name == "posix", "native stage process ownership requires POSIX")
    def test_integrated_cli_rechecks_pin_and_workspace_after_claim_before_release(self):
        import sys
        from code_sensei import staged_cli
        from code_sensei.process import fingerprint, run_bounded
        from code_sensei.provider_contracts import (
            DispatchLimits, Intent, inspect_provider_usage, ledger_key, preflight_workflow,
            proven_no_dispatch, provider_session, stage_attempt,
        )

        model = "fixture-model"
        stage = "ImplementationPlanner"
        operation = "first-attempt"
        descriptor = {"provider": "gemini-cli", "model": model, "mode": "cli", "origin": "native",
                      "target": "owned-executable", "endpoint_profile": staged_cli.CLI_PROFILES["gemini-cli"],
                      "options": {"reasoning_effort": None}}
        adapter = mock.Mock()
        adapter.resolve.side_effect = lambda request: request
        adapter.require_clean.return_value = None
        limits = DispatchLimits(max_calls=1, max_input_bytes=1024, max_response_bytes=4096, timeout_seconds=10)
        original_begin = Intent.begin

        for change in ("pin", "contents", "replacement"):
            with self.subTest(change=change):
                run_id = f"native-claim-{change}"
                key = ledger_key(run_id)
                launched = self.root / f"launched-{change}"
                program = self.root / f"native-fixture-{change}"
                source = f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(launched)!r}).touch()\n"
                program.write_text(source, encoding="utf-8")
                program.chmod(0o700)
                pin = (str(program), fingerprint(program))
                workspace = None

                def owner(*args, **kwargs):
                    nonlocal workspace
                    workspace = kwargs["cwd"]
                    return run_bounded(*args, **kwargs)

                def begin_and_change(intent, packet):
                    original_begin(intent, packet)
                    self.assertEqual(self.store.setting(key)["attempts"][0]["state"], "in_flight")
                    if change == "pin":
                        program.write_text(source + "# changed\n", encoding="utf-8")
                    elif change == "contents":
                        (workspace / "unexpected").touch()
                    else:
                        workspace.rename(workspace.with_name("original-workspace"))
                        workspace.mkdir()

                def dispatch():
                    return staged_cli.dispatch_stage_cli(
                        "gemini-cli", model, "synthetic", {}, timeout_seconds=10,
                        max_input_bytes=1024, effort=None, provider_contract=descriptor,
                    )

                with provider_session(self.store, run_id=run_id, adapter=adapter, limits=limits):
                    ledger = preflight_workflow(self.store, run_id, [descriptor | {"stage": stage}])
                    with self.store.transaction() as db:
                        db.execute("INSERT INTO settings VALUES (?,?)", (key, canonical_bytes(ledger).decode()))
                    with (mock.patch.object(staged_cli, "native_cli_binding", return_value=pin),
                          mock.patch.object(staged_cli, "run_bounded", side_effect=owner) as launch,
                          mock.patch.object(Intent, "begin", begin_and_change),
                          stage_attempt(stage, operation)):
                        with self.assertRaises(CodeSenseiError) as caught:
                            dispatch()
                        self.assertFalse(launched.exists())
                        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                         ("stage_provider_failed", "not_sent"))
                        self.assertTrue(proven_no_dispatch(self.store, run_id, operation))
                        usage = inspect_provider_usage(self.store, run_id)
                        self.assertEqual((usage["not_sent"], usage["held"], usage["acknowledged"]), (1, 0, 0))
                        self.assertEqual(usage["receipts"], [])

                        program.write_text(source, encoding="utf-8")
                        with self.assertRaises(CodeSenseiError) as repeated:
                            dispatch()
                        self.assertEqual(repeated.exception.code, "provider_contract_already_claimed")
                        launch.assert_called_once()
                        self.assertEqual(inspect_provider_usage(self.store, run_id), usage)

    @unittest.skipUnless(os.name == "posix", "native stage process ownership requires POSIX")
    def test_native_cli_measures_full_multibyte_input_before_dispatch(self):
        import sys
        from code_sensei.process import fingerprint
        from code_sensei.staged_cli import dispatch_stage_cli

        launcher = r"""
import json, sys
from pathlib import Path
def arg(name):
    return sys.argv[sys.argv.index(name) + 1]
result = '{"sample":true}'
if "--session-id" in sys.argv:
    session = arg("--session-id")
    model = arg("--model")
    size = Path(arg("--prompt-file")).stat().st_size + Path(arg("--output-schema")).stat().st_size
    reference = {"kind": "run", "id": "bounded-fixture"}
    frame = {"schema_version": 1, "stream": {"kind": "session", "id": session}}
    print(json.dumps(frame | {"sequence": 1, "payload_type": "session.run.linked",
                              "payload": {"run_stream": reference}}))
    print(json.dumps(frame | {"sequence": 2, "payload_type": "run.terminal.completed", "payload": {
        "kind": "run_terminal", "terminal": "completed", "run_stream": reference, "text": result,
    }}))
else:
    model = arg("--model")
    size = len(sys.stdin.buffer.read()) + len(arg("-p").encode("utf-8"))
    print(json.dumps({"response": result, "stats": {
        "models": {model: {"api": {"totalRequests": 1, "totalErrors": 0}, "tokens": {}}},
        "tools": {"totalCalls": 0, "byName": {}}, "files": {"totalLinesAdded": 0, "totalLinesRemoved": 0},
    }}))
with Path(__file__).with_name("byte-counts").open("a") as log:
    log.write(f"{size}\n")
"""
        fixture = self.root / "wire-budget-fixture"
        fixture.write_text(f"#!{sys.executable}\n" + launcher)
        fixture.chmod(0o700)
        log = self.root / "byte-counts"
        schema = {"type": "object", "properties": {"sample": {"type": "boolean"}}, "additionalProperties": False}
        prompt = "Synthetic request: résumé 雪"
        base_bytes = len(prompt.encode("utf-8")) + len(canonical_bytes(schema))
        fixed_gemini_prompt = (
            b"Use the supplied stdin context only. Return one JSON object matching the supplied stage schema."
        )
        with mock.patch("code_sensei.staged_cli.native_cli_binding",
                        return_value=(str(fixture), fingerprint(fixture))):
            for provider, model, effort, overhead in (
                ("gemini-cli", "gemini-2.5-flash", None, len(fixed_gemini_prompt) + len(b"\nJSON output schema:\n\n")),
                ("muse", "muse-wonder-full-1.0", "high", 0),
            ):
                with self.subTest(provider=provider):
                    cap = base_bytes + overhead
                    complete = dispatch_stage_cli(provider, model, prompt, schema, timeout_seconds=10,
                                                  max_input_bytes=cap, effort=effort)
                    self.assertEqual(complete["output"], {"sample": True})
                    previous = log.read_text().splitlines()
                    self.assertEqual(previous[-1], str(cap))
                    with self.assertRaises(CodeSenseiError) as refused:
                        dispatch_stage_cli(provider, model, prompt + "x", schema, timeout_seconds=10,
                                           max_input_bytes=cap, effort=effort)
                    self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                                     ("stage_input_capacity", "not_sent"))
                    self.assertEqual(log.read_text().splitlines(), previous)
        self.assertEqual(len(log.read_text().splitlines()), 2)

    def test_native_cli_launcher_rejects_unsupported_effort_before_binding(self):
        from code_sensei.staged_cli import dispatch_stage_cli
        with mock.patch("code_sensei.staged_cli.native_cli_binding") as binding:
            for provider, model, effort in (
                ("gemini-cli", "gemini-2.5-flash", "low"),
                ("muse", "muse-wonder-full-1.0", None),
                ("muse", "muse-wonder-full-1.0", "minimal"),
                ("muse", "muse-wonder-full-1.0", "arbitrary"),
            ):
                with self.subTest(provider=provider, effort=effort), self.assertRaises(CodeSenseiError) as caught:
                    dispatch_stage_cli(provider, model, "synthetic", {}, timeout_seconds=2,
                                       max_input_bytes=100, effort=effort)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("llm_route_incompatible", "not_sent"))
            binding.assert_not_called()

    def test_native_muse_framing_never_decodes_past_its_record_ceiling(self):
        from code_sensei.muse_wire import new_session_id_v1, session_records_v1
        session = new_session_id_v1()
        self.assertEqual(uuid.UUID(session).version, 7)
        calls = 0

        def load_record(_line):
            nonlocal calls
            calls += 1
            return {"schema_version": 1, "stream": {"kind": "session", "id": session},
                    "sequence": calls, "payload": {"run_stream": {"kind": "run", "id": "synthetic"}}}

        with self.assertRaisesRegex(ValueError, "record count"):
            session_records_v1(b"{}\n" * 2100, session, max_records=2048, load_record=load_record)
        self.assertEqual(calls, 2048)

    def test_staged_workflow_does_not_dispatch_unavailable_local_ollama(self):
        repo, base = _init_repo(self.root)
        config = _config()
        config["stage_overrides"]["SelfReviewer"] = {
            "provider": "local-ollama", "model": "qwen3:8b",
            "profile_id": "local-draft", "qualified": True,
            "route_mode": "live_provider", "capabilities": ["review"],
        }
        with (mock.patch("code_sensei.staged_runner._invoke_stage") as dispatch,
              self.assertRaises(CodeSenseiError) as caught):
            run_staged_workflow(self.store, repository=repo, base_commit=base, config=config,
                                task=_task(), run_id=str(uuid.uuid4()), operation_key="local-unavailable")
        self.assertEqual(caught.exception.code, "stage_route_unavailable")
        dispatch.assert_not_called()

    def test_installed_direct_api_routes_complete_stage_contract_and_replay(self):
        from code_sensei.staged_api import API_ROUTES

        models = {
            "openai": "gpt-6.2-sol", "openrouter": "deepseek/deepseek-v4.1-flash",
            "gemini": "gemini-2.5-flash",
            "cloud-ollama": "deepseek-v4.1-flash:1214",
        }

        def cli(argv):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = cli_main(argv)
            return rc, json.loads(out.getvalue())

        for provider, model in models.items():
            with self.subTest(provider=provider):
                adapter = API_ROUTES[provider]
                root = self.root / provider
                root.mkdir()
                repo, base = _init_repo(root)
                route = {"provider": provider, "model": model, "profile_id": adapter.profile,
                         "qualified": True, "route_mode": "live_provider",
                         "capabilities": ["plan", "edit", "review"], "max_output_tokens": 256}
                if provider == "openrouter":
                    route["provider_options"] = {"openrouter": {"upstream": "deepseek"}}
                config = root / "config.json"
                task = root / "task.json"
                config.write_text(json.dumps({"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route}))
                task.write_text(json.dumps(_task()))
                run_id = str(uuid.uuid4())
                prefix = ["--state-dir", str(root / "state"), "staged-workflow"]
                args = ["--repository", str(repo), "--config", str(config), "--json"]
                rc, explained = cli([*prefix, "explain", "--workflow-version", "2", *args])
                self.assertEqual(rc, 0, explained)
                self.assertTrue(all(row["route"]["api_profile"] == adapter.profile for row in explained["data"]["stages"]))
                if provider == "openrouter":
                    self.assertTrue(all(row["route"]["api_upstream"] == "deepseek" for row in explained["data"]["stages"]))

                calls: list[str] = []
                coder_output = {
                    "summary": "Fix addition",
                    "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a + b\n"}],
                    "claimed_steps": ["fix-add"], "claimed_outcomes": ["ac-add-sum"],
                    "claimed_effects": ["modify"], "claimed_checks": [], "unresolved_work": [],
                }

                def exchange(actual_provider, actual_model, request, *, credential, timeout_seconds):
                    self.assertEqual((actual_provider, actual_model), (provider, model))
                    self.assertEqual(credential, "synthetic-key")
                    self.assertGreater(timeout_seconds, 0)
                    if provider == "openai":
                        self.assertEqual(request["max_output_tokens"], 256)
                        self.assertIs(request["store"], False)
                        self.assertEqual(request["text"]["format"]["type"], "json_schema")
                        prompt = request["input"]
                    elif provider == "gemini":
                        self.assertEqual(request["generationConfig"]["maxOutputTokens"], 256)
                        self.assertEqual(request["generationConfig"]["responseMimeType"], "application/json")
                        prompt = request["contents"][0]["parts"][0]["text"]
                    else:
                        prompt = request["messages"][0]["content"]
                        if provider == "openrouter":
                            self.assertEqual(request["provider"], {
                                "only": ["deepseek"], "allow_fallbacks": False, "require_parameters": True,
                            })
                        else:
                            self.assertEqual(request["options"]["num_predict"], 256)
                            self.assertNotIn("format", request)
                            self.assertIn("JSON output schema:", prompt)
                    self.assertNotIn("tools", request)
                    envelope, _ = json.JSONDecoder().raw_decode(prompt.split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
                    stage = envelope["stage"]
                    calls.append(stage)
                    if stage == "ImplementationPlanner":
                        output = {"summary": "Fix addition", "scope_summary": ["src/calc.py"], "risks": [],
                                  "steps": [{"step_id": "fix-add", "description": "Add the two operands",
                                             "order": 1, "target_paths": ["src/calc.py"],
                                             "verification_checks": ["unit-calc"]}]}
                    elif stage == "Coder":
                        output = copy.deepcopy(coder_output)
                        if calls.count("Coder") == 1:
                            output["changes"][0]["content"] = "def add(a: int, b: int) -> int:\n    return a - b + 0\n"
                        else:
                            self.assertIsNotNone(envelope["payload"]["targeted_diagnostic"])
                    else:
                        self.assertEqual(stage, "SelfReviewer")
                        # A false clean claim must not mask the independently measured failure.
                        output = {"summary": "No blocking findings", "clean": True, "findings": []}
                    encoded = json.dumps(output)
                    if provider == "openai":
                        response = {"object": "response", "status": "completed", "model": model,
                                    "usage": {"input_tokens": 111, "output_tokens": 38},
                                    "output": [{"type": "message", "role": "assistant", "status": "completed",
                                                "content": [{"type": "output_text", "text": encoded}]}]}
                    elif provider == "gemini":
                        response = {"modelVersion": model, "usageMetadata": {"promptTokenCount": 111},
                                    "candidates": [{"finishReason": "STOP", "content": {
                                        "role": "model", "parts": [{"text": encoded}],
                                    }}]}
                    elif provider == "openrouter":
                        response = {"model": model, "provider": "DeepSeek",
                                    "usage": {"prompt_tokens": 111, "cost": 0.00123},
                                    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": encoded}}]}
                    else:
                        response = {"model": model, "done": True, "done_reason": "stop", "prompt_eval_count": 111,
                                    "message": {"role": "assistant", "content": encoded}}
                    return json.dumps(response).encode()

                environment = {adapter.credential: "synthetic-key"}
                out = root / "candidate"
                with mock.patch.dict(os.environ, environment), mock.patch("code_sensei.staged_api._exchange", side_effect=exchange):
                    rc, result = cli([*prefix, "run", *args, "--base-commit", base, "--task", str(task),
                                      "--run-id", run_id, "--key", "api-stage", "--worktree-output", str(out)])
                self.assertEqual(rc, 0, result)
                data = result["data"]
                self.assertTrue(data["verified_pass"])
                self.assertEqual(data["repairs_performed"], 1)
                self.assertEqual(calls, ["ImplementationPlanner", "Coder", "SelfReviewer", "Coder", "SelfReviewer"])
                receipt = data["stage_receipts"]["Coder"]["receipts"][-1]
                self.assertEqual(receipt["requested_route"]["api_profile"], adapter.profile)
                self.assertEqual(receipt["observed_route"], {"provider": provider, "model": model})
                self.assertEqual(receipt["usage_cost"]["usage"]["input_tokens"], 111)
                self.assertEqual(receipt["usage_cost"]["total_cost_usd"], "0.00123" if provider == "openrouter" else "unknown")
                self.assertEqual(_git(out, "diff", "--name-only", base, "HEAD"), "src/calc.py")
                self.assertEqual(_git(repo, "status", "--porcelain"), "")
                for flag in ("qa_passed", "native_review_approved", "delivery_authorized"):
                    self.assertFalse(data["handoff"][flag])
                with mock.patch("code_sensei.staged_api._exchange", side_effect=AssertionError("no replay request")) as send:
                    rc, replay = cli([*prefix, "replay", "--run-id", run_id, "--json"])
                self.assertEqual(rc, 0, replay)
                send.assert_not_called()
                self.assertEqual(replay["data"]["new_model_calls"], 0)
                self.assertEqual(replay["data"]["handoff"]["digest"], data["handoff"]["digest"])

    def test_staged_api_rejects_incomplete_surrogate_or_wrong_model_output(self):
        from code_sensei.staged_api import _decode
        base = {"model": "fixture", "done": True, "done_reason": "stop",
                "message": {"role": "assistant", "content": '{"clean":true}'}}
        for response in (
            dict(base, done_reason="length"), dict(base, model="other-model"), dict(base, done=False),
            dict(base, message={"role": "assistant", "content": "\ud800"}),
            dict(base, message={"role": "assistant", "content": '{"clean":true,"clean":false}'}),
            dict(base, message={"role": "assistant", "content": '{"clean":true}', "tool_calls": [{}]}),
        ):
            with self.subTest(response=response), self.assertRaises(CodeSenseiError) as caught:
                _decode("cloud-ollama", json.dumps(response).encode(), model="fixture", credential="synthetic-key")
            self.assertEqual(caught.exception.code, "stage_output_incomplete")
            self.assertEqual(caught.exception.effect_outcome, "unknown")

    def test_staged_api_requires_explicit_matching_response_model(self):
        from code_sensei.staged_api import _decode

        model = "fixture-model"
        encoded = '{"clean":true}'
        message = {"role": "assistant", "content": encoded}
        envelopes = {
            "openai": {"object": "response", "status": "completed", "output": [
                {"type": "message", "role": "assistant", "status": "completed",
                 "content": [{"type": "output_text", "text": encoded}]},
            ]},
            "gemini": {"candidates": [{"finishReason": "STOP",
                                       "content": {"role": "model", "parts": [{"text": encoded}]}}]},
            "openrouter": {"provider": "DeepSeek", "choices": [{"finish_reason": "stop", "message": message}]},
            "cloud-ollama": {"done": True, "done_reason": "stop", "message": message},
        }
        for provider, envelope in envelopes.items():
            field = "modelVersion" if provider == "gemini" else "model"
            upstream = "deepseek" if provider == "openrouter" else None
            with self.subTest(provider=provider, case="matching"):
                decoded = _decode(provider, json.dumps(envelope | {field: model}).encode(), model=model,
                                  credential="synthetic-key", upstream=upstream)
                self.assertEqual(decoded["observed_route"], {"provider": provider, "model": model})
            cases = {"omitted": {}, "null": {field: None}, "mismatched": {field: "other-model"}}
            for case, fields in cases.items():
                with self.subTest(provider=provider, case=case):
                    with self.assertRaises(CodeSenseiError) as caught:
                        _decode(provider, json.dumps(envelope | fields).encode(), model=model,
                                credential="synthetic-key", upstream=upstream)
                    self.assertEqual(caught.exception.code, "stage_output_incomplete")
                    self.assertEqual(caught.exception.effect_outcome, "unknown")

    def test_staged_openrouter_requires_matching_response_provider(self):
        from code_sensei.staged_api import _decode

        model = "deepseek/deepseek-v4.1-flash"
        base = {"model": model, "choices": [{"finish_reason": "stop",
                "message": {"role": "assistant", "content": '{"clean":true}'}}]}
        decoded = _decode("openrouter", json.dumps(base | {"provider": "DeepSeek"}).encode(),
                          model=model, credential="synthetic-key", upstream="deepseek")
        self.assertEqual(decoded["observed_route"],
                         {"provider": "openrouter", "model": model})
        for case, payload in (
            ("missing", base),
            ("null", base | {"provider": None}),
            ("wrong_provider", base | {"provider": "Together"}),
            ("blank_provider", base | {"provider": "  "}),
        ):
            with self.subTest(case=case), self.assertRaises(CodeSenseiError) as caught:
                _decode("openrouter", json.dumps(payload).encode(),
                        model=model, credential="synthetic-key", upstream="deepseek")
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("stage_output_incomplete", "unknown"))
        # Ambiguous "Google" must not satisfy either distinct Google upstream slug.
        for slug, exact_label in (
            ("google-ai-studio", "Google AI Studio"),
            ("google-vertex", "Google Vertex"),
        ):
            ok = _decode("openrouter", json.dumps(base | {"provider": exact_label}).encode(),
                         model=model, credential="synthetic-key", upstream=slug)
            self.assertEqual(ok["observed_route"], {"provider": "openrouter", "model": model})
            for rejected in ("Google", "Google Vertex" if slug == "google-ai-studio" else "Google AI Studio"):
                with self.subTest(slug=slug, rejected=rejected), self.assertRaises(CodeSenseiError):
                    _decode("openrouter", json.dumps(base | {"provider": rejected}).encode(),
                            model=model, credential="synthetic-key", upstream=slug)

    def test_staged_openrouter_model_routers_refuse_before_exchange(self):
        from code_sensei.staged_api import dispatch_stage_api, validate_api_route

        for model in (
            "openrouter/auto", "openrouter/auto-beta", "openrouter/auto-code",
            "openrouter/free", "openrouter/pareto-code", "openrouter/fusion",
            "openrouter/fusion-flash", "openrouter/fusion-flash:free",
            "nvidia/switchyard", "typesafe/jev-router", "OpenRouter/Auto:free",
            "openai/auto", "anthropic/auto", "Anthropic/Auto:free",
            "deepseek/deepseek-v4.1-flash:online", "deepseek/deepseek-v4.1-flash:free",
            "openrouter/horizon-beta:online",
            "deepseek/deepseek-v4.1-flash@preset/search",
            "openrouter/horizon-beta@preset/team-routing",
        ):
            with self.subTest(model=model), mock.patch("code_sensei.staged_api._exchange") as send:
                with self.assertRaises(CodeSenseiError) as caught:
                    dispatch_stage_api("openrouter", model, "synthetic prompt", {"type": "object"},
                                       timeout_seconds=5, max_input_bytes=4096, upstream="deepseek")
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("stage_route_unavailable", "not_sent"))
                send.assert_not_called()
        for model in ("deepseek/deepseek-v4.1-flash", "openrouter/horizon-beta"):
            with self.subTest(concrete_model=model):
                self.assertEqual(validate_api_route("openrouter", model, {"upstream": "deepseek"})["api_upstream"],
                                 "deepseek")

    def test_staged_api_refuses_active_credential_in_outbound_request(self):
        from code_sensei.staged_api import API_ROUTES, dispatch_stage_api

        models = {"openai": "gpt-6.2-sol", "gemini": "gemini-2.5-flash",
                  "openrouter": "deepseek/deepseek-v4.1-flash", "cloud-ollama": "fixture-model"}
        for provider, model in models.items():
            binding = API_ROUTES[provider].credential
            for credential in ("synthetic-account-credential", "synthetic\\bkey", "synthetic\\nkey",
                               "synthetic\\tkey", "synthetic\\\\key", 'synthetic"key'):
                cases = [
                    ("task contains " + credential, {"type": "object"}),
                    ("ordinary task", {"type": "object", "properties": {credential: {"type": "string"}}}),
                    (json.dumps({"task": credential}), {"type": "object"}),
                    (json.dumps({"source": json.dumps({"task": credential})}), {"type": "object"}),
                ]
                if "\\" not in credential:
                    cases.append(("task contains \\u0073" + credential[1:], {"type": "object"}))
                for prompt, schema in cases:
                    with self.subTest(provider=provider, credential=credential, prompt=prompt), \
                         mock.patch.dict(os.environ, {binding: credential}), \
                         mock.patch("code_sensei.staged_api._exchange") as send:
                        with self.assertRaises(CodeSenseiError) as caught:
                            dispatch_stage_api(provider, model, prompt, schema, timeout_seconds=5,
                                               max_input_bytes=4096,
                                               upstream="deepseek" if provider == "openrouter" else None)
                        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                         ("sanitization_rejected", "not_sent"))
                        self.assertNotIn(credential, str(caught.exception))
                        send.assert_not_called()

    def test_staged_gemini_refuses_active_credential_in_request_target(self):
        from code_sensei.staged_api import dispatch_stage_api

        model = "gemini-2.5-flash-001"
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": model}), \
             mock.patch("code_sensei.staged_api._exchange") as send:
            with self.assertRaises(CodeSenseiError) as caught:
                dispatch_stage_api("gemini", model, "ordinary task", {"type": "object"},
                                   timeout_seconds=5, max_input_bytes=4096)
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("sanitization_rejected", "not_sent"))
            self.assertNotIn(model, str(caught.exception))
            send.assert_not_called()

    def test_staged_api_rejects_credential_reconstructed_at_both_json_layers(self):
        from code_sensei.staged_api import _decode

        credential = "synthetic-account-credential"
        model = "fixture-model"
        for stage_output in ({"summary": credential}, {"field-" + credential: "ordinary"}):
            response = {"model": model, "done": True, "done_reason": "stop",
                        "message": {"role": "assistant", "content": json.dumps(stage_output)}}
            for layer in (1, 2):
                raw = json.dumps(response).replace(credential, "\\" * layer + "u0073" + credential[1:])
                self.assertNotIn(credential, raw)
                with self.subTest(stage_output=stage_output, layer=layer), self.assertRaises(CodeSenseiError) as caught:
                    _decode("cloud-ollama", raw.encode(), model=model, credential=credential)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("stage_output_incomplete", "unknown"))
                self.assertNotIn(credential, str(caught.exception))
        for extra in ({"metadata": credential}, {"metadata-" + credential: "ordinary"}):
            response = {"model": model, "done": True, "done_reason": "stop",
                        "message": {"role": "assistant", "content": '{"summary":"ordinary"}'}, **extra}
            raw = json.dumps(response).replace(credential, "\\u0073" + credential[1:])
            self.assertNotIn(credential, raw)
            with self.subTest(envelope_extra=extra), self.assertRaises(CodeSenseiError) as caught:
                _decode("cloud-ollama", raw.encode(), model=model, credential=credential)
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("stage_output_incomplete", "unknown"))
            self.assertNotIn(credential, str(caught.exception))
        concealed_values = (
            "\\u0073" + credential[1:],
            "\\\\u0073" + credential[1:],
            "\\u005cu0073" + credential[1:],
            "\\" * 64 + "u0073" + credential[1:],
            "\\u005c" + "u005c" * 32 + "u0073" + credential[1:],
        )
        for concealed in concealed_values:
            for stage_output in ({"summary": concealed}, {"field-" + concealed: "ordinary"}):
                response = {"model": model, "done": True, "done_reason": "stop",
                            "message": {"role": "assistant", "content": json.dumps(stage_output)}}
                raw = json.dumps(response)
                self.assertNotIn(credential, raw)
                with self.subTest(concealed=concealed, stage_output=stage_output), self.assertRaises(CodeSenseiError) as caught:
                    _decode("cloud-ollama", raw.encode(), model=model, credential=credential)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("stage_output_incomplete", "unknown"))
                self.assertNotIn(credential, str(caught.exception))
        ordinary = {"model": model, "done": True, "done_reason": "stop",
                    "message": {"role": "assistant", "content": json.dumps({"summary": "ordinary \\u006eote"})}}
        self.assertEqual(_decode("cloud-ollama", json.dumps(ordinary).encode(), model=model,
                                 credential=credential)["output"], {"summary": "ordinary \\u006eote"})

    def test_staged_api_rejects_backslash_credential_in_decoded_result(self):
        from code_sensei.staged_api import _decode

        for credential in ("synthetic\\bkey", "synthetic\\nkey", "synthetic\\\\key"):
            response = {"model": "fixture", "done": True, "done_reason": "stop",
                        "message": {"role": "assistant", "content": json.dumps({"summary": credential})}}
            with self.subTest(credential=credential), self.assertRaises(CodeSenseiError) as caught:
                _decode("cloud-ollama", json.dumps(response).encode(), model="fixture", credential=credential)
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("stage_output_incomplete", "unknown"))
            self.assertNotIn(credential, str(caught.exception))

    def test_staged_http_worker_requires_verified_connect_before_post(self):
        from ssl import SSLCertVerificationError
        from types import SimpleNamespace
        from code_sensei.staged_api import _http_worker

        packet = {"provider": "cloud-ollama", "model": "deepseek-v4.1-flash:1214",
                  "credential": "synthetic-key", "timeout_seconds": 10, "request": {"stream": False}}
        stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(packet).encode()))
        stdout = SimpleNamespace(buffer=io.BytesIO())
        with (mock.patch("code_sensei.staged_api.sys.stdin", stdin),
              mock.patch("code_sensei.staged_api.sys.stdout", stdout),
              mock.patch("code_sensei.staged_api.http.client.HTTPSConnection") as factory):
            connection = factory.return_value
            connection.connect.side_effect = SSLCertVerificationError("certificate validation refused")
            self.assertEqual(_http_worker(), 2)
            factory.assert_called_once_with("ollama.com", timeout=10)
            connection.request.assert_not_called()
            connection.close.assert_called_once()
            self.assertEqual(stdout.buffer.getvalue(), b"")

        stdin.buffer.seek(0)
        with (mock.patch("code_sensei.staged_api.sys.stdin", stdin),
              mock.patch("code_sensei.staged_api.sys.stdout", stdout),
              mock.patch("code_sensei.staged_api.http.client.HTTPSConnection") as factory):
            connection = factory.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 302
            self.assertEqual(_http_worker(), 0)
            connection.connect.assert_called_once()
            connection.request.assert_called_once_with(
                "POST", "/api/chat", b'{"stream":false}',
                {"Content-Type": "application/json", "Accept": "application/json",
                 "Authorization": f"Bearer {packet['credential']}"},
            )
            response.read.assert_not_called()
            self.assertEqual(stdout.buffer.getvalue(), b"302\n")

    def test_staged_http_worker_refuses_truncated_or_invalid_declared_body(self):
        from http.client import HTTPResponse
        from types import SimpleNamespace
        from code_sensei.staged_api import _http_worker

        packet = {"provider": "cloud-ollama", "model": "deepseek-v4.1-flash:1214",
                  "credential": "synthetic-key", "timeout_seconds": 10, "request": {"stream": False}}
        body = b'{"done":true}'
        complete = f"Content-Length: {len(body)}"
        for headers, accepted in (
            (complete, True),
            ("", False),
            (f"Content-Length: {len(body) + 4}", False),
            ("Content-Length: invalid", False),
            (complete + "\r\nContent-Length: 999", False),
            (complete + "\r\n" + complete, False),
            (complete + "\r\nTransfer-Encoding: chunked", False),
        ):
            with self.subTest(headers=headers):
                # Use the real HTTP parser against peer headers, a valid JSON
                # prefix, and immediate EOF.
                head = "\r\n".join(("HTTP/1.1 200 OK", *headers.splitlines(), "", ""))
                raw = head.encode() + body
                response = HTTPResponse(SimpleNamespace(makefile=lambda _mode: io.BytesIO(raw)))
                response.begin()
                stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(packet).encode()))
                stdout = SimpleNamespace(buffer=io.BytesIO())
                with (mock.patch("code_sensei.staged_api.sys.stdin", stdin),
                      mock.patch("code_sensei.staged_api.sys.stdout", stdout),
                      mock.patch("code_sensei.staged_api.http.client.HTTPSConnection") as factory):
                    factory.return_value.getresponse.return_value = response
                    self.assertEqual(_http_worker(), 0 if accepted else 1)
                    self.assertEqual(stdout.buffer.getvalue(), b"200\n" + body if accepted else b"")

    @unittest.skipUnless(os.name == "posix", "stage API worker requires the owned POSIX runtime")
    def test_installed_staged_api_worker_entry_refuses_before_connect(self):
        import sys
        from code_sensei.process import minimal_environment, run_bounded

        # This is the installed child entry point and actual supervision, not
        # a direct call into the parent. Invalid provider cannot construct a
        # connection, and a missing module would produce nonempty stderr.
        with tempfile.TemporaryDirectory(dir=self.root) as cwd:
            result = run_bounded(
                [sys.executable, "-I", "-B", "-m", "code_sensei.staged_api"], cwd=cwd,
                stdin=b'{"provider":"not-a-transport"}', env=minimal_environment(),
                timeout_seconds=10, max_output_bytes=4096,
            )
        self.assertEqual((result.exit_code, result.stdout, result.stderr), (1, b"", b""))
        self.assertTrue(result.termination_confirmed and result.group_termination_confirmed)
        self.assertFalse(result.output_limited)

    @unittest.skipUnless(os.name == "posix", "stage API worker requires the owned POSIX runtime")
    def test_installed_staged_api_exchange_returns_complete_framed_response(self):
        import sys
        from code_sensei.process import run_bounded
        from code_sensei.staged_api import _exchange

        body = b'{"message":"r\xc3\xa9ponse"}'
        child = r"""
import http.client
import io
import runpy
import socket
import sys
from types import SimpleNamespace


def unexpected_connection(*args, **kwargs):
    raise AssertionError("the test peer is in memory")


class FixturePeer:
    def __init__(self, host, *, timeout):
        assert (host, timeout) == ("ollama.com", 10)
        self.connected = False
        self.sent = False

    def connect(self):
        self.connected = True

    def request(self, method, path, body, headers):
        assert self.connected and not self.sent
        assert (method, path, body) == ("POST", "/api/chat", b'{"prompt":"fixture request"}')
        self.sent = True

    def getresponse(self):
        assert self.sent
        body = bytes.fromhex(sys.argv[1])
        wire = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
        response = self.response_class(SimpleNamespace(makefile=lambda mode: io.BytesIO(wire)))
        response.begin()
        return response

    def close(self):
        pass


socket.create_connection = unexpected_connection
http.client.HTTPSConnection = FixturePeer
runpy.run_module("code_sensei.staged_api", run_name="__main__")
"""

        def supervise_fixture(argv, **options):
            self.assertEqual(argv, [sys.executable, "-I", "-B", "-m", "code_sensei.staged_api"])
            # Install the in-memory peer in the child, then run the installed
            # module with the same isolation flags, pipes and capture.
            return run_bounded([*argv[:3], "-c", child, body.hex()], **options)

        with mock.patch("code_sensei.staged_api.run_bounded", side_effect=supervise_fixture) as launch:
            result = _exchange("cloud-ollama", "fixture-model", {"prompt": "fixture request"},
                               credential="", timeout_seconds=10)
        launch.assert_called_once()
        self.assertEqual(result, body)
        self.assertFalse(Path(launch.call_args.kwargs["cwd"]).exists())

    def test_staged_http_worker_requires_a_complete_chunked_trailer_boundary(self):
        from http.client import HTTPResponse
        from types import SimpleNamespace
        from code_sensei.staged_api import _http_worker

        packet = {"provider": "cloud-ollama", "model": "test-model", "credential": "synthetic-key",
                  "timeout_seconds": 10, "request": {"stream": False}}
        body = b'{"done":true}'
        for size, delimiter, trailers, accepted in (
            (b"d\r\n", b"\r\n", b"\r\n", True),
            (b"d\r\n", b"\r\n", b"Proof: verified\r\n\r\n", True),
            (b"d\r\n", b"\r\n", b"", False),
            (b"d\r\n", b"\r\n", b"Proof: verified\r\n", False),
            (b"d\r\n", b"\r\n", b"\n", False),
            (b"d\r\n", b"xx", b"\r\n", False),
            (b"d\n", b"\r\n", b"\r\n", False),
            (b"+d\r\n", b"\r\n", b"\r\n", False),
        ):
            with self.subTest(size=size, delimiter=delimiter, trailers=trailers):
                raw = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                       + size + body + delimiter + b"0\r\n" + trailers)
                stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(packet).encode()))
                stdout = SimpleNamespace(buffer=io.BytesIO())

                def response_for_connection():
                    parser = connection.response_class
                    parser = parser if isinstance(parser, type) else HTTPResponse
                    response = parser(SimpleNamespace(makefile=lambda _mode: io.BytesIO(raw)))
                    response.begin()
                    return response

                with (mock.patch("code_sensei.staged_api.sys.stdin", stdin),
                      mock.patch("code_sensei.staged_api.sys.stdout", stdout),
                      mock.patch("code_sensei.staged_api.http.client.HTTPSConnection") as factory):
                    connection = factory.return_value
                    connection.getresponse.side_effect = response_for_connection
                    self.assertEqual(_http_worker(), 0 if accepted else 1)
                    self.assertEqual(stdout.buffer.getvalue(), b"200\n" + body if accepted else b"")

    def test_staged_api_exchange_never_accepts_a_redacted_replacement(self):
        from code_sensei.process import redact
        from code_sensei.staged_api import _exchange

        credential = "synthetic-account-credential"
        raw = b'200\n{"text":"unchanged"}'

        def capture(*_args, **kwargs):
            private = kwargs.get("_capture_private_output")
            if private is not None:
                private(raw, b"")
            public = redact(raw, kwargs["secrets"])
            return _proc_result(public.decode())

        with mock.patch("code_sensei.staged_api.run_bounded", side_effect=capture):
            params = ("openai", "test-model", {"input": "test"})
            self.assertEqual(_exchange(*params, credential=credential, timeout_seconds=10),
                             b'{"text":"unchanged"}')
            raw = b'200\n' + json.dumps({"text": "candidate with " + credential}).encode()
            with self.assertRaises(CodeSenseiError) as caught:
                _exchange(*params, credential=credential, timeout_seconds=10)
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("stage_output_incomplete", "unknown"))
            self.assertNotIn(credential, str(caught.exception))

    def test_staged_gemini_text_may_have_discarded_thought_signature(self):
        from code_sensei.staged_api import _decode
        model = "gemini-2.5-flash"
        part = {"text": '{"clean":true}', "thoughtSignature": "b3BhcXVl"}
        response = {"modelVersion": model, "candidates": [{"finishReason": "STOP", "content": {
            "role": "model", "parts": [part],
        }}]}
        result = _decode("gemini", json.dumps(response).encode(), model=model, credential="synthetic-key")
        self.assertEqual(result["output"], {"clean": True})
        self.assertNotIn(part["thoughtSignature"], json.dumps(result))
        for invalid in ({"thought": True}, {"thoughtSignature": {}}, {"functionCall": {"name": "unsafe"}}):
            part.update(invalid)
            with self.subTest(invalid=invalid), self.assertRaises(CodeSenseiError):
                _decode("gemini", json.dumps(response).encode(), model=model, credential="synthetic-key")
            for key in invalid:
                part.pop(key)
            part["thoughtSignature"] = "b3BhcXVl"

    def test_missing_staged_api_credential_refuses_before_earlier_stage_dispatch(self):
        repo, base = _init_repo(self.root)
        config = _config()
        config["stage_overrides"]["SelfReviewer"] = {
            "provider": "openai", "model": "gpt-6.2-sol", "profile_id": "openai.responses.text.v1",
            "qualified": True, "route_mode": "live_provider", "capabilities": ["review"],
        }
        env = dict(os.environ)
        env.pop("OPENAI_API_KEY", None)
        with (mock.patch.dict(os.environ, env, clear=True),
              mock.patch("code_sensei.staged_runner._dispatch_claude_code",
                         side_effect=AssertionError("must not dispatch earlier stage")) as earlier,
              self.assertRaises(CodeSenseiError) as caught):
            run_staged_workflow(self.store, repository=repo, base_commit=base, config=config,
                                task=_task(), run_id=str(uuid.uuid4()), operation_key="missing-api-key")
        self.assertEqual(caught.exception.code, "stage_route_unavailable")
        self.assertEqual(caught.exception.effect_outcome, "not_sent")
        earlier.assert_not_called()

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

        out_wt = self.root / "cand-out"
        result = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=run_id,
            operation_key="op-live-1",
            max_repairs=1,
            worktree_output=out_wt,
            stage_executor=executor,
        )
        # Strict JSON serializable (no floats anywhere).
        canonical_bytes(result)

        # RS-2968C2 & RS-23CE63: committed candidate file must have rehydrated email, not placeholder.
        committed_calc = (out_wt / "src" / "calc.py").read_text(encoding="utf-8")
        self.assertIn("owner@example.org", committed_calc)
        self.assertNotIn("<<CS_EMAIL_1>>", committed_calc)
        self.assertGreater(result["rehydration"]["rehydrated_placeholders"], 0)
        self.assertEqual(result["rehydration"]["unmapped_placeholders"], 0)

        self.assertTrue(result["verified_pass"])
        self.assertEqual(result["status"], "verified_pass")
        self.assertEqual(result["attempts"], 2)
        self.assertEqual(result["repairs_performed"], 1)
        self.assertEqual(result["total_model_calls"], 5)  # 1 planner + 2 coder + 2 self-reviewer
        inventory = json.loads(self.store.get_blob(result["source_coverage"]["manifest_sha256"]))
        self.assertTrue(inventory["complete"])
        self.assertEqual(inventory["files"], len(inventory["entries"]))
        self.assertEqual(len(result["stage_completions"]), 5)
        for terminal in result["stage_completions"].values():
            self.assertEqual(terminal["finish_reason"], "completed")
            self.assertEqual(len(terminal["completion_digest"]), 64)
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

        # Replay consumes the original receipts, not ambient settings; use
        # the cross-tool fixture's changed-env case against actual durable data.
        vectors = json.loads((Path(__file__).parent / "fixtures/llm-routing/route-conformance-v1.json").read_bytes())
        vector = next(item for item in vectors["vectors"] if item["id"] == "replay_retains_original_identity")
        with mock.patch.dict(os.environ, vector["env_after_admission"]), mock.patch(
                "code_sensei.llm_routing.CodeRouteOverrides.load") as resolve:
            replayed2 = replay_staged_workflow(self.store, run_id=run_id)
        resolve.assert_not_called()
        admitted = result["stage_receipts"]["Coder"]["receipts"][-1]["requested_route"]
        replayed_route = replayed2["stage_receipts"]["Coder"]["receipts"][-1]["requested_route"]
        self.assertEqual(admitted, replayed_route)
        self.assertEqual(replayed2["new_model_calls"], vector["expect"]["replay_calls"])
        self.assertTrue(replayed2["replayed"])
        self.assertEqual(replayed2["new_model_calls"], 0)
        self.assertEqual(replayed2["handoff"]["digest"], result["handoff"]["digest"])

        from code_sensei.outbound_privacy import (
            bind_privacy_task,
            outbound_privacy,
            staged_run_requires_privacy,
        )

        self.assertFalse(staged_run_requires_privacy(self.store, run_id))
        projection = mock.Mock(spec=["sanitize"])
        verified = mock.Mock(return_value=None)
        authorize = mock.Mock(return_value=True)
        with outbound_privacy(nullcontext(projection), require_clean=verified, authorize=authorize):
            screened = replay_staged_workflow(self.store, run_id=run_id)
        self.assertEqual(screened, replayed2)
        verified.assert_called_once_with(screened, policy=None, native_action="continue")
        self.assertEqual(authorize.call_args_list, [mock.call("report", "local-review")] * 3)
        projection.sanitize.assert_not_called()

        with (outbound_privacy(nullcontext(projection), require_clean=verified, authorize=lambda *_: False),
              self.assertRaises(CodeSenseiError) as denied):
            replay_staged_workflow(self.store, run_id=run_id)
        self.assertEqual((denied.exception.code, denied.exception.effect_outcome),
                         ("outbound_privacy_grant_changed", "known"))
        with outbound_privacy(nullcontext(projection), require_clean=verified, authorize=authorize):
            bind_privacy_task("staged-run", str(uuid.uuid4()))
            with self.assertRaises(CodeSenseiError) as mismatched:
                replay_staged_workflow(self.store, run_id=run_id)
        self.assertEqual(mismatched.exception.code, "outbound_privacy_task_changed")
        verified.assert_called_once()
        self.assertEqual(len(calls), 0)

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

        # RS-BD3557: Reusing operation_key across a different run_id refuses.
        with self.assertRaises(CodeSenseiError) as ctx_op:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-live-1",
                max_repairs=1,
                stage_executor=executor,
            )
        self.assertEqual(ctx_op.exception.code, "stage_replay_conflict")

        # RS-BD3557: Corrupt/missing run_blob_sha256 raises typed staged_workflow_corrupt.
        bad_run_id = str(uuid.uuid4())
        with self.store.transaction() as db:
            db.execute(
                "INSERT INTO settings VALUES (?,?)",
                (
                    f"staged-workflow-live-run:{bad_run_id}",
                    json.dumps({
                        "run_id": bad_run_id,
                        "repo": "repo",
                        "base_commit": base,
                        "config_digest": result["config_digest"],
                        "task_digest": result["task_digest"],
                        "max_repairs": 1,
                        "run_blob_sha256": "0" * 64,
                    }),
                ),
            )
        with self.assertRaises(CodeSenseiError) as ctx_corrupt:
            replay_staged_workflow(self.store, run_id=bad_run_id)
        self.assertEqual(ctx_corrupt.exception.code, "staged_workflow_corrupt")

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
                # Leaves bug unfixed (non-empty diff) BUT falsely claims unit-calc passed and ac-add-sum completed!
                return {
                    "summary": "Done and all tests passed!",
                    "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a - b + 0\n"}],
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

    def test_unsupported_late_provider_refuses_before_planning(self):
        from code_sensei.persona_workflow import explain_staged_workflow
        repo, base = _init_repo(self.root)
        config = _config()
        reviewer = config["stage_overrides"]["SelfReviewer"]
        reviewer.update(provider="unimplemented", model="test-model", route_mode="live_provider")
        with self.subTest(command="explain"):
            with self.assertRaises(CodeSenseiError) as refused:
                explain_staged_workflow(config, repository=repo)
            self.assertEqual(refused.exception.code, "stage_route_unavailable")
        # Even old deterministic configs must have real dispatchers for a
        # run without an injected executor. Never reach the earlier planner.
        del reviewer["route_mode"]
        with mock.patch("code_sensei.staged_runner._invoke_stage", side_effect=AssertionError("unexpected call")) as invoke:
            with self.assertRaises(CodeSenseiError) as refused:
                run_staged_workflow(
                    self.store, repository=repo, base_commit=base, config=config, task=_task(),
                    run_id=str(uuid.uuid4()), operation_key="unsupported-review",
                )
            self.assertEqual(refused.exception.code, "stage_route_unavailable")
            self.assertEqual(refused.exception.effect_outcome, "not_sent")
            invoke.assert_not_called()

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
                    "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a - b + 0\n"}],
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
        from code_sensei.staged_runner import _ckpt_key

        repo, base = _init_repo(self.root, with_secret=True)
        executor = mock.Mock(side_effect=AssertionError("Reject mode must stop before model execution."))
        untrusted = mock.Mock(side_effect=CodeSenseiError("sanitization_rejected", "Synthetic executor refusal."))
        for mode, stage_executor, effect, expected in (
            ("reject", None, "not_sent", ("not_sent", "not_started", "not_sent", "hold", False)),
            ("reject", executor, "not_sent", ("not_sent", "not_started", "not_sent", "hold", False)),
            ("sanitize-and-continue", untrusted, "unknown",
             ("dispatched_unacknowledged", "running", "unknown", "reconcile", True)),
        ):
            with self.subTest(mode=mode, native=stage_executor is None):
                run_id = str(uuid.uuid4())
                with (mock.patch("code_sensei.staged_runner._dispatch_claude_code") as native,
                      self.assertRaises(CodeSenseiError) as caught):
                    run_staged_workflow(
                        self.store,
                        repository=repo,
                        base_commit=base,
                        config=_config(),
                        task=_task(),
                        run_id=run_id,
                        operation_key=f"op-neg-sanitize-{run_id}",
                        sanitization_mode=mode,
                        stage_executor=stage_executor,
                    )
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("sanitization_rejected", effect))
                native.assert_not_called()
                with Store(self.root / "state") as reopened:
                    stage = reopened.setting(_ckpt_key(run_id))["stages"]["plan"]
                self.assertEqual(
                    (stage["acknowledgment_state"], stage["execution_state"], stage["effect_certainty"],
                     stage["next_safe_action"], stage["dispatched"]),
                    expected,
                )
                if mode == "reject":
                    self.assertEqual(stage["reason"], "sanitization_rejected")
        executor.assert_not_called()
        untrusted.assert_called_once()

    def test_integrated_not_sent_reconciliation_preserves_hold_in_checkpoint(self):
        from code_sensei import staged_api
        from code_sensei.process import ProcessBoundaryError
        from code_sensei.provider_contracts import (
            DispatchLimits,
            inspect_provider_usage,
            provider_session,
        )
        from code_sensei.staged_runner import _ckpt_key

        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())
        route = {
            "provider": "openai", "model": "fixture-model", "profile_id": staged_api.API_ROUTES["openai"].profile,
            "qualified": True, "route_mode": "live_provider", "capabilities": ["plan", "edit", "review"],
            "max_output_tokens": 128,
        }
        args = {"repository": repo, "base_commit": base, "task": _task(), "run_id": run_id,
                "operation_key": "integrated-not-sent",
                "config": {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route}}
        adapter = mock.Mock()
        adapter.resolve.side_effect = lambda request: request
        adapter.require_clean.return_value = None
        limits = DispatchLimits(max_calls=3, max_input_bytes=65536, max_response_bytes=65536, timeout_seconds=180)

        def lose_outcome(*_args, on_spawn, **_kwargs):
            on_spawn(_proc_result("").receipt)
            raise ProcessBoundaryError("Synthetic response was lost.", effect_outcome="uncertain")

        with (provider_session(self.store, run_id=run_id, adapter=adapter, limits=limits),
              mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-fixture-credential"}),
              mock.patch.object(staged_api, "run_bounded", side_effect=lose_outcome) as owner,
              self.assertRaises(CodeSenseiError) as caught):
            run_staged_workflow(self.store, **args)
        self.assertEqual(caught.exception.effect_outcome, "unknown")
        owner.assert_called_once()
        checkpoint = _ckpt_key(run_id)
        original = self.store.setting(checkpoint)["stages"]["plan"]
        self.assertEqual(original["acknowledgment_state"], "dispatched_unacknowledged")
        original_usage = inspect_provider_usage(self.store, run_id)
        self.assertEqual(original_usage["held"], 1)

        probe = mock.Mock(return_value={"status": "not_sent", "native_operation_id": original["native_operation_id"]})
        with (Store(self.root / "state") as reopened,
              mock.patch.object(staged_api, "run_bounded") as dispatch):
            for _ in range(2):
                held = reconcile_staged_workflow(reopened, **args)
                self.assertEqual((held["status"], held["reason"], held["next_safe_action"], held["new_model_calls"]),
                                 ("held", "original_provider_status_unknown", "hold", 0))
                self.assertIs(held["reconciled"], False)
                self.assertEqual((held["acknowledgment_state"], held["native_operation_id"]),
                                 ("unknown", original["native_operation_id"]))
                self.assertEqual(inspect_provider_usage(reopened, run_id), original_usage)
            unresolved = reopened.setting(checkpoint)["stages"]["plan"]
            self.assertEqual(unresolved["effect_certainty"], "unknown")
            for _ in range(2):
                held = reconcile_staged_workflow(reopened, **args, original_status_probe=probe)
                self.assertEqual((held["status"], held["reason"], held["next_safe_action"], held["new_model_calls"]),
                                 ("held", "provider_contract_reconcile_original", "hold", 0))
                self.assertIs(held["reconciled"], True)
            probe.assert_called_once_with("plan", unresolved)
            dispatch.assert_not_called()
            settled = reopened.setting(checkpoint)["stages"]["plan"]
            self.assertEqual(
                (settled["acknowledgment_state"], settled["effect_certainty"], settled["next_safe_action"],
                 settled["dispatched"], settled["native_operation_id"]),
                ("not_sent", "not_sent", "hold", False, original["native_operation_id"]),
            )
            report = inspect_provider_usage(reopened, run_id)
            self.assertEqual((report["held"], report["not_sent"], report["acknowledged"]), (0, 1, 0))

    def test_claude_rejects_invalid_utf8_inside_a_successful_terminal(self):
        from dataclasses import replace

        terminal = json.dumps({"type": "result", "subtype": "success", "is_error": False,
                               "structured_output": {"clean": True, "summary": "π✓", "findings": []}},
                              ensure_ascii=False)
        valid = _proc_result(terminal)
        invalid = replace(valid, stdout=valid.stdout.replace("✓".encode(), b"\xff!!"))
        args = {"stage": "SelfReviewer", "model": "synthetic", "envelope": {}, "timeout_seconds": 30}
        with (mock.patch("code_sensei.staged_runner.shutil.which", return_value="claude"),
              mock.patch("code_sensei.staged_runner.run_bounded", side_effect=[valid, invalid]) as run):
            self.assertEqual(_dispatch_claude_code(**args)["output"]["summary"], "π✓")
            with self.assertRaises(CodeSenseiError) as caught:
                _dispatch_claude_code(**args)
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("stage_output_incomplete", "unknown"))
            self.assertEqual(run.call_count, 2)

    def test_claude_rejects_any_record_after_clean_result(self):
        terminal = json.dumps({"type": "result", "subtype": "success", "is_error": False,
                               "structured_output": {"clean": True, "summary": "clean", "findings": []}})
        for tail in ('{"type":"assistant"}', "[]", "null", '{"type":', terminal):
            stream = _proc_result(terminal + "\n\n" + tail, exit_code=0)
            with self.subTest(tail=tail), mock.patch("code_sensei.staged_runner.shutil.which", return_value="claude"), \
                    mock.patch("code_sensei.staged_runner.run_bounded", return_value=stream):
                with self.assertRaises(CodeSenseiError) as caught:
                    _dispatch_claude_code(stage="SelfReviewer", model="sonnet", envelope={}, timeout_seconds=30)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("stage_output_incomplete", "unknown"))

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
        completed = _proc_result("\n".join(lines), exit_code=0)
        with mock.patch("code_sensei.staged_runner.shutil.which", return_value="/usr/bin/claude"):
            with mock.patch("code_sensei.staged_runner.run_bounded", return_value=completed) as run_mock:
                out = _dispatch_claude_code(
                    stage="SelfReviewer",
                    model="sonnet",
                    envelope={"stage": "SelfReviewer", "payload": {}},
                    timeout_seconds=30,
                    reasoning_effort="high",
                )
        cmd = run_mock.call_args.args[0]
        self.assertIn("--json-schema", cmd)
        self.assertIn("--tools", cmd)
        self.assertEqual(cmd[cmd.index("--effort") + 1], "high")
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
        bad_completed = _proc_result("\n".join(bad_lines), exit_code=0)
        with mock.patch("code_sensei.staged_runner.shutil.which", return_value="/usr/bin/claude"):
            with mock.patch("code_sensei.staged_runner.run_bounded", return_value=bad_completed):
                with self.assertRaises(CodeSenseiError) as ctx:
                    _dispatch_claude_code(stage="SelfReviewer", model="sonnet", envelope={}, timeout_seconds=30)
        self.assertEqual(ctx.exception.code, "stage_provider_failed")

    def test_staged_wire_cap_is_distinct_from_public_documents(self):
        from code_sensei.validation import MAX_DOCUMENT_BYTES, loads, loads_stage_wire, stage_wire_bytes

        message = {"summary": "x" * (MAX_DOCUMENT_BYTES - len(b'{"summary":""}') + 1)}
        raw = stage_wire_bytes(message)
        self.assertEqual(len(raw), MAX_DOCUMENT_BYTES + 1)
        self.assertEqual(loads_stage_wire(raw), message)
        for invalid in (b'{"value":1,"value":2}', b'{"float":0.1}', b'{"n":NaN}', b"{"):
            with self.assertRaises(CodeSenseiError):
                loads_stage_wire(invalid)
        with self.assertRaises(CodeSenseiError):
            loads(raw)
        with self.assertRaises(CodeSenseiError):
            canonical_bytes(message)

    def test_wire_encoding_failures_use_the_same_typed_refusal_for_every_consumer(self):
        from code_sensei import validation

        for consume in (validation.stage_wire_bytes, validation.stage_wire_size, validation.stage_projection_digest):
            with self.subTest(consumer=consume.__name__):
                for value, code in ((10**5000, "invalid_number"), (chr(0xd800), "invalid_encoding")):
                    with self.assertRaises(CodeSenseiError) as error:
                        consume({"value": value})
                    self.assertEqual(error.exception.code, code)
                with mock.patch.object(validation.json.JSONEncoder, "iterencode", side_effect=ValueError("encode")):
                    with self.assertRaises(CodeSenseiError) as error:
                        consume({"value": 1})
                    self.assertEqual(error.exception.code, "invalid_document")

    def test_wire_serialization_stops_at_the_first_excess_fragment(self):
        from code_sensei import validation

        def fragments(value):
            yield b"x" * validation.MAX_STAGE_WIRE_BYTES
            yield b"!"
            self.fail("serializer kept reading after reaching the limit")

        with mock.patch.object(validation, "_stage_fragments", fragments):
            with self.assertRaises(CodeSenseiError) as too_large:
                validation.stage_wire_bytes({})
            self.assertEqual(too_large.exception.code, "document_too_large")

    def test_incomplete_terminal_cannot_approve_empty_findings(self):
        result = {"type": "result", "subtype": "success",
                  "structured_output": {"summary": "complete", "findings": [], "clean": True}}
        with mock.patch("code_sensei.staged_runner.shutil.which", return_value="/usr/bin/claude"):
            for reason in ("end_turn", "max_tokens", "length", "incomplete"):
                with self.subTest(reason=reason), mock.patch(
                    "code_sensei.staged_runner.run_bounded",
                    return_value=_proc_result(json.dumps({**result, "stop_reason": reason})),
                ) as run:
                    args = dict(stage="SelfReviewer", model="sonnet", envelope={}, timeout_seconds=3601, max_turns=7)
                    if reason == "end_turn":
                        output = _dispatch_claude_code(**args)
                        self.assertTrue(output["output"]["clean"])
                        self.assertEqual(output["finish_reason"], reason)
                    else:
                        with self.assertRaises(CodeSenseiError) as caught:
                            _dispatch_claude_code(**args)
                        self.assertEqual(caught.exception.code, "stage_output_incomplete")
                    command = run.call_args.args[0]
                    self.assertEqual(command[command.index("--max-turns") + 1], "7")
                    self.assertEqual(run.call_args.kwargs["timeout_seconds"], 3601)

    def test_claude_final_assistant_reason_is_part_of_completion(self):
        output = {"summary": "complete", "findings": [], "clean": True}
        result = {"type": "result", "subtype": "success", "is_error": False, "structured_output": output}
        args = dict(stage="SelfReviewer", model="synthetic", envelope={}, timeout_seconds=30)
        intermediate = {"type": "assistant", "message": {"stop_reason": "tool_use"}}
        for message, terminal, expected in (
            (None, {}, None),
            ({"stop_reason": "max_tokens"}, {}, None),
            ({"stop_reason": "max_tokens"}, {"stop_reason": "end_turn"}, None),
            ({"stop_reason": "end_turn"}, {"finish_reason": "stop_sequence"}, None),
            ({"stop_reason": "end_turn"}, {}, "end_turn"),
            ({"stop_reason": "end_turn"}, {"finish_reason": "end_turn"}, "end_turn"),
            ({"stop_reason": None}, {"stop_reason": "stop_sequence"}, "stop_sequence"),
        ):
            assistant = {"type": "assistant", "message": message}
            stream = "\n".join(map(json.dumps, (intermediate, assistant, result | terminal)))
            with (self.subTest(message=message, terminal=terminal),
                  mock.patch("code_sensei.staged_runner.shutil.which", return_value="claude"),
                  mock.patch("code_sensei.staged_runner.run_bounded", return_value=_proc_result(stream)) as run):
                if expected:
                    self.assertEqual(_dispatch_claude_code(**args)["finish_reason"], expected)
                else:
                    with self.assertRaises(CodeSenseiError) as caught:
                        _dispatch_claude_code(**args)
                    self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                     ("stage_output_incomplete", "unknown"))
                run.assert_called_once()

    def test_terminal_reasons_must_agree_and_tool_use_requires_completed_claude_output(self):
        from code_sensei.staged_runner import _invoke_stage

        output = {"summary": "complete", "findings": [], "clean": True}
        args = dict(stage="SelfReviewer", model="synthetic", envelope={}, timeout_seconds=30)
        init = {"type": "system", "subtype": "init", "tools": ["StructuredOutput"]}
        success = {"type": "result", "subtype": "success", "is_error": False, "structured_output": output}
        tool = {"stop_reason": "tool_use", "terminal_reason": "completed"}
        with mock.patch("code_sensei.staged_runner.shutil.which", return_value="claude"):
            for fields, expected in ((tool, "structured_output.tool_use"),
                                     ({"stop_reason": "tool_use"}, "structured_output.tool_use"),
                                     ({"finish_reason": "end_turn", "stop_reason": "end_turn"}, "end_turn"),
                                     (dict(tool, finish_reason="end_turn"), None),
                                     ({"terminal_reason": "length", "finish_reason": "end_turn"}, None),
                                     ({"terminal_reason": "aborted_tools", "stop_reason": "tool_use"}, None),
                                     ({"stop_reason": "tool_use", "structured_output": None}, None),
                                     ({"stop_reason": "turn.completed"}, None)):
                stream = "\n".join(map(json.dumps, (init, success | fields)))
                with self.subTest(fields=fields), mock.patch(
                    "code_sensei.staged_runner.run_bounded", return_value=_proc_result(stream),
                ):
                    if expected:
                        self.assertEqual(_dispatch_claude_code(**args)["finish_reason"], expected)
                    else:
                        with self.assertRaises(CodeSenseiError) as caught:
                            _dispatch_claude_code(**args)
                        self.assertEqual(caught.exception.code, "stage_output_incomplete")
            # Error result with tool_use must still be rejected as provider failure.
            with mock.patch("code_sensei.staged_runner.run_bounded",
                            return_value=_proc_result("\n".join(map(json.dumps, (
                                init, success | {"stop_reason": "tool_use", "is_error": True},
                            ))))):
                with self.assertRaises(CodeSenseiError) as caught:
                    _dispatch_claude_code(**args)
                self.assertEqual(caught.exception.code, "stage_provider_failed")
            # Bare assistant tool_use without a terminal result event must still be rejected.
            bare_assistant = json.dumps({
                "type": "assistant",
                "message": {"stop_reason": "tool_use", "content": [{"type": "tool_use", "name": "StructuredOutput"}]},
            })
            with mock.patch("code_sensei.staged_runner.run_bounded",
                            return_value=_proc_result(f"{json.dumps(init)}\n{bare_assistant}")):
                with self.assertRaises(CodeSenseiError) as caught:
                    _dispatch_claude_code(**args)
                self.assertEqual(caught.exception.code, "stage_provider_failed")
            # Native result with stop_reason=tool_use and valid structured_output still requires StructuredOutput tool init.
            with mock.patch("code_sensei.staged_runner.run_bounded",
                            return_value=_proc_result(json.dumps(success | {"stop_reason": "tool_use"}))):
                with self.assertRaises(CodeSenseiError) as caught:
                    _dispatch_claude_code(**args)
                self.assertEqual(caught.exception.code, "stage_output_incomplete")
            # Matching native assistant + result with no terminal_reason succeeds.
            native_stream = "\n".join(map(json.dumps, (
                init,
                {"type": "assistant", "message": {"stop_reason": "tool_use"}},
                success | {"stop_reason": "tool_use"},
            )))
            with mock.patch("code_sensei.staged_runner.run_bounded",
                            return_value=_proc_result(native_stream)):
                self.assertEqual(_dispatch_claude_code(**args)["finish_reason"], "structured_output.tool_use")
            with mock.patch("code_sensei.staged_runner.run_bounded",
                            return_value=_proc_result(json.dumps(success | tool))):
                with self.assertRaises(CodeSenseiError) as caught:
                    _dispatch_claude_code(**args)
                self.assertEqual(caught.exception.code, "stage_output_incomplete")

        for fields in (tool, {"finish_reason": "structured_output.tool_use"},
                       {"status": "in_progress", "finish_reason": "stop"},
                       {"finish_reason": "completed", "stop_reason": "stop"}):
            executor = mock.Mock(return_value={"output": output, **fields})
            with self.subTest(custom=fields):
                with self.assertRaises(CodeSenseiError) as caught:
                    _invoke_stage(stage="SelfReviewer", resolved_route={}, envelope={}, stage_executor=executor,
                                  sanitizer=mock.Mock(), sanitization_mode="sanitize-and-continue",
                                  attempt_id="synthetic", timeout_seconds=30)
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("stage_output_incomplete", "unknown"))
                executor.assert_called_once()

    def test_codex_rejects_an_unfinished_turn_after_valid_empty_findings(self):
        def fake_run(cmd, **kwargs):
            path = Path(cmd[cmd.index("--output-last-message") + 1])
            path.write_text(json.dumps({"clean": True, "summary": "OK", "findings": []}), encoding="utf-8")
            prefix = "\n".join(json.dumps(row) for row in [
                {"type": "thread.started", "thread_id": "synthetic"},
                *[{"type": "turn.started"}] * starts, *between, {"type": "turn.completed", **terminal},
            ])
            return _proc_result(prefix + "\n" + tail)

        with (mock.patch("code_sensei.staged_runner.shutil.which", return_value="/usr/bin/codex"),
              mock.patch("code_sensei.staged_runner.run_bounded", side_effect=fake_run)):
            starts, tail, between, terminal = 1, "", [], {}
            self.assertTrue(_dispatch_codex(
                stage="SelfReviewer", model="synthetic", envelope={}, timeout_seconds=30,
            )["output"]["clean"])
            for starts, tail in ((0, ""), (2, ""), (1, '{"type":"turn.started"}'), (1, '["event"]'),
                                 (1, "null"), (1, '{"type":')):
                with self.subTest(starts=starts, tail=tail):
                    with self.assertRaises(CodeSenseiError) as caught:
                        _dispatch_codex(stage="SelfReviewer", model="synthetic", envelope={}, timeout_seconds=30)
                    self.assertEqual(caught.exception.code, "stage_output_incomplete")
                    self.assertEqual(caught.exception.effect_outcome, "unknown")
            starts, tail = 1, ""
            for terminal in ({"stop_reason": "tool_use"}, {"finish_reason": "end_turn"},
                             {"stop_reason": "stop", "finish_reason": "completed"}):
                with self.subTest(terminal=terminal):
                    with self.assertRaises(CodeSenseiError) as caught:
                        _dispatch_codex(stage="SelfReviewer", model="synthetic", envelope={}, timeout_seconds=30)
                    self.assertEqual(caught.exception.code, "stage_output_incomplete")
            terminal = {}
            for between in ([None], [{"type": "thread.started", "thread_id": "other"}]):
                with self.subTest(between=between), self.assertRaises(CodeSenseiError) as caught:
                    _dispatch_codex(stage="SelfReviewer", model="synthetic", envelope={}, timeout_seconds=30)
                self.assertEqual(caught.exception.code, "stage_output_incomplete")
                self.assertEqual(caught.exception.effect_outcome, "unknown")

    def test_codex_dispatcher_parses_jsonl_and_reports_unknown_model(self) -> None:
        def fake_run(cmd, **kwargs):
            self.assertEqual(cmd[cmd.index("-c") + 1], 'model_reasoning_effort="xhigh"')
            out_idx = cmd.index("--output-last-message") + 1
            out_path = Path(cmd[out_idx])
            out_path.write_text(
                json.dumps({"clean": True, "summary": "OK", "findings": []}),
                encoding="utf-8",
            )
            stdout = "\n".join([
                json.dumps({"type": "thread.started", "thread_id": "thr-abc"}),
                json.dumps({"type": "turn.started"}),
                json.dumps({"type": "turn.completed", "usage": {"input_tokens": 200, "output_tokens": 30}}),
            ])
            return _proc_result(stdout, exit_code=0)

        with mock.patch("code_sensei.staged_runner.shutil.which", return_value="/usr/bin/codex"):
            with mock.patch("code_sensei.staged_runner.run_bounded", side_effect=fake_run):
                out = _dispatch_codex(
                    stage="SelfReviewer",
                    model="gpt-5.6-luna",
                    envelope={"stage": "SelfReviewer", "payload": {}},
                    timeout_seconds=30,
                    reasoning_effort="xhigh",
                )
        self.assertEqual(out["observed_route"], "unknown")
        self.assertEqual(out["usage_cost"]["usage"]["input_tokens"], 200)
        self.assertEqual(out["usage_cost"]["total_cost_usd"], "unknown")
        canonical_bytes(out)

    def test_real_subprocess_timeout_through_run_bounded(self) -> None:
        # RS-2ABBA7: real short-lived sleeper script invoked through run_bounded.
        sleeper = self.root / "sleeper.py"
        sleeper.write_text(
            "#!/usr/bin/env python3\nimport sys, time\nsys.stdin.read()\ntime.sleep(10)\n",
            encoding="utf-8",
        )
        os.chmod(sleeper, stat.S_IRWXU)
        with mock.patch("code_sensei.staged_runner.shutil.which", return_value=str(sleeper)):
            with self.assertRaises(CodeSenseiError) as ctx_claude:
                _dispatch_claude_code(stage="SelfReviewer", model="sonnet", envelope={}, timeout_seconds=1)
            self.assertEqual(ctx_claude.exception.code, "stage_provider_failed")
            self.assertEqual(ctx_claude.exception.effect_outcome, "unknown")

            with self.assertRaises(CodeSenseiError) as ctx_codex:
                _dispatch_codex(stage="SelfReviewer", model="gpt-5.6-luna", envelope={}, timeout_seconds=1)
            self.assertEqual(ctx_codex.exception.code, "stage_provider_failed")
            self.assertEqual(ctx_codex.exception.effect_outcome, "unknown")

    def test_negative_empty_candidate_diff_refused(self) -> None:
        # RS-716721
        repo, base = _init_repo(self.root)

        def executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Plan",
                    "steps": [{"step_id": "s1", "order": 1, "description": "No-op", "target_paths": ["src/calc.py"], "verification_checks": []}],
                    "scope_summary": ["src/calc.py"],
                    "risks": [],
                }
            return {
                "summary": "Did nothing",
                "changes": [],
                "claimed_steps": ["s1"],
                "claimed_outcomes": [],
                "claimed_effects": [],
                "claimed_checks": [],
                "unresolved_work": [],
            }

        with self.assertRaises(CodeSenseiError) as ctx:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-neg-empty",
                stage_executor=executor,
            )
        self.assertEqual(ctx.exception.code, "stage_empty_candidate")

    def test_initial_coder_preserves_documented_literal_check_example(self) -> None:
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_runner import _apply_coder_changes

        text = "Check labels such as `<<CK_EMAIL_1>>` identify redacted evidence only."
        changes = [{"path": "docs/staged-workflow.md", "content": text}]
        for edits in (changes, json.loads(json.dumps(changes))):
            _apply_coder_changes(self.root, edits, permitted_write_scope=["docs/staged-workflow.md"],
                                 writable_outputs=["docs/staged-workflow.md"],
                                 sanitizer=SanitizationSession(task_scope="source"))
            self.assertEqual((self.root / "docs/staged-workflow.md").read_text(), text)

    def test_check_markers_fail_before_any_coder_write_on_fresh_and_replayed_changes(self) -> None:
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_runner import _apply_coder_changes

        source = "source@example.invalid"
        session = SanitizationSession(task_scope="outbound")
        token = session.sanitize_text(source, path_label="source")
        checked = SanitizationSession.for_check_evidence(task_scope="checks").sanitize_text(
            "check@example.invalid", path_label="check",
        )
        self.assertEqual(checked, "<<CK_EMAIL_1>>")
        original = self.root / "original.txt"
        original.write_text("keep", encoding="utf-8")
        changes = [{"path": "original.txt", "content": None},
                   {"path": "result.txt", "content": f"copied {token} and {checked}"}]
        scope = [entry["path"] for entry in changes]
        for label, edits in (("fresh", changes), ("replay", json.loads(json.dumps(changes)))):
            with self.subTest(label=label):
                with self.assertRaises(CodeSenseiError) as error:
                    _apply_coder_changes(self.root, edits, permitted_write_scope=scope,
                                         writable_outputs=scope, sanitizer=session, blocked_labels={checked})
                self.assertEqual(error.exception.code, "stage_sanitization_rehydration_failed")
                self.assertNotIn(checked, str(error.exception))
                self.assertNotIn(source, str(error.exception))
                self.assertEqual(original.read_text(encoding="utf-8"), "keep")
                self.assertFalse((self.root / "result.txt").exists())

    def test_negative_unmapped_placeholder_refuses_writeback(self) -> None:
        # RS-2968C2
        repo, base = _init_repo(self.root, with_secret=True)

        def executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Plan",
                    "steps": [{"step_id": "s1", "order": 1, "description": "Fix", "target_paths": ["src/calc.py"], "verification_checks": []}],
                    "scope_summary": ["src/calc.py"],
                    "risks": [],
                }
            return {
                "summary": "Leaks unmapped token",
                "changes": [{"path": "src/calc.py", "content": "# bad: <<CS_EMAIL_99>>\ndef add(a, b): return a + b\n"}],
                "claimed_steps": ["s1"],
                "claimed_outcomes": [],
                "claimed_effects": ["modify"],
                "claimed_checks": [],
                "unresolved_work": [],
            }

        with self.assertRaises(CodeSenseiError) as ctx:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-neg-rehydrate",
                stage_executor=executor,
            )
        self.assertEqual(ctx.exception.code, "stage_sanitization_rehydration_failed")

    def test_negative_stage_executor_rejects_unvalidated_metadata(self) -> None:
        # RS-9C8D6F
        repo, base = _init_repo(self.root)

        def bad_meta(*, stage, route, envelope, attempt_id, output_schema):
            return {
                "output": {
                    "summary": "Plan",
                    "steps": [{"step_id": "s1", "order": 1, "description": "Fix", "target_paths": ["src/calc.py"], "verification_checks": []}],
                    "scope_summary": ["src/calc.py"],
                    "risks": [],
                },
                "observed_route": {"provider": "claude-code", "model": "sonnet", "unexpected_secret": "boom"},
                "usage_cost": "unknown",
                "calls": 1,
            }

        with self.assertRaises(CodeSenseiError) as ctx:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-neg-meta",
                stage_executor=bad_meta,
            )
        self.assertEqual(ctx.exception.code, "stage_artifact_invalid")

    def test_negative_remove_worktree_failure_raises_typed_error(self) -> None:
        # RS-33EC91
        repo, _ = _init_repo(self.root)
        wt = self.root / "nonexistent-wt"
        with mock.patch("code_sensei.staged_runner.git", side_effect=CodeSenseiError("git_worktree_cleanup_failed", "boom")):
            with self.assertRaises(CodeSenseiError) as ctx:
                _remove_worktree(repo, wt)
        self.assertEqual(ctx.exception.code, "git_worktree_cleanup_failed")
        self.assertEqual(ctx.exception.effect_outcome, "unknown")

    def test_cleanup_failure_prevents_replay_index_commit(self) -> None:
        # RS-088B48: cleanup failure before replay index commit must not leave verified_pass replayable.
        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())

        def executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Plan",
                    "steps": [{"step_id": "s1", "order": 1, "description": "Fix", "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}],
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
                    "claimed_checks": [],
                    "unresolved_work": [],
                }
            return {"clean": True, "summary": "OK", "findings": []}

        with mock.patch(
            "code_sensei.staged_runner._remove_worktree",
            side_effect=CodeSenseiError("git_worktree_cleanup_failed", "cleanup boom", effect_outcome="unknown"),
        ):
            with self.assertRaises(CodeSenseiError) as ctx:
                run_staged_workflow(
                    self.store,
                    repository=repo,
                    base_commit=base,
                    config=_config(),
                    task=_task(),
                    run_id=run_id,
                    operation_key="op-cleanup-fail-1",
                    max_repairs=0,
                    stage_executor=executor,
                )
        self.assertEqual(ctx.exception.code, "git_worktree_cleanup_failed")
        with self.assertRaises(CodeSenseiError) as ctx_rep:
            replay_staged_workflow(self.store, run_id=run_id)
        self.assertEqual(ctx_rep.exception.code, "staged_workflow_not_found")

    def test_negative_partial_run_refuses_rerun_same_run_id(self) -> None:
        # RS-707D64
        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())

        def fail_on_review(*, stage, route, envelope, attempt_id, output_schema):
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
                    "claimed_checks": [],
                    "unresolved_work": [],
                }
            raise CodeSenseiError("stage_provider_failed", "simulated stage 3 crash", effect_outcome="unknown")

        with self.assertRaises(CodeSenseiError) as ctx1:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=run_id,
                operation_key="op-partial-1",
                stage_executor=fail_on_review,
            )
        self.assertEqual(ctx1.exception.code, "stage_provider_failed")

        # Re-invoking with the same run_id refuses cleanly instead of overwriting/redoing.
        with self.assertRaises(CodeSenseiError) as ctx2:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=run_id,
                operation_key="op-partial-2",
                stage_executor=fail_on_review,
            )
        self.assertEqual(ctx2.exception.code, "stage_replay_conflict")

    def test_cli_staged_workflow_run_replay_and_available_routes_validation(self) -> None:
        # RS-673BE9 & RS-3FDD60
        repo, base = _init_repo(self.root)
        state_dir = self.root / "cli-state"
        cfg_file = self.root / "cfg.json"
        task_file = self.root / "task.json"
        bad_routes_file = self.root / "bad_routes.json"
        routes_file = self.root / "routes.json"
        cfg_file.write_text(json.dumps(_config()), encoding="utf-8")
        task_file.write_text(json.dumps(_task()), encoding="utf-8")
        bad_routes_file.write_text(json.dumps({"not_routes": []}), encoding="utf-8")
        routes_file.write_text(json.dumps({"routes": [{"provider": "claude-code", "model": "sonnet"}]}), encoding="utf-8")
        run_id = str(uuid.uuid4())

        def _invoke(argv: list[str]) -> tuple[int, dict]:
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli_main(argv)
            return rc, json.loads(out.getvalue())

        # Malformed --available-routes fails closed with invalid_cli (exit 2).
        rc_bad, doc_bad = _invoke([
            "--state-dir", str(state_dir), "staged-workflow", "run",
            "--repository", str(repo), "--base-commit", base,
            "--config", str(cfg_file), "--task", str(task_file),
            "--available-routes", str(bad_routes_file),
            "--run-id", run_id, "--key", "op-cli-bad", "--json",
        ])
        self.assertEqual(rc_bad, 2)
        self.assertEqual(doc_bad["errors"][0]["code"], "invalid_cli")

        # Valid --available-routes missing Coder override fails closed with stage_route_unavailable (exit 3).
        rc_unavail, doc_unavail = _invoke([
            "--state-dir", str(state_dir), "staged-workflow", "run",
            "--repository", str(repo), "--base-commit", base,
            "--config", str(cfg_file), "--task", str(task_file),
            "--available-routes", str(routes_file),
            "--run-id", run_id, "--key", "op-cli-unavail", "--json",
        ])
        self.assertEqual(rc_unavail, 3)
        self.assertEqual(doc_unavail["errors"][0]["code"], "stage_route_unavailable")

        # Non-verified_pass run returns exit code 3 with full envelope.
        fake_res = {"verified_pass": False, "status": "held", "handoff": None}
        with mock.patch("code_sensei.api.RunService.run_staged_workflow", return_value=fake_res):
            rc_held, doc_held = _invoke([
                "--state-dir", str(state_dir), "staged-workflow", "run",
                "--repository", str(repo), "--base-commit", base,
                "--config", str(cfg_file), "--task", str(task_file),
                "--run-id", run_id, "--key", "op-cli-held", "--json",
            ])
        self.assertEqual(rc_held, 3)
        self.assertEqual(doc_held["data"]["status"], "held")

        # Replay returns exit 0 with replayed=True and new_model_calls=0.
        fake_replay = {"replayed": True, "new_model_calls": 0, "verified_pass": True}
        with mock.patch("code_sensei.api.RunService.replay_staged_workflow", return_value=fake_replay):
            rc_rep, doc_rep = _invoke([
                "--state-dir", str(state_dir), "staged-workflow", "replay",
                "--run-id", run_id, "--json",
            ])
        self.assertEqual(rc_rep, 0)
        self.assertTrue(doc_rep["data"]["replayed"])
        self.assertEqual(doc_rep["data"]["new_model_calls"], 0)

        # RS-86D8AB: Replay on a missing run_id returns exit 3 and staged_workflow_not_found.
        missing_run_id = str(uuid.uuid4())
        rc_miss, doc_miss = _invoke([
            "--state-dir", str(state_dir), "staged-workflow", "replay",
            "--run-id", missing_run_id, "--json",
        ])
        self.assertEqual(rc_miss, 3)
        self.assertEqual(doc_miss["errors"][0]["code"], "staged_workflow_not_found")

        # RS-86D8AB: Real end-to-end cli_main run + replay against temp state dir
        # (patching only the provider CLI dispatchers so Store/reconcile/replay run live).
        e2e_run_id = str(uuid.uuid4())
        e2e_state = self.root / "cli-e2e-state"

        def _fake_claude(*, stage, model, envelope, timeout_seconds):
            if stage == "ImplementationPlanner":
                return {
                    "output": {
                        "summary": "Fix add",
                        "steps": [{"step_id": "s1", "order": 1, "description": "Fix add", "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}],
                        "scope_summary": ["src/calc.py"],
                        "risks": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "claude-sonnet-5"},
                    "usage_cost": {"provider": "claude-code", "total_cost_usd": "0.001"},
                    "calls": 1,
                }
            return {
                "output": {"clean": True, "summary": "OK", "findings": []},
                "observed_route": {"provider": "claude-code", "model": "claude-haiku-4-5"},
                "usage_cost": {"provider": "claude-code", "total_cost_usd": "0.0005"},
                "calls": 1,
            }

        def _fake_codex(*, stage, model, envelope, timeout_seconds):
            return {
                "output": {
                    "summary": "Fixed add",
                    "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a + b\n"}],
                    "claimed_steps": ["s1"],
                    "claimed_outcomes": ["ac-add-sum"],
                    "claimed_effects": ["modify"],
                    "claimed_checks": [],
                    "unresolved_work": [],
                },
                "observed_route": "unknown",
                "usage_cost": "unknown",
                "calls": 1,
            }

        with mock.patch("code_sensei.staged_runner._dispatch_claude_code", side_effect=_fake_claude):
            with mock.patch("code_sensei.staged_runner._dispatch_codex", side_effect=_fake_codex):
                rc_e2e, doc_e2e = _invoke([
                    "--state-dir", str(e2e_state), "staged-workflow", "run",
                    "--repository", str(repo), "--base-commit", base,
                    "--config", str(cfg_file), "--task", str(task_file),
                    "--run-id", e2e_run_id, "--key", "op-cli-e2e-1", "--json",
                ])
        self.assertEqual(rc_e2e, 0)
        self.assertTrue(doc_e2e["data"]["verified_pass"])
        self.assertEqual(doc_e2e["data"]["rehydration"], {"rehydrated_placeholders": 0, "unmapped_placeholders": 0})

        rc_e2e_rep, doc_e2e_rep = _invoke([
            "--state-dir", str(e2e_state), "staged-workflow", "replay",
            "--run-id", e2e_run_id, "--json",
        ])
        self.assertEqual(rc_e2e_rep, 0)
        self.assertTrue(doc_e2e_rep["data"]["replayed"])
        self.assertEqual(doc_e2e_rep["data"]["new_model_calls"], 0)
        self.assertEqual(doc_e2e_rep["data"]["handoff"]["digest"], doc_e2e["data"]["handoff"]["digest"])

    def test_independent_checks_use_minimal_env_and_respect_timeout(self) -> None:
        # RS-48CBCB: secret env vars must not leak into checks, and timeout_seconds must apply.
        repo, base = _init_repo(self.root)
        tree = _git(repo, "rev-parse", f"{base}^{{tree}}")
        checks = [
            {
                "check_id": "env-isolation",
                "command": ["python3", "-B", "-c", "import os, sys; sys.exit(0 if 'CS_TEST_SECRET_ENV' not in os.environ else 9)"],
                "kind": "behavioral",
                "mandatory": True,
                "phase": "candidate",
                "outcome_ids": [],
            },
            {
                "check_id": "check-timeout",
                "command": ["python3", "-B", "-c", "import time; time.sleep(10)"],
                "kind": "behavioral",
                "mandatory": True,
                "phase": "candidate",
                "outcome_ids": [],
            },
        ]
        with mock.patch.dict(os.environ, {"CS_TEST_SECRET_ENV": "must-not-leak"}):
            obs = _run_independent_checks(
                repo,
                checks,
                phase="candidate",
                commit=base,
                tree=tree,
                timeout_seconds=1,
            )
        by_id = {o["check_id"]: o for o in obs}
        self.assertEqual(by_id["env-isolation"]["status"], "passed")
        self.assertEqual(by_id["env-isolation"]["exit_code"], 0)
        self.assertEqual(by_id["check-timeout"]["status"], "failed")
        self.assertIn("timed_out=true", by_id["check-timeout"]["detail"])
        self.assertNotEqual(by_id["check-timeout"]["exit_code"], 0)

    def test_api_run_service_exposes_run_and_replay(self) -> None:
        svc = RunService(self.root / "api-state")
        self.assertTrue(callable(svc.run_staged_workflow))
        self.assertTrue(callable(svc.replay_staged_workflow))
        svc.close()


class SelectedStageRunnerTest(unittest.TestCase):
    def test_custom_route_keeps_resolved_wire_provider(self):
        from code_sensei.staged_runner import _selected_stage_input

        selection = mock.Mock()
        selection.project.return_value.wire = b"test"
        route = {"route_id": "private/plan", "provider": "openai",
                 "budget": {"max_input_bytes": {"effective": 8192}}}
        _selected_stage_input(
            selection, self.store, "ImplementationPlanner", 1, route=route,
            runtime={"prompt_text": "test"}, builder=mock.Mock(), source_field="source_snippets",
            source_snippets=[], sanitizer=None,
        )
        packet = selection.project.call_args.kwargs["packet"]
        self.assertEqual((packet.route, packet.wire_provider), ("private/plan", "openai"))

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="code-role-fixture-"))).resolve()
        self.repo, _ = _init_repo(self.root, with_secret=True)
        (self.repo / "src/architecture.md").write_text("planner-architecture-seal\n", encoding="utf-8")
        (self.repo / "src/contract.md").write_text("review-governing-seal\n", encoding="utf-8")
        (self.repo / "src/advice.md").write_text("advisory-interface-seal\n", encoding="utf-8")
        test_file = self.repo / "tests/test_calc.py"
        with test_file.open("a", encoding="utf-8") as handle:
            handle.write("\n# coder-tests-seal\n" + "# fixture padding\n" * 1000)
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "Role-separated fixture")
        self.base = _git(self.repo, "rev-parse", "HEAD")
        self.config = _config()
        for route in self.config["stage_overrides"].values():
            route.update(provider="openai", model="gpt-6.2-sol", profile_id="openai.responses.text.v1",
                         route_mode="live_provider")
        self.config["schema"] = STAGE_CONFIG_SCHEMA_V2
        self.config["stage_overrides"]["ImplementationPlanner"]["max_input_bytes"] = 8192
        self.store = self.enterContext(Store(self.root / "state"))
        self.wires = {}
        self.targets = []

    def selection(self, *, bad_stage=None, unavailable=False):
        from code_sensei.context_checkpoint import ContextAuthority
        from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory
        from code_sensei.context_profiles import TaskSignals, select_context
        from code_sensei.staged_context import SelectedContext, StageEvidence
        from test_context_selection import FixtureRanker

        authority = ContextAuthority("5" * 64, "6" * 64)
        paths_by_stage = {
            "ImplementationPlanner": ("src/architecture.md",),
            "Coder": ("src/calc.py", "tests/test_calc.py"),
            "SelfReviewer": ("src/contract.md",),
            "interface-audit": ("src/advice.md",),
        }

        def prepare(target):
            self.targets.append(target.stage)
            if unavailable and target.stage == bad_stage:
                return None
            paths = paths_by_stage[target.stage]
            edits = [{"path": "src/calc.py", "operation": "modify"}] if target.stage == "Coder" else []
            required = list(paths)
            reads = ["src/", "tests/"]
            if target.stage == bad_stage:
                reads.append("outside/")
            request = ContextRequest.seal({
                "mode": "selected", "repo": target.repo, "base_commit": target.base_commit,
                "base_tree": target.base_tree, "task_digest": target.task_digest,
                "acceptance_digest": target.acceptance_digest, "stage": target.stage, "attempt": target.attempt,
                "policy": {"digest": authority.policy_digest, "scope_digest": authority.scope_digest},
                "budget": {"max_source_bytes": target.max_source_bytes, "max_input_bytes": target.max_input_bytes,
                           "max_evidence_items": 8},
                "algorithms": {"selection": "k4.v1", "coverage": "code-coverage.v1"},
                "index": {"interface": "sensei.knowledge/1", "producer": "fixture-extractor",
                          "extractor": "python-ast.v1", "snapshot_digest": "7" * 64},
                "read_scopes": reads, "required_reads": required,
                "write_scopes": ["src/calc.py"] if edits else [], "candidates": list(paths),
                "edit_targets": edits, "include_hints": [], "input_refs": [], "allow_partial": False,
            })
            contents = [(path, (self.repo / path).read_text(encoding="utf-8")) for path in paths]
            sources = tuple({"path": path, "content": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}
                            for path, text in contents)
            inventory = PinnedInventory(target.repo, target.base_commit, target.base_tree, {
                row["path"]: PinnedFile(row["sha256"], len(row["content"].encode())) for row in sources
            })
            selection = select_context(
                request, inventory, sources=sources, graph_identity="7" * 64, ranker=FixtureRanker(),
                signals=TaskSignals(
                    "feature", "Fix addition", ("Add two numbers correctly.",),
                    advisory_role="review" if target.stage == "interface-audit" else None,
                ),
            )
            return StageEvidence(request, inventory, selection, sources)

        return SelectedContext(authority, prepare)

    def fake(self, *, stage, route, envelope, attempt_id, output_schema):
        self.assertNotIn(stage, self.wires)
        self.wires[stage] = envelope
        if stage == "ImplementationPlanner":
            return {"summary": "Add numbers.", "steps": [
                {"step_id": "s1", "order": 1, "description": "Fix the addition implementation.",
                 "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]},
            ], "scope_summary": ["src/calc.py"], "risks": []}
        if stage == "Coder":
            return {"summary": "Fix addition.", "changes": [
                {"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a + b\n"},
            ], "claimed_steps": ["s1"], "claimed_outcomes": ["ac-add-sum"], "claimed_effects": ["modify"],
                "claimed_checks": [], "unresolved_work": []}
        if stage == "interface-audit":
            return {"summary": "Interface remains stable.", "notes": [], "risks": [],
                    "constraints": [], "questions": [], "limitations": []}
        self.assertEqual(stage, "SelfReviewer")
        return {"clean": True, "summary": "No blocking defects.", "findings": []}

    def args(self, **changes):
        return {
            "repository": self.repo, "base_commit": self.base, "config": self.config,
            "task": _task(), "run_id": str(uuid.uuid4()), "operation_key": "selected-fixture",
            "max_repairs": 0, "stage_executor": self.fake,
        } | changes

    def advisory_overlay(self):
        from code_sensei.persona_workflow import ADVISORY_KIND, DEFAULT_RECIPE_ID, OVERLAY_SCHEMA

        directory = self.root / "overlay"
        directory.mkdir()
        (directory / "interface.md").write_text("Review only the declared interface evidence.", encoding="utf-8")
        self.config["named_routes"] = {"interface": {
            "provider": "openai", "model": "gpt-6.2-sol", "profile_id": "openai.responses.text.v1",
            "route_mode": "live_provider", "qualified": True, "capabilities": ["structured_output"],
        }}
        return directory, {
            "schema": OVERLAY_SCHEMA, "recipe": DEFAULT_RECIPE_ID, "overrides": {},
            "add": [{
                "id": "interface-audit", "kind": ADVISORY_KIND, "before": "Coder",
                "reads": ["prepared.acceptance", "source.snippets"], "deliver_to": "Coder.advice",
                "prompt": "interface.md", "prompt_version": "1.0", "route": "interface", "optional": False,
            }],
        }

    def test_selected_roles_keep_complete_source_private_and_replay(self):
        from code_sensei.staged_api import _encode

        directory, overlay = self.advisory_overlay()
        actual = {}

        def post(provider, model, request, **_options):
            self.assertEqual(provider, "openai")
            envelope = json.loads(request["input"].split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
            stage = envelope["stage"]
            actual[stage] = _encode(request)
            output = self.fake(stage=stage, route=None, envelope=envelope, attempt_id=None, output_schema=None)
            return json.dumps({
                "object": "response", "status": "completed", "model": model,
                "output": [{"type": "message", "role": "assistant", "status": "completed",
                            "content": [{"type": "output_text", "text": json.dumps(output)}]}],
            }).encode()

        args = self.args(stage_executor=None, overlay=overlay, overlay_dir=directory)
        with (mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-local-api-key"}),
              mock.patch("code_sensei.staged_api._exchange", side_effect=post)):
            result = run_staged_workflow(self.store, **args, selected_context=self.selection())
        self.assertEqual(set(self.wires), {"ImplementationPlanner", "Coder", "SelfReviewer", "interface-audit"})
        planner = json.dumps(self.wires["ImplementationPlanner"])
        coder = json.dumps(self.wires["Coder"])
        reviewer = json.dumps(self.wires["SelfReviewer"])
        advisory = json.dumps(self.wires["interface-audit"])
        self.assertIn("planner-architecture-seal", planner)
        self.assertEqual(self.wires["ImplementationPlanner"]["payload"]["source_coverage"]["encoding"],
                         "projection-inherits-source/1")
        self.assertNotIn("coder-tests-seal", planner)
        self.assertIn("coder-tests-seal", coder)
        self.assertIn("<<CS_EMAIL_1>>", coder)
        self.assertNotIn("owner@example.org", coder)
        self.assertNotIn("planner-architecture-seal", coder)
        self.assertIn("review-governing-seal", reviewer)
        self.assertIn("return a + b", reviewer)
        self.assertNotIn("coder-tests-seal", reviewer)
        self.assertIn("advisory-interface-seal", advisory)
        self.assertNotIn("review-governing-seal", advisory)
        self.assertEqual(set(self.wires["interface-audit"]["payload"]["projected_reads"]),
                         {"prepared.acceptance", "source.snippets"})
        stage_by_receipt = {
            "plan": "ImplementationPlanner", "attempt:0": "Coder",
            "self-review:0": "SelfReviewer", "advisory:interface-audit:0": "interface-audit",
        }
        observed = {key: hashlib.sha256(actual[stage]).hexdigest() for key, stage in stage_by_receipt.items()}
        self.assertEqual({key: row["wire_sha256"] for key, row in result["context_selection"].items()}, observed)
        self.assertEqual(len(set(observed.values())), 4)
        self.assertLess(result["context_selection"]["plan"]["wire_bytes"], 8192)
        self.assertGreater(result["context_selection"]["attempt:0"]["wire_bytes"], 8192)
        self.assertTrue(result["handoff"])
        replay = replay_staged_workflow(self.store, run_id=args["run_id"])
        self.assertEqual(replay["context_checkpoints"], result["context_checkpoints"])
        self.assertEqual(len(self.wires), 4)
        self.assertEqual(_git(self.repo, "status", "--porcelain"), "")

    def test_selected_api_settles_only_proven_native_no_send(self):
        from code_sensei import staged_api
        from code_sensei.process import ProcessBoundaryError
        from code_sensei.staged_runner import _ckpt_key

        for phase, code, effect in (
            ("staging", "stage_provider_staging_failed", "not_sent"),
            ("closed_gate", "process_boundary_failed", "not_sent"),
            ("uncertain_gate", "stage_provider_failed", "unknown"),
            ("closed_gate_cleanup", "stage_provider_cleanup_failed", "not_sent"),
            ("released_cleanup", "stage_provider_cleanup_failed", "unknown"),
            ("opaque_executor", "stage_provider_staging_failed", "unknown"),
            ("opaque_invalid_output", "stage_artifact_invalid", "unknown"),
        ):
            with self.subTest(phase=phase):
                directory = mock.MagicMock()
                if phase == "staging":
                    directory.side_effect = OSError("synthetic staging failure")
                else:
                    directory.return_value.__enter__.return_value = str(self.root)
                    if phase in {"closed_gate_cleanup", "released_cleanup"}:
                        directory.return_value.__exit__.side_effect = OSError("synthetic cleanup failure")
                process = mock.Mock(return_value=_proc_result("200\n{}"))
                if phase in {"closed_gate", "closed_gate_cleanup"}:
                    process.side_effect = ProcessBoundaryError("synthetic closed gate", effect_outcome="not_sent")
                elif phase == "uncertain_gate":
                    process.side_effect = ProcessBoundaryError("synthetic uncertain gate", effect_outcome="uncertain")
                executor = None
                if phase == "opaque_executor":
                    executor = mock.Mock(side_effect=staged_api.StageApiNotSent(code, "synthetic opaque claim"))
                elif phase == "opaque_invalid_output":
                    executor = mock.Mock(return_value=None)
                args = self.args(stage_executor=executor, operation_key=f"selected-{phase}")

                with (
                    mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-local-api-key"}),
                    mock.patch.object(staged_api, "tempfile", mock.Mock(TemporaryDirectory=directory)),
                    mock.patch.object(staged_api, "run_bounded", process),
                    self.assertRaises(CodeSenseiError) as caught,
                ):
                    run_staged_workflow(self.store, **args, selected_context=self.selection())

                self.assertEqual((caught.exception.code, caught.exception.effect_outcome), (code, effect))
                if executor is not None:
                    executor.assert_called_once()
                self.assertEqual(process.call_count, int(phase in {
                    "closed_gate", "uncertain_gate", "closed_gate_cleanup", "released_cleanup",
                }))
                with Store(self.root / "state") as persisted:
                    stage = persisted.setting(_ckpt_key(args["run_id"]))["stages"]["plan"]
                if effect == "not_sent":
                    expected = ("not_sent", "not_started", "not_sent", "hold", False)
                else:
                    expected = ("dispatched_unacknowledged", "running", "unknown", "reconcile", True)
                self.assertEqual(
                    (stage["acknowledgment_state"], stage["execution_state"], stage["effect_certainty"],
                     stage["next_safe_action"], stage["dispatched"]),
                    expected,
                )
                if effect == "not_sent":
                    self.assertEqual(stage["reason"], code)

    def test_selected_api_worker_packet_overflow_settles_before_launch(self):
        from code_sensei import staged_api
        from code_sensei.staged_runner import _ckpt_key

        args = self.args(stage_executor=None)
        exchange = staged_api._exchange

        def enforce_worker_cap(provider, model, request, **kwargs):
            # The approved API request fits. Its credential-bearing worker packet does not.
            request_bytes = len(staged_api._encode(request))
            self.assertLessEqual(request_bytes, 8192)
            with mock.patch.object(staged_api, "_MAX_HTTP_PACKET_BYTES", request_bytes):
                return exchange(provider, model, request, **kwargs)

        with (
            mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-local-api-key"}),
            mock.patch.object(staged_api, "_exchange", side_effect=enforce_worker_cap) as transport,
            mock.patch.object(staged_api, "run_bounded") as process,
            self.assertRaises(CodeSenseiError) as caught,
        ):
            run_staged_workflow(self.store, **args, selected_context=self.selection())

        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("stage_input_capacity", "not_sent"))
        transport.assert_called_once()
        process.assert_not_called()
        with Store(self.root / "state") as reopened:
            journal = reopened.setting(_ckpt_key(args["run_id"]))
        stage = journal["stages"]["plan"]
        self.assertEqual(
            (stage["acknowledgment_state"], stage["effect_certainty"], stage["next_safe_action"], stage["dispatched"]),
            ("not_sent", "not_sent", "hold", False),
        )
        self.assertEqual(stage["reason"], "stage_input_capacity")
        self.assertEqual(journal["counters"]["model_calls"], 0)

    def test_selected_checkpoint_preserves_explicit_directory_grants(self):
        from dataclasses import replace

        from code_sensei.context_contracts import ContextRequest
        from code_sensei.staged_context import SelectedContext
        from code_sensei.staged_runner import _ckpt_key

        class StopAfterAdmission(Exception):
            pass

        def stop(event, _entry):
            if event == "before_launch:Coder":
                raise StopAfterAdmission

        selected = self.selection()

        def select(target):
            evidence = selected.select(target)
            if target.stage != "Coder":
                return evidence
            document = evidence.request.to_document()
            del document["digest"]
            request = ContextRequest.seal({**document, "write_scopes": ["src/"]})
            return replace(evidence, request=request, selection=replace(
                evidence.selection, request_digest=request.to_document()["digest"],
            ))

        context = SelectedContext(selected.authority, select)
        task = _task() | {"permitted_write_scope": ["src/"], "writable_outputs": ["src/calc.py"]}
        for narrower in ({"read_scope": ["src", "tests/"]}, {"permitted_write_scope": ["src"]}):
            with self.subTest(narrower=narrower), self.assertRaises(CodeSenseiError) as exc:
                run_staged_workflow(self.store, **self.args(task=task | narrower), selected_context=context)
            self.assertEqual(exc.exception.code, "selected_context_scope_denied")
            self.assertEqual(self.wires, {})

        args = self.args(task=task)
        with self.assertRaises(StopAfterAdmission):
            run_staged_workflow(self.store, **args, selected_context=context, _checkpoint_hook=stop)
        self.assertEqual(tuple(self.wires), ("ImplementationPlanner",))
        stages = self.store.setting(_ckpt_key(args["run_id"]))["stages"]
        self.assertEqual(stages["attempt:0"]["acknowledgment_state"], "intent_committed")
        planner = json.loads(self.store.get_blob(stages["plan"]["context_binding_sha256"]))
        coder = json.loads(self.store.get_blob(stages["attempt:0"]["context_binding_sha256"]))
        self.assertEqual(planner["request"]["read_scopes"], ["src/", "tests/"])
        self.assertEqual(coder["request"]["write_scopes"], ["src/"])
        self.assertEqual(coder["request"]["edit_targets"], [{"path": "src/calc.py", "operation": "modify"}])

    def test_standalone_keeps_explicit_projection_hashes(self):
        from code_sensei.staged_runner import _ckpt_key

        args = self.args(config=_config())
        run_staged_workflow(self.store, **args)
        coverage = self.wires["ImplementationPlanner"]["payload"]["source_coverage"]
        self.assertNotIn("encoding", coverage)
        self.assertTrue(coverage["entries"])
        self.assertTrue(all("projected_sha256" in entry for entry in coverage["entries"]))
        self.assertTrue(any(entry["projected_sha256"] == entry["source_sha256"]
                            for entry in coverage["entries"]))
        journal = self.store.setting(_ckpt_key(args["run_id"]))
        self.assertNotIn("source_coverage_encoding", journal)

    def test_known_later_stage_uses_approved_context_ceiling_before_first_send(self):
        from dataclasses import replace

        from code_sensei.context_contracts import ContextRequest
        from code_sensei.staged_context import SelectedContext
        from code_sensei.staged_runner import _ckpt_key

        selected = self.selection()

        def select(target):
            evidence = selected.select(target)
            if target.stage != "Coder":
                return evidence
            self.assertGreater(target.max_input_bytes, 512)
            document = evidence.request.to_document()
            del document["digest"]
            document["budget"]["max_input_bytes"] = 512
            request = ContextRequest.seal(document)
            return replace(evidence, request=request, selection=replace(
                evidence.selection, request_digest=request.to_document()["digest"],
            ))

        args = self.args()
        with self.assertRaises(CodeSenseiError) as exc:
            run_staged_workflow(self.store, **args,
                                selected_context=SelectedContext(selected.authority, select))
        self.assertEqual((exc.exception.code, exc.exception.effect_outcome),
                         ("stage_input_capacity", "not_sent"))
        recovery, = exc.exception.recovery
        self.assertEqual((recovery["stage"], recovery["allowed_bytes"], recovery["lower_bound"]),
                         ("Coder", 512, True))
        self.assertEqual(self.wires, {})
        self.assertIsNone(self.store.setting(_ckpt_key(args["run_id"])))

    def test_known_compact_source_bytes_hold_before_first_send(self):
        from dataclasses import replace

        from code_sensei.context_contracts import ContextRequest
        from code_sensei.staged_context import SelectedContext
        from code_sensei.staged_runner import _ckpt_key

        path = "tests/test_calc.py"
        (self.repo / path).write_text("# clean\n" * 500, encoding="utf-8")
        _git(self.repo, "add", path)
        _git(self.repo, "commit", "-m", "Pin clean mandatory source")
        self.base = _git(self.repo, "rev-parse", "HEAD")
        approved = 3000
        selected = self.selection()

        def select(target):
            evidence = selected.select(target)
            if target.stage != "Coder":
                return evidence
            self.assertGreater(target.max_input_bytes, approved)
            document = evidence.request.to_document()
            del document["digest"]
            document["budget"]["max_input_bytes"] = approved
            request = ContextRequest.seal(document)
            return replace(evidence, request=request, selection=replace(
                evidence.selection, request_digest=request.to_document()["digest"],
            ))

        args = self.args()
        with self.assertRaises(CodeSenseiError) as exc:
            run_staged_workflow(self.store, **args,
                                selected_context=SelectedContext(selected.authority, select))
        self.assertEqual((exc.exception.code, exc.exception.effect_outcome),
                         ("stage_input_capacity", "not_sent"))
        recovery, = exc.exception.recovery
        self.assertEqual((recovery["stage"], recovery["allowed_bytes"], recovery["lower_bound"]),
                         ("Coder", approved, True))
        self.assertEqual(self.wires, {})
        self.assertIsNone(self.store.setting(_ckpt_key(args["run_id"])))

    def test_known_compact_sources_do_not_charge_preview_only_projection_hashes(self):
        from types import SimpleNamespace

        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_context import SelectedExecution
        from code_sensei.staged_evidence import StageInputBudget
        from code_sensei.staged_workflow import _build_envelope
        from code_sensei.validation import MAX_DOCUMENT_BYTES, stage_wire_size

        budget = StageInputBudget(2 * MAX_DOCUMENT_BYTES, lower_bound=True, compact_coverage=True)
        execution = SelectedExecution(
            mock.Mock(), repository=self.repo, base_commit=self.base, base_tree="", task_input={},
            task_digest="", writable_outputs=[], write_scopes=(), specifications={"Coder": {"kind": "framework"}},
            runtime={"Coder": {"resolved_route": {}}}, packet_budget=mock.Mock(return_value=budget),
        )
        short_email_line = "a@b.test\n"
        cases = [
            ("omitted projection hashes", "An unchanged short local line.\n", 4, None, True, False),
            ("expanded projection", short_email_line * (MAX_DOCUMENT_BYTES // len(short_email_line)),
             1, None, False, True),
            ("reused substitution", "https://user:fixture@'", 1, "https://user:fixture@'", False, False),
        ]
        for label, content, files, known_value, compact_marker, expanded in cases:
            with self.subTest(case=label):
                source_sha = hashlib.sha256(content.encode()).hexdigest()
                rows = [{"path": f"example_{index}.py", "content": content, "sha256": source_sha}
                        for index in range(files)]
                live = SanitizationSession(task_scope="source-size-fixture")
                if known_value:
                    live.sanitize_text(f'password = "{known_value}"', path_label="earlier-stage")
                actual = _build_envelope(
                    stage="Coder", subject={}, upstream=[], input_version=2, _packet_budget=budget,
                    payload={"chat_history_included": False, "read_context": rows},
                    sanitizer=live,
                )
                coverage = actual["payload"]["source_coverage"]
                self.assertEqual("encoding" in coverage, compact_marker)
                self.assertEqual(coverage["source_bytes"] > MAX_DOCUMENT_BYTES, expanded)
                evidence = SimpleNamespace(request=mock.Mock(
                    **{"to_document.return_value": {"budget": {"max_input_bytes": stage_wire_size(actual)}}},
                ))
                with mock.patch.object(execution, "_evidence", return_value=(evidence, rows)):
                    execution.verify_known(existing=None, run_id="source-size-fixture")

    def test_selected_coder_wire_overflow_never_sends_coder(self):
        path = "tests/test_calc.py"
        source = self.repo / path
        head, _padding = source.read_text(encoding="utf-8").split("\n# coder-tests-seal\n", 1)
        source.write_text(head, encoding="utf-8")
        _git(self.repo, "add", path)
        _git(self.repo, "commit", "-m", "Pin a small test source for the late Coder overflow")
        self.base = _git(self.repo, "rev-parse", "HEAD")
        ceiling = 8192
        self.config["stage_overrides"]["Coder"]["max_input_bytes"] = ceiling

        def execute(**kwargs):
            result = self.fake(**kwargs)
            if kwargs["stage"] == "ImplementationPlanner":
                result["steps"][0]["description"] = "Update the addition logic and verify the sum. " * 180
            return result

        with self.assertRaises(CodeSenseiError) as exc:
            run_staged_workflow(self.store, **self.args(stage_executor=execute), selected_context=self.selection())
        self.assertEqual(exc.exception.code, "stage_input_capacity")
        self.assertEqual(exc.exception.effect_outcome, "not_sent")
        recovery, = exc.exception.recovery
        self.assertEqual((recovery["stage"], recovery["allowed_bytes"], recovery["lower_bound"]),
                         ("Coder", ceiling, False))
        self.assertGreater(recovery["required_bytes"], ceiling)
        self.assertEqual(tuple(self.wires), ("ImplementationPlanner",))

    def test_selected_final_wire_mismatch_settles_native_checkpoint_as_not_sent(self):
        from code_sensei import staged_runner

        args = self.args(stage_executor=None)
        provisional = []
        real_render = staged_runner._render_context_wire

        def observe_intent(event, entry):
            if event == "after_launch_intent:ImplementationPlanner":
                provisional.append(entry)

        def render_with_late_drift(*args, **kwargs):
            wire = real_render(*args, **kwargs)
            return wire + b"\n" if provisional else wire

        with (
            mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-local-api-key"}),
            mock.patch.object(staged_runner, "_render_context_wire", side_effect=render_with_late_drift),
            mock.patch.object(staged_runner, "_dispatch_api") as transport,
            self.assertRaises(CodeSenseiError) as refused,
        ):
            run_staged_workflow(
                self.store, **args, selected_context=self.selection(), _checkpoint_hook=observe_intent,
            )

        self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                         ("context_projection_mismatch", "not_sent"))
        transport.assert_not_called()
        provisional_entry, = provisional
        self.assertEqual(provisional_entry["acknowledgment_state"], "dispatched_unacknowledged")

        with Store(self.root / "state") as reopened:
            journal = reopened.setting(staged_runner._ckpt_key(args["run_id"]))
        entry = journal["stages"]["plan"]
        self.assertEqual(
            (entry["acknowledgment_state"], entry["execution_state"], entry["effect_certainty"],
             entry["next_safe_action"], entry["dispatched"], entry.get("reason")),
            ("not_sent", "not_started", "not_sent", "hold", False, "context_projection_mismatch"),
        )
        self.assertEqual(entry["native_operation_id"], provisional_entry["native_operation_id"])
        self.assertEqual(entry["context_binding_sha256"], provisional_entry["context_binding_sha256"])
        self.assertNotIn("wire_blob_sha", entry)
        self.assertEqual(journal["counters"]["model_calls"], 0)

    def test_selected_context_refuses_privacy_source_rewrite_before_transport(self):
        from code_sensei import staged_api, staged_runner
        from code_sensei.outbound_privacy import outbound_privacy

        args = self.args(stage_executor=None)
        backend = mock.Mock()
        clean = mock.Mock(return_value=None)

        def rewrite(packet, *, native_action):
            self.assertEqual(native_action, "continue")
            self.assertEqual(packet["source"], ["planner-architecture-seal\n"])
            return {**packet, "source": ["projected fixture source\n"]}

        backend.sanitize.side_effect = rewrite
        with (
            mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-local-api-key"}),
            outbound_privacy(nullcontext(backend), require_clean=clean),
            mock.patch.object(staged_api, "_exchange") as exchange,
            self.assertRaises(CodeSenseiError) as refused,
        ):
            run_staged_workflow(self.store, **args, selected_context=self.selection())

        self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                         ("outbound_privacy_rejected", "not_sent"))
        backend.sanitize.assert_called_once()
        clean.assert_not_called()
        exchange.assert_not_called()
        journal = self.store.setting(staged_runner._ckpt_key(args["run_id"]))
        stage = journal["stages"]["plan"]
        self.assertEqual((stage["effect_certainty"], stage["dispatched"], stage["next_safe_action"]),
                         ("not_sent", False, "hold"))
        self.assertIn("context_binding_sha256", stage)
        self.assertEqual(journal["counters"]["model_calls"], 0)

    def test_selected_unknown_dispatch_holds_without_new_selection(self):
        from code_sensei.staged_context import SelectedContext

        picked = self.selection()
        transport = mock.Mock(side_effect=CodeSenseiError("stage_provider_failed", "Synthetic unknown delivery",
                                                         effect_outcome="unknown"))
        args = self.args(stage_executor=transport)
        with self.assertRaises(CodeSenseiError):
            run_staged_workflow(self.store, **args, selected_context=picked)
        transport.assert_called_once()
        forbidden = mock.Mock(side_effect=AssertionError("must not rerank a frozen request"))
        result = reconcile_staged_workflow(
            self.store, **args, selected_context=SelectedContext(picked.authority, forbidden),
        )
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["reason"], "original_provider_status_unknown")
        forbidden.assert_not_called()
        transport.assert_called_once()

    def test_selected_reconciliation_holds_without_committed_peer_repair_evidence(self):
        from dataclasses import replace

        from code_sensei import staged_runner
        from test_context_repair import _peer_record

        class Interrupted(Exception):
            pass

        def stop(event, entry):
            if event == "before_launch:Coder" and entry["native_operation_id"].endswith(":coder:1"):
                raise Interrupted

        references = []

        def observe_peer(subject):
            _, reference = _peer_record(subject, path="src/calc.py", store=self.store)
            references.append(reference)
            return (reference,)

        for stage in ("Coder", "SelfReviewer"):
            self.config["stage_overrides"][stage]["max_calls"] = 3
        execute = mock.Mock(side_effect=self.fake)
        args = self.args(stage_executor=execute, max_repairs=1)
        selected = replace(self.selection(), repair_observations=observe_peer)
        with self.assertRaises(Interrupted):
            run_staged_workflow(self.store, **args, selected_context=selected, _checkpoint_hook=stop)

        run_id = args["run_id"]
        key = staged_runner._ckpt_key(run_id)
        committed = self.store.setting(key)["stages"]["attempt:1"]
        self.assertEqual(committed["acknowledgment_state"], "intent_committed")
        self.assertEqual([call.kwargs["stage"] for call in execute.call_args_list],
                         ["ImplementationPlanner", "Coder", "SelfReviewer"])
        reference, = references

        def verify_hold(reopened, lookup, reason):
            result = reconcile_staged_workflow(
                reopened, **args, selected_context=replace(selected, repair_observations=lookup),
            )
            self.assertEqual((result["status"], result["repair_blocked_reason"], result["new_model_calls"]),
                             ("held", reason, 0))
            self.assertFalse(result["verified_pass"])
            self.assertIsNone(result["handoff"])
            self.assertEqual(reopened.setting(key)["stages"]["attempt:1"], committed)
            self.assertIsNone(reopened.setting(staged_runner._live_run_key(run_id)))

        for name, lookup in (
            ("empty", lambda _: ()),
            ("missing", None),
            ("changed", lambda _: (replace(reference, observation_digest="a" * 64),)),
        ):
            with self.subTest(peer=name), Store(self.root / "state") as reopened:
                verify_hold(reopened, lookup, "repair_frozen_input_changed")

        with Store(self.root / "state") as reopened:
            read_blob = reopened.get_blob

            def without_peer_receipt(address, **options):
                if address == reference.observation_digest:
                    raise KeyError(address)
                return read_blob(address, **options)

            with mock.patch.object(reopened, "get_blob", side_effect=without_peer_receipt):
                verify_hold(reopened, lambda _: (reference,), "repair_receipt_missing")
        self.assertEqual(execute.call_count, 3)

        self.wires.clear()
        restored_lookup = mock.Mock(side_effect=[(reference,), ()])
        with Store(self.root / "state") as reopened:
            result = reconcile_staged_workflow(
                reopened, **args, selected_context=replace(selected, repair_observations=restored_lookup),
            )
            self.assertTrue(result["verified_pass"])
            self.assertEqual(result["attempts"], 2)
            self.assertEqual(result["new_model_calls"], 2)
            self.assertEqual(replay_staged_workflow(reopened, run_id=run_id)["new_model_calls"], 0)
        self.assertEqual([call.kwargs["stage"] for call in execute.call_args_list[3:]], ["Coder", "SelfReviewer"])

    def test_selected_reconciliation_rejects_plain_checkpoint_before_first_binding(self):
        from code_sensei import staged_runner
        from code_sensei.context_checkpoint import ContextCheckpoint

        class Interrupted(Exception):
            pass

        selected = self.selection()
        execute = mock.Mock(side_effect=self.fake)
        args = self.args(stage_executor=execute)
        self.config["stage_overrides"]["ImplementationPlanner"]["max_input_bytes"] = 65536
        key = staged_runner._ckpt_key(args["run_id"])
        with (mock.patch.object(staged_runner, "prepare_code_task", side_effect=Interrupted),
              self.assertRaises(Interrupted)):
            run_staged_workflow(self.store, **args, selected_context=selected)

        journal = self.store.setting(key)
        self.assertEqual(journal["context_mode"], "selected")
        self.assertEqual(set(journal["stages"]), {"prepare"})
        execute.assert_not_called()
        admit = mock.Mock(side_effect=AssertionError("the full-source admission must not run"))
        probe = mock.Mock(side_effect=AssertionError("there is no provider operation to probe"))
        with mock.patch.object(staged_runner, "_read_pinned_source_snippets",
                               wraps=staged_runner._read_pinned_source_snippets) as full_source:
            result = reconcile_staged_workflow(
                self.store, **args, context_checkpoint=ContextCheckpoint(selected.authority, admit),
                original_status_probe=probe,
            )
        self.assertEqual((result["status"], result["reason"], result["new_model_calls"]),
                         ("held", "context_selection_mode_changed", 0))
        self.assertEqual(self.store.setting(key), journal)
        full_source.assert_not_called()
        admit.assert_not_called()
        probe.assert_not_called()
        execute.assert_not_called()

        # Before the wire-encoding marker, a context-bound claim could be either mode.
        legacy = {k: v for k, v in journal.items() if k != "context_mode"}
        unrecorded = {k: v for k, v in legacy.items() if k != "source_coverage_encoding"}
        self.store.set_setting(key, unrecorded)
        held = reconcile_staged_workflow(self.store, **args, selected_context=selected)
        self.assertEqual((held["reason"], held["new_model_calls"]), ("context_selection_mode_unrecorded", 0))
        self.assertEqual(self.store.setting(key), unrecorded)
        execute.assert_not_called()

        # The compact wire marker identifies a selected claim written before this fix.
        self.store.set_setting(key, legacy)
        result = reconcile_staged_workflow(self.store, **args, selected_context=selected)
        self.assertTrue(result["verified_pass"])
        self.assertEqual(result["new_model_calls"], 3)
        self.assertNotIn("coder-tests-seal", json.dumps(self.wires["ImplementationPlanner"]))

    def test_selected_last_attempt_preserves_mandatory_rejection_receipt(self):
        from code_sensei.staged_runner import _ckpt_key

        def execute(**kwargs):
            output = self.fake(**kwargs)
            if kwargs["stage"] == "Coder":
                output["changes"][0]["content"] = "def add(a, b):\n    return a - b + 0\n"
            return output

        executor = mock.Mock(side_effect=execute)
        args = self.args(stage_executor=executor)
        result = run_staged_workflow(
            self.store, **args, selected_context=self.selection(),
        )

        self.assertEqual((result["status"], result["repair_blocked_reason"], result["repairs_performed"]),
                         ("rejected", "repair_budget_exhausted", 0))
        self.assertIsNone(result["handoff"])
        self.assertEqual([call.kwargs["stage"] for call in executor.call_args_list],
                         ["ImplementationPlanner", "Coder", "SelfReviewer"])
        receipt = result["integrity_receipt"]
        self.assertEqual(receipt["status"], "rejected")
        discrepancies = {item["code"]: item["detail"] for item in receipt["discrepancies"]}
        self.assertIn("unit-calc", discrepancies["mandatory_check_failed"])
        self.assertIn("ac-add-sum", discrepancies["missing_required_outcome"])
        stage = self.store.setting(_ckpt_key(args["run_id"]))["stages"]["handoff"]
        self.assertEqual(json.loads(self.store.get_blob(stage["integrity_receipt_blob_sha"])), receipt)

    def test_all_known_mandatory_inputs_and_native_visibility_hold_before_launch(self):
        with self.assertRaises(CodeSenseiError) as exc:
            run_staged_workflow(
                self.store, **self.args(),
                selected_context=self.selection(bad_stage="SelfReviewer", unavailable=True),
            )
        self.assertEqual(exc.exception.code, "selected_context_unavailable")
        self.assertEqual(self.wires, {})
        with self.assertRaises(CodeSenseiError) as exc:
            run_staged_workflow(
                self.store, **self.args(config=_config()), selected_context=self.selection(),
            )
        self.assertEqual(exc.exception.code, "selected_context_route_unsupported")
        self.assertEqual(self.wires, {})

    def test_selected_plan_cannot_expand_concrete_write_targets(self):
        task = _task() | {"permitted_write_scope": ["src/"], "writable_outputs": ["src/calc.py"]}

        def dishonest(**kwargs):
            result = self.fake(**kwargs)
            if kwargs["stage"] == "ImplementationPlanner":
                result["steps"][0]["target_paths"] = ["src/contract.md"]
            return result

        with self.assertRaises(CodeSenseiError) as exc:
            run_staged_workflow(
                self.store, **self.args(task=task, stage_executor=dishonest),
                selected_context=self.selection(),
            )
        self.assertEqual(exc.exception.code, "stage_scope_violation")
        self.assertEqual(tuple(self.wires), ("ImplementationPlanner",))


if __name__ == "__main__":
    unittest.main()
