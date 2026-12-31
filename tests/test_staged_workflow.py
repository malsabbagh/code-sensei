"""Tests for staged standalone implementation workflow contracts and orchestration."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import tempfile
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from code_sensei.api import RunService
from code_sensei.cli import main as cli_main
from code_sensei.errors import CodeSenseiError
from code_sensei.staged_workflow import (
    CODER_INPUT_SCHEMA,
    IMPLEMENTATION_PLAN_SCHEMA,
    PLANNER_INPUT_SCHEMA,
    PREPARED_TASK_SCHEMA,
    REPAIR_FINDINGS_SCHEMA,
    SELF_REVIEWER_INPUT_SCHEMA,
    STAGE_CONFIG_SCHEMA,
    WORKER_PROPOSAL_SCHEMA,
    build_advisory_input,
    build_coder_input,
    build_planner_input,
    build_self_reviewer_input,
    inspect_staged_workflow,
    invalidate_dependents,
    prepare_code_task,
    project_stage_input,
    record_coder_proposal,
    record_implementation_plan,
    record_self_review_findings,
    resolve_stage_route,
    validate_stage_config,
)
from code_sensei.store import Store
from code_sensei.validation import digest

BASE = "a" * 40
HEAD1 = "b" * 40
HEAD2 = "c" * 40
OTHER_BASE = "d" * 40
SKILL_SHA = "1" * 64
SKILL2_SHA = "2" * 64
PATCH_SHA = "3" * 64
DIFF1 = "diff --git a/src/app.py b/src/app.py\n+def add(a, b): return a - b\n"
DIFF2 = "diff --git a/src/app.py b/src/app.py\n+def add(a, b): return a + b\n"
ENVELOPE_KEYS = {"schema", "stage", "subject", "request_digest", "upstream", "payload"}
RECEIPT_KEYS = {
    "stage",
    "schema",
    "artifact_id",
    "operation_id",
    "attempt_id",
    "requested_route",
    "observed_route",
    "method_version",
    "prompt_version",
    "qualified_skills",
    "input_digest",
    "output_digest",
    "predecessor_digests",
    "sanitizer",
    "calls",
    "usage_cost",
    "status",
    "limitations",
    "chat_history_included",
    "invalidation",
    "recorded_at",
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _skill(skill_id: str = "code-sensei-run", version: str = "1.0.0", sha256: str = SKILL_SHA) -> dict[str, str]:
    return {"skill_id": skill_id, "version": version, "sha256": sha256}


def _task_input(run_id: str, *, base: str = BASE, repo: str = "org/repo", scope: list[str] | None = None) -> dict:
    return {
        "schema": "CodeTaskInput/v1",
        "run_id": run_id,
        "repository": repo,
        "base_commit": base,
        "story_id": "STORY-13",
        "story_revision": 1,
        "goal": "Implement deterministic add helper.",
        "non_goals": ["No external network calls"],
        "acceptance_criteria": ["add(2, 3) returns 5"],
        "permitted_write_scope": scope if scope is not None else ["src/app.py", "tests/"],
        "read_scope": ["src/", "docs/"],
        "permitted_effects": ["local_edit"],
        "data_restrictions": ["no_secrets"],
        "developer_checks": ["unit-tests"],
        "constraints": ["strict JSON only"],
        "method_version": "1.0",
        "qualified_skills": [_skill()],
    }


def _stage_config(*, coder_override: dict | None = None) -> dict:
    cfg: dict = {
        "schema": STAGE_CONFIG_SCHEMA,
        "default_route": {
            "provider": "local-default",
            "model": "default-v1",
            "route_id": "default-route",
            "harness": "fixture",
            "qualified": True,
            "health": "healthy",
            "capabilities": ["plan", "edit", "review"],
        },
        "stage_overrides": {
            "ImplementationPlanner": {
                "provider": "local-planner",
                "model": "planner-v2",
                "route_id": "planner-route",
                "harness": "fixture",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["plan"],
            },
            "SelfReviewer": {
                "provider": "local-reviewer",
                "model": "reviewer-v1",
                "route_id": "reviewer-route",
                "harness": "fixture",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["review"],
            },
        },
        "qualified_skills": {
            "ImplementationPlanner": [_skill("code-sensei-prepare", "1.0.0", SKILL_SHA)],
            "Coder": [_skill("code-sensei-run", "1.0.0", SKILL2_SHA)],
            "SelfReviewer": [_skill("code-sensei-handoff", "1.0.0", SKILL_SHA)],
        },
        "method_version": "2.0",
        "prompt_versions": {
            "ImplementationPlanner": "1.1",
            "Coder": "1.2",
            "SelfReviewer": "1.3",
        },
    }
    if coder_override is not None:
        cfg["stage_overrides"]["Coder"] = coder_override
    return cfg


def _raw_plan(prepared: dict, *, target_paths: list[str] | None = None, step_id: str = "step-1") -> dict:
    return {
        "subject": {"repo": prepared["subject"]["repo"], "base": prepared["subject"]["base"], "head": None},
        "prepared_task_digest": prepared["digest"],
        "base_commit": prepared["subject"]["base"],
        "summary": "Add helper function and unit test.",
        "steps": [
            {
                "step_id": step_id,
                "order": 1,
                "description": "Implement add helper in src/app.py.",
                "target_paths": target_paths if target_paths is not None else ["src/app.py"],
                "verification_checks": ["unit-tests"],
            },
            {
                "step_id": f"{step_id}-test",
                "order": 2,
                "description": "Add unit test for add helper.",
                "target_paths": ["tests/test_app.py"],
                "verification_checks": ["unit-tests"],
            },
        ],
        "scope_summary": ["src/app.py", "tests/test_app.py"],
        "risks": [],
    }


def _raw_proposal(prepared: dict, plan: dict, *, claims_are_evidence: bool = False, changed_paths: list[str] | None = None) -> dict:
    return {
        "subject": {"repo": prepared["subject"]["repo"], "base": prepared["subject"]["base"], "head": None},
        "plan_digest": plan["digest"],
        "selected_step_ids": [plan["steps"][0]["step_id"]],
        "base_commit": prepared["subject"]["base"],
        "changed_paths": changed_paths if changed_paths is not None else ["src/app.py"],
        "patch_refs": [{"ref_id": "patch-1", "sha256": PATCH_SHA, "path": "proposed.patch"}],
        "claimed_outcomes": ["Implemented add helper"],
        "claimed_effects": ["Modified src/app.py"],
        "claims_are_evidence": claims_are_evidence,
        "summary": "Candidate edit produced for step 1.",
    }


def _raw_self_review(
    prepared: dict,
    *,
    head: str,
    diff_text: str,
    findings: list[dict],
    clean: bool,
    overrides: dict | None = None,
) -> dict:
    doc = {
        "subject": {"repo": prepared["subject"]["repo"], "base": prepared["subject"]["base"], "head": head},
        "actual_diff_sha256": _sha(diff_text),
        "candidate_commit": head,
        "findings": findings,
        "clean": clean,
        "summary": "Clean internal self-review." if clean else "Found blocking bug in add helper.",
        "self_review_only": True,
        "substitutes_for_review": False,
        "substitutes_for_qa": False,
        "delivery_authorized": False,
        "publication": None,
    }
    if overrides:
        doc.update(overrides)
    return doc


def _run_cli(*args: str) -> tuple[int, dict]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli_main(list(args))
    return rc, json.loads(out.getvalue())


class StagedWorkflowRoutingTests(unittest.TestCase):
    def test_default_route_and_explicit_overrides_without_hidden_fallback(self) -> None:
        cfg = _stage_config()
        validated = validate_stage_config(cfg)
        self.assertEqual(validated["schema"], STAGE_CONFIG_SCHEMA)

        # Coder has no override -> resolves to default_route
        coder = resolve_stage_route(cfg, "Coder", required_capabilities=("edit",))
        self.assertEqual(coder["source"], "default_route")
        self.assertEqual(coder["provider"], "local-default")
        self.assertEqual(coder["model"], "default-v1")
        self.assertIs(coder["fallback_used"], False)
        self.assertEqual(coder["prompt_version"], "1.2")

        # ImplementationPlanner has explicit override
        planner = resolve_stage_route(cfg, "ImplementationPlanner", required_capabilities=("plan",))
        self.assertEqual(planner["source"], "stage_override")
        self.assertEqual(planner["provider"], "local-planner")
        self.assertEqual(planner["model"], "planner-v2")
        self.assertIs(planner["fallback_used"], False)

        # Unavailable override MUST fail closed (NO fallback to healthy default_route!)
        cfg_unavail = _stage_config(
            coder_override={
                "provider": "local-coder-broken",
                "model": "broken-v1",
                "qualified": True,
                "health": "unavailable",
                "capabilities": ["edit"],
            }
        )
        with self.assertRaises(CodeSenseiError) as ctx:
            resolve_stage_route(cfg_unavail, "Coder", required_capabilities=("edit",))
        self.assertEqual(ctx.exception.code, "stage_route_unavailable")

        # Override absent from available_routes MUST fail closed even when default is available
        cfg_absent = _stage_config(
            coder_override={
                "provider": "local-coder-missing",
                "model": "missing-v1",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["edit"],
            }
        )
        with self.assertRaises(CodeSenseiError) as ctx:
            resolve_stage_route(
                cfg_absent,
                "Coder",
                available_routes=["local-default/default-v1"],
                required_capabilities=("edit",),
            )
        self.assertEqual(ctx.exception.code, "stage_route_unavailable")

        # Unqualified override MUST fail closed
        cfg_unqual = _stage_config(
            coder_override={
                "provider": "local-default",
                "model": "experimental-v0",
                "qualified": False,
                "health": "healthy",
                "capabilities": ["edit"],
            }
        )
        with self.assertRaises(CodeSenseiError) as ctx:
            resolve_stage_route(cfg_unqual, "Coder", required_capabilities=("edit",))
        self.assertEqual(ctx.exception.code, "stage_route_unavailable")

        # Capability mismatch MUST fail closed
        with self.assertRaises(CodeSenseiError) as ctx:
            resolve_stage_route(cfg, "ImplementationPlanner", required_capabilities=("edit",))
        self.assertEqual(ctx.exception.code, "stage_route_unavailable")

        # Available route dict missing capability also fails closed
        with self.assertRaises(CodeSenseiError) as ctx:
            resolve_stage_route(
                cfg,
                "Coder",
                available_routes=[{
                    "provider": "local-default",
                    "model": "default-v1",
                    "qualified": True,
                    "health": "healthy",
                    "capabilities": ["plan"],
                }],
                required_capabilities=("edit",),
            )
        self.assertEqual(ctx.exception.code, "stage_route_unavailable")


class StagedWorkflowEnvelopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "state")
        self.run_id = str(uuid.uuid4())
        self.prepared = prepare_code_task(
            self.store,
            task_input=_task_input(self.run_id),
            operation_key="op-prep-1",
        )["artifact"]
        self.plan = record_implementation_plan(
            self.store,
            run_id=self.run_id,
            operation_key="op-plan-1",
            prepared_task=self.prepared,
            plan=_raw_plan(self.prepared),
            attempt_id="plan-att-1",
            requested_route={"provider": "local-planner", "model": "planner-v2"},
            qualified_skills=[_skill("code-sensei-prepare")],
        )["artifact"]
        self.findings = record_self_review_findings(
            self.store,
            run_id=self.run_id,
            operation_key="op-sr-1",
            prepared_task=self.prepared,
            findings=_raw_self_review(
                self.prepared,
                head=HEAD1,
                diff_text=DIFF1,
                findings=[{
                    "finding_id": "F-1",
                    "severity": "high",
                    "path": "src/app.py",
                    "line": 1,
                    "message": "Subtracts instead of adds.",
                    "step_id": "step-1",
                    "blocking": True,
                }],
                clean=False,
            ),
            attempt_id="sr-att-1",
            requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
            qualified_skills=[_skill("code-sensei-handoff")],
        )["artifact"]

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_selected_self_review_keeps_base_governing_source_separate_from_candidate(self):
        import hashlib

        from code_sensei.sanitization import SanitizationSession

        content = "Keep the arithmetic contract. Contact governing-fixture@example.invalid."
        arguments = {
            "prepared_task": self.prepared, "actual_diff": "diff --git a/src/calc.py b/src/calc.py\n+return a + b\n",
            "candidate_commit": "4" * 40, "claimed_outcomes": [], "claimed_effects": [],
            "qualified_skills": [],
            "read_context": [{"path": "docs/governing.md", "content": content,
                              "sha256": hashlib.sha256(content.encode()).hexdigest()}],
        }
        packet = build_self_reviewer_input(
            **arguments, input_version=2, sanitizer=SanitizationSession(task_scope="base-review"),
        )
        self.assertEqual(packet["subject"]["head"], "4" * 40)
        self.assertNotEqual(packet["subject"]["head"], packet["subject"]["base"])
        self.assertIn("return a + b", packet["payload"]["actual_diff"])
        self.assertIn("<<CS_EMAIL_1>>", packet["payload"]["read_context"][0]["content"])
        self.assertNotIn("governing-fixture@example.invalid", repr(packet))
        self.assertEqual(packet["payload"]["source_coverage"]["files"], 1)
        with self.assertRaisesRegex(CodeSenseiError, "input version 2"):
            build_self_reviewer_input(**arguments, input_version=1)

    def test_projection_keeps_v1_whole_and_pages_only_by_explicit_version(self) -> None:
        content = "π " * 100000
        request = {
            "prepared_task": self.prepared,
            "source_snippets": [{"path": "src/app.py", "content": content}],
            "qualified_skills": [_skill("code-sensei-prepare")],
        }
        whole = project_stage_input("ImplementationPlanner", request)
        self.assertEqual(whole["schema"], PLANNER_INPUT_SCHEMA)
        self.assertNotIn("source_coverage", whole["payload"])
        self.assertEqual([s["content"] for s in whole["payload"]["source_snippets"]], [content])
        paged = project_stage_input("ImplementationPlanner", request, input_version=2)
        self.assertEqual(paged["schema"], "sensei.code.implementation-planner-input/2.0")
        self.assertEqual(paged["payload"]["source_coverage"]["files"], 1)
        parts = paged["payload"]["source_snippets"]
        self.assertGreater(len(parts), 1)
        self.assertEqual("".join(s["content"] for s in parts), content)
        self.assertNotEqual(whole["request_digest"], paged["request_digest"])
        with self.assertRaises(CodeSenseiError):
            project_stage_input("ImplementationPlanner", request, input_version=True)

    def test_v2_coverage_requires_the_ordered_selected_inventory_before_paging(self) -> None:
        files = [{"path": "src/app.py", "content": "first"}, {"path": "src/other.py", "content": "next"}]
        common = {"prepared_task": self.prepared, "input_version": 2, "qualified_skills": []}
        builds = (
            (build_planner_input, {"source_snippets": files}, "source_snippets"),
            (build_coder_input, {
                "implementation_plan": self.plan, "selected_step_ids": ["step-1"], "read_context": files,
                "writable_outputs": ["src/app.py"], "attempt_id": "review",
            }, "read_context"),
            (build_advisory_input, {
                "specialist_id": "api-compatibility", "role": "api_advisor", "before": "Coder",
                "deliver_to": "Coder.advice", "reads": ["source.snippets"], "projected_reads": {"source.snippets": files},
            }, "source.snippets"),
        )

        def project(port, change):
            def transform(payload):
                ports = payload.get("projected_reads", payload)
                ports[port] = change(ports[port])
                return payload
            return transform

        changes = {"drop": lambda rows: rows[:-1], "reorder": lambda rows: rows[::-1],
                   "duplicate": lambda rows: [rows[0], rows[0]],
                   "hash": lambda rows: [dict(rows[0], sha256="f" * 64), rows[1]]}
        for build, args, port in builds:
            for label, change in changes.items():
                with self.subTest(port=port, change=label):
                    with self.assertRaises(CodeSenseiError) as lost:
                        build(**common, **args, sanitizer=project(port, change))
                    self.assertEqual(lost.exception.code, "stage_projection_invalid")
            transform = project(port, lambda rows: [dict(rows[0], content="updated"), rows[1]])
            payload = build(**common, **args, sanitizer=transform)["payload"]
            self.assertEqual(payload["source_coverage"]["files"], 2)
            first = payload["source_coverage"]["entries"][0]
            self.assertEqual(first["source_sha256"], _sha("first"))
            self.assertEqual(first["projected_sha256"], _sha("updated"))

    def test_projection_cli_and_api_honor_the_selected_aggregate_wire_limit(self) -> None:
        from code_sensei.validation import MAX_DOCUMENT_BYTES, stage_wire_bytes

        request = {
            "prepared_task": self.prepared,
            "source_snippets": [{"path": f"src/{name}.py", "content": name * 540000} for name in ("a", "b")],
            "qualified_skills": [_skill("code-sensei-prepare")],
        }
        path = Path(self.tmp.name) / "projection-request.json"
        path.write_bytes(stage_wire_bytes(request))
        self.assertGreater(path.stat().st_size, MAX_DOCUMENT_BYTES)
        args = ("staged-workflow", "project", "--stage", "ImplementationPlanner", "--request", str(path), "--json")
        rc, result = _run_cli(*args)
        self.assertNotEqual(rc, 0)
        self.assertEqual(result["errors"][0]["code"], "document_too_large")
        with self.assertRaises(CodeSenseiError) as caught:
            build_planner_input(**request)
        self.assertEqual(caught.exception.code, "document_too_large")
        rc, result = _run_cli(*args, "--input-version", "2")
        self.assertEqual(rc, 0, result.get("errors"))
        self.assertGreater(len(stage_wire_bytes(result)), MAX_DOCUMENT_BYTES)
        self.assertEqual(result["data"], project_stage_input("ImplementationPlanner", request, input_version=2))
        self.assertEqual(result["data"]["payload"]["source_coverage"]["files"], 2)

    def test_in_memory_projection_measures_the_final_wire_but_cli_bounds_ingress(self) -> None:
        from code_sensei.validation import MAX_STAGE_WIRE_BYTES, stage_wire_bytes

        content = "\n" * 800000
        request = {
            "prepared_task": self.prepared,
            "source_snippets": [{"path": f"src/{i}.py", "content": content} for i in range(6)],
            "qualified_skills": [_skill("code-sensei-prepare")],
        }
        path = Path(self.tmp.name) / "oversized-request.json"
        path.write_bytes(json.dumps(request).encode())
        self.assertGreater(path.stat().st_size, MAX_STAGE_WIRE_BYTES)
        rc, result = _run_cli("staged-workflow", "project", "--stage", "ImplementationPlanner",
                              "--input-version", "2", "--request", str(path), "--json")
        self.assertNotEqual(rc, 0)
        self.assertEqual(result["errors"][0]["code"], "document_too_large")

        def project(payload):
            for row in payload["source_snippets"]:
                self.assertEqual(row["content"], content)
                row["content"] = row["path"]
            return payload

        envelope = project_stage_input("ImplementationPlanner", request, input_version=2, sanitizer=project)
        self.assertLess(len(stage_wire_bytes(envelope)), MAX_STAGE_WIRE_BYTES)
        self.assertEqual([row["content"] for row in envelope["payload"]["source_snippets"]],
                         [row["path"] for row in request["source_snippets"]])
        with self.assertRaises(CodeSenseiError) as caught:
            project_stage_input("ImplementationPlanner", request, input_version=2, sanitizer=lambda value: value)
        self.assertEqual(caught.exception.code, "stage_input_capacity")

    def test_full_repair_failures_require_a_v2_coder_envelope(self) -> None:
        failure = {"check_id": "unit-tests", "outcome_ids": ["C1"], "evidence_digest": "a" * 64,
                   "diagnostic": "expected 5", "diagnostic_sha256": _sha("expected 5")}
        request = dict(prepared_task=self.prepared, implementation_plan=self.plan, selected_step_ids=["step-1"],
                       read_context=[], writable_outputs=["src/app.py"], qualified_skills=[], attempt_id="repair",
                       repair_findings=self.findings,
                       targeted_diagnostic={"summary": "Mismatch", "failures": [failure]})
        with self.assertRaises(CodeSenseiError) as caught:
            build_coder_input(**request)
        self.assertEqual(caught.exception.code, "stage_projection_invalid")
        v2 = build_coder_input(**request, input_version=2)
        self.assertEqual(v2["payload"]["targeted_diagnostic"]["failures"], [failure])
        request["targeted_diagnostic"] = {"summary": "Mismatch", "excerpt": "expected 5"}
        self.assertEqual(build_coder_input(**request)["schema"], CODER_INPUT_SCHEMA)

    def test_assertion_chunks_obey_the_byte_limit_before_parsing(self) -> None:
        from unittest.mock import patch
        from code_sensei.staged_workflow import ASSERTION_JSON_EVIDENCE_SCHEMA, _diagnostic_digest
        from code_sensei.validation import MAX_DOCUMENT_BYTES, MAX_STAGE_WIRE_BYTES

        chunk = "π" * (MAX_DOCUMENT_BYTES // 2)
        parts = [chunk] * (MAX_STAGE_WIRE_BYTES // MAX_DOCUMENT_BYTES)
        evidence = {"schema": ASSERTION_JSON_EVIDENCE_SCHEMA, "report_json": parts}
        with patch("code_sensei.staged_workflow.loads_stage_wire", side_effect=AssertionError("parser")) as parse:
            with self.assertRaisesRegex(AssertionError, "parser"):
                _diagnostic_digest({"diagnostic": evidence})
            self.assertEqual(len(parse.call_args.args[0]), MAX_STAGE_WIRE_BYTES)
            parse.reset_mock()
            for suffix in ("a", "π"):
                evidence["report_json"] = parts + [suffix]
                with self.subTest(suffix=suffix):
                    with self.assertRaises(CodeSenseiError) as exc:
                        _diagnostic_digest({"diagnostic": evidence})
                    self.assertEqual(exc.exception.code, "document_too_large")
                    parse.assert_not_called()

    def test_text_diagnostic_stops_before_hashing_an_over_budget_chunk(self) -> None:
        from unittest.mock import Mock, call, patch
        from code_sensei.staged_workflow import _diagnostic_digest

        part = "π"
        chunks = [part] * 2
        expected = _sha("ππ")
        with patch("code_sensei.staged_workflow.MAX_STAGE_WIRE_BYTES", 4):
            self.assertEqual(_diagnostic_digest({"diagnostic": chunks}), expected)
            for suffix in ("a", part):
                digest = Mock()
                with self.subTest(suffix=suffix), patch("code_sensei.staged_workflow.hashlib.sha256", return_value=digest):
                    with self.assertRaises(CodeSenseiError) as exc:
                        _diagnostic_digest({"diagnostic": chunks + [suffix]})
                    self.assertEqual(exc.exception.code, "document_too_large")
                    self.assertEqual(digest.update.call_args_list, [call(part.encode())] * 2)

    def test_projected_failure_hash_tracks_the_emitted_diagnostic(self) -> None:
        from code_sensei.staged_workflow import ASSERTION_JSON_EVIDENCE_SCHEMA

        failure = {"check_id": "unit-tests", "outcome_ids": ["C1"], "evidence_digest": "a" * 64,
                   "diagnostic": ["expected ", "π"], "diagnostic_sha256": _sha("expected π")}
        request = dict(prepared_task=self.prepared, implementation_plan=self.plan, selected_step_ids=["step-1"],
                       read_context=[], writable_outputs=["src/app.py"], qualified_skills=[], attempt_id="repair",
                       repair_findings=self.findings, input_version=2,
                       targeted_diagnostic={"summary": "Mismatch", "failures": [failure]})

        def project(payload):
            payload["targeted_diagnostic"]["failures"][0]["diagnostic"][1] = "projected"
            return payload

        envelope = build_coder_input(**request, sanitizer=project)
        row, = envelope["payload"]["targeted_diagnostic"]["failures"]
        self.assertEqual(row["diagnostic_sha256"], _sha("expected projected"))
        self.assertEqual(row["retained_diagnostic_sha256"], _sha("expected π"))
        self.assertEqual(failure["diagnostic"], ["expected ", "π"])
        self.assertEqual(failure["diagnostic_sha256"], _sha("expected π"))

        def drop(payload):
            payload["targeted_diagnostic"]["failures"].clear()
            return payload

        with self.assertRaises(CodeSenseiError) as lost:
            build_coder_input(**request, sanitizer=drop)
        self.assertEqual(lost.exception.code, "stage_projection_invalid")

        def replace_id(payload):
            payload["targeted_diagnostic"]["failures"][0]["check_id"] = "other"
            return payload

        with self.assertRaises(CodeSenseiError) as changed:
            build_coder_input(**request, sanitizer=replace_id)
        self.assertEqual(changed.exception.code, "stage_projection_invalid")

        report = {"schema": "sensei.code.assertion-failure/1.0", "check_id": "unit-tests",
                  "outcome_ids": ["C1"], "expected": 5, "observed": "before"}
        raw = json.dumps(report, sort_keys=True, separators=(",", ":"))
        failure.update(diagnostic={"schema": ASSERTION_JSON_EVIDENCE_SCHEMA, "report_json": [raw]},
                       diagnostic_sha256=_sha(raw))

        def project_report(payload):
            payload["targeted_diagnostic"]["failures"][0]["diagnostic"]["report_json"] = [
                raw.replace("before", "after")]
            return payload

        envelope = build_coder_input(**request, sanitizer=project_report)
        row, = envelope["payload"]["targeted_diagnostic"]["failures"]
        self.assertEqual(row["diagnostic_sha256"], _sha(raw.replace("before", "after")))
        self.assertEqual(row["retained_diagnostic_sha256"], _sha(raw))
        for body in ("[{}]", "null"):
            failure.update(diagnostic={"schema": ASSERTION_JSON_EVIDENCE_SCHEMA, "report_json": [body]},
                           diagnostic_sha256=_sha(body))
            with self.subTest(body=body):
                with self.assertRaises(CodeSenseiError) as malformed:
                    build_coder_input(**request)
                self.assertEqual(malformed.exception.code, "invalid_document")

    def test_v2_advisory_normalizes_whole_snippets_before_paging(self) -> None:
        snippet = {"path": "src/app.py", "content": "π " * 100000}
        kwargs = dict(specialist_id="api-compatibility", role="api_advisor", before="Coder",
                      deliver_to="Coder.advice", reads=["source.snippets"], prepared_task=self.prepared,
                      projected_reads={"source.snippets": [snippet]}, qualified_skills=[], input_version=2)
        envelope = build_advisory_input(**kwargs)
        payload = envelope["payload"]
        pieces = payload["projected_reads"]["source.snippets"]
        self.assertGreater(len(pieces), 1)
        self.assertEqual("".join(p["content"] for p in pieces), snippet["content"])
        sha = _sha(snippet["content"])
        self.assertEqual(payload["source_coverage"]["entries"][0]["source_sha256"], sha)
        self.assertNotIn("sha256", snippet)
        snippet["sha256"] = sha
        self.assertEqual(build_advisory_input(**kwargs), envelope)
        snippet["sha256"] = "a" * 64
        with self.assertRaises(CodeSenseiError) as caught:
            build_advisory_input(**kwargs)
        self.assertEqual(caught.exception.code, "stage_projection_invalid")

    def test_oversized_v1_advisory_reads_refused_before_sanitizer(self) -> None:
        from unittest.mock import Mock
        from code_sensei.validation import MAX_DOCUMENT_BYTES

        oversized = {"source.snippets": [{"path": "src/a.py", "content": "a" * (MAX_DOCUMENT_BYTES // 2 + 1)},
                                         {"path": "src/b.py", "content": "b" * (MAX_DOCUMENT_BYTES // 2 + 1)}]}
        shrink = Mock(side_effect=lambda payload: {
            **payload,
            "projected_reads": {"source.snippets": [{"path": "src/a.py", "content": "ok"}]},
        })
        kwargs = dict(specialist_id="api-compatibility", role="api_advisor", before="Coder",
                      deliver_to="Coder.advice", reads=["source.snippets"], prepared_task=self.prepared,
                      projected_reads=oversized, qualified_skills=[], sanitizer=shrink)
        with self.assertRaises(CodeSenseiError) as caught:
            build_advisory_input(**kwargs, input_version=1)
        self.assertEqual(caught.exception.code, "document_too_large")
        shrink.assert_not_called()

        def shrink_v2(payload):
            for row in payload["projected_reads"]["source.snippets"]:
                row["content"] = "ok"
            return payload

        v2 = build_advisory_input(**{**kwargs, "sanitizer": shrink_v2}, input_version=2)
        self.assertEqual([r["content"] for r in v2["payload"]["projected_reads"]["source.snippets"]], ["ok", "ok"])

    def test_project_stage_input_rejects_reserved_control_keys_with_typed_error(self) -> None:
        requests = {
            "ImplementationPlanner": {
                "prepared_task": self.prepared, "source_snippets": [], "qualified_skills": [],
            },
            "Coder": {
                "prepared_task": self.prepared, "implementation_plan": self.plan,
                "selected_step_ids": ["step-1"], "read_context": [],
                "writable_outputs": ["src/app.py"], "qualified_skills": [], "attempt_id": "a1",
            },
            "SelfReviewer": {
                "prepared_task": self.prepared, "actual_diff": "", "candidate_commit": "b" * 40,
                "claimed_outcomes": [], "claimed_effects": [], "qualified_skills": [],
            },
        }
        for stage, base in requests.items():
            for version in (1, 2):
                for key, val in (("input_version", version), ("sanitizer", None),
                                 ("sanitizer", lambda p: p), ("_packet_budget", {})):
                    with self.subTest(stage=stage, version=version, key=key, val=type(val).__name__):
                        with self.assertRaises(CodeSenseiError) as caught:
                            project_stage_input(stage, {**base, key: val}, input_version=version)
                        self.assertEqual(caught.exception.code, "stage_projection_invalid")
        with self.assertRaises(CodeSenseiError) as caught:
            build_planner_input(**requests["ImplementationPlanner"], input_version=2, _packet_budget={})
        self.assertEqual(caught.exception.code, "stage_projection_invalid")

    def test_chunked_text_diagnostic_screens_and_sanitizes_across_boundaries(self) -> None:
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_workflow import _diagnostic_digest
        from code_sensei.validation import MAX_DOCUMENT_BYTES

        prefix = "ghp_1234567890"
        suffix = "abcdefghijklmno"
        chunks = [prefix, suffix]
        with self.assertRaises(CodeSenseiError) as direct:
            _diagnostic_digest({"diagnostic": chunks})
        self.assertEqual(direct.exception.code, "sensitive_input")

        large_chunks = [(" " * (MAX_DOCUMENT_BYTES - len(prefix))) + prefix, suffix]
        with self.assertRaises(CodeSenseiError) as large:
            _diagnostic_digest({"diagnostic": large_chunks})
        self.assertEqual(large.exception.code, "sensitive_input")

        raw_sha = _sha("".join(chunks))
        failure = {"check_id": "unit-tests", "outcome_ids": ["C1"], "evidence_digest": "a" * 64,
                   "diagnostic": chunks, "diagnostic_sha256": raw_sha}
        request = dict(prepared_task=self.prepared, implementation_plan=self.plan, selected_step_ids=["step-1"],
                       read_context=[], writable_outputs=["src/app.py"], qualified_skills=[], attempt_id="repair",
                       repair_findings=self.findings, input_version=2,
                       targeted_diagnostic={"summary": "Mismatch", "failures": [failure]})

        with self.assertRaises(CodeSenseiError) as unsanitized:
            build_coder_input(**request)
        self.assertEqual(unsanitized.exception.code, "sensitive_input")

        with self.assertRaises(CodeSenseiError) as custom_passthrough:
            build_coder_input(**request, sanitizer=lambda p: p)
        self.assertEqual(custom_passthrough.exception.code, "sensitive_input")

        session = SanitizationSession(task_scope="chunk-boundary-test")
        envelope = build_coder_input(**request, sanitizer=session)
        row, = envelope["payload"]["targeted_diagnostic"]["failures"]
        emitted = "".join(row["diagnostic"])
        self.assertNotIn(prefix + suffix, emitted)
        self.assertIn("<<CS_SECRET_1>>", emitted)
        self.assertEqual(row["diagnostic_sha256"], _sha(emitted))
        self.assertEqual(row["retained_diagnostic_sha256"], raw_sha)

    def test_v2_history_named_assertion_keys_require_retained_check_evidence(self) -> None:
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_evidence import wire_digest
        from code_sensei.staged_workflow import ASSERTION_JSON_EVIDENCE_SCHEMA, _wrap_assertion_evidence

        report = {
            "schema": "sensei.code.assertion-failure/1.0",
            "check_id": "unit-tests",
            "outcome_ids": ["C1"],
            "expected": {"messages": ["alice@example.invalid"]},
            "observed": {"messages": ["bob@example.invalid"], "prior_turns": 2},
        }
        report_sha = wire_digest(report)
        failure = {"check_id": "unit-tests", "outcome_ids": ["C1"], "evidence_digest": "a" * 64,
                   "diagnostic": report, "diagnostic_sha256": report_sha}
        wrapped_failure = {**failure, "diagnostic": _wrap_assertion_evidence(report)}
        request = dict(prepared_task=self.prepared, implementation_plan=self.plan, selected_step_ids=["step-1"],
                       read_context=[], writable_outputs=["src/app.py"], qualified_skills=[], attempt_id="repair",
                       repair_findings=self.findings,
                       targeted_diagnostic={"summary": "Mismatch", "failures": [failure]})
        wrapped_request = {**request, "targeted_diagnostic": {"summary": "Mismatch", "failures": [wrapped_failure]}}

        # Untrusted caller requests must reject history-named keys whether inline or JSON-wrapped.
        for label, req in (("inline", request), ("wrapped", wrapped_request)):
            with self.subTest(untrusted=label):
                with self.assertRaises(CodeSenseiError) as rejected:
                    project_stage_input("Coder", req, input_version=2)
                self.assertEqual(rejected.exception.code, "stage_projection_invalid")
                with self.assertRaises(CodeSenseiError) as direct_rejected:
                    build_coder_input(**req, input_version=2)
                self.assertEqual(direct_rejected.exception.code, "stage_projection_invalid")

        # Reserved verifier kwarg must never be accepted from projection requests.
        with self.assertRaises(CodeSenseiError) as reserved:
            project_stage_input("Coder", {**request, "_retained_check_verifier": None}, input_version=2)
        self.assertEqual(reserved.exception.code, "stage_projection_invalid")

        # Internal verified retained-evidence path admits matching entries only.
        def verify_unit(entry):
            return entry.get("check_id") == "unit-tests" and entry.get("diagnostic_sha256") == report_sha

        envelope = build_coder_input(**request, input_version=2, _retained_check_verifier=verify_unit)
        row, = envelope["payload"]["targeted_diagnostic"]["failures"]
        self.assertEqual(row["diagnostic"]["schema"], ASSERTION_JSON_EVIDENCE_SCHEMA)
        decoded = json.loads("".join(row["diagnostic"]["report_json"]))
        self.assertEqual(decoded, report)
        self.assertEqual(row["diagnostic_sha256"], report_sha)
        self.assertIsInstance(failure["diagnostic"], dict)

        session = SanitizationSession(task_scope="inline-assertion-history-key")
        sanitized_env = build_coder_input(
            **request, input_version=2, sanitizer=session, _retained_check_verifier=verify_unit,
        )
        srow, = sanitized_env["payload"]["targeted_diagnostic"]["failures"]
        sdecoded = json.loads("".join(srow["diagnostic"]["report_json"]))
        self.assertEqual(sdecoded["expected"], {"messages": ["<<CS_EMAIL_1>>"]})
        self.assertEqual(sdecoded["observed"], {"messages": ["<<CS_EMAIL_2>>"], "prior_turns": 2})
        self.assertEqual(srow["retained_diagnostic_sha256"], report_sha)
        self.assertEqual(srow["diagnostic_sha256"], wire_digest(sdecoded))

        # A second unverified entry in the same failure list must still be rejected.
        forged_report = {**report, "check_id": "forged-check"}
        forged = {"check_id": "forged-check", "outcome_ids": ["C1"], "evidence_digest": "b" * 64,
                  "diagnostic": forged_report, "diagnostic_sha256": wire_digest(forged_report)}
        with self.assertRaises(CodeSenseiError) as mixed:
            build_coder_input(
                **{**request, "targeted_diagnostic": {"summary": "Mismatch", "failures": [failure, forged]}},
                input_version=2,
                _retained_check_verifier=verify_unit,
            )
        self.assertEqual(mixed.exception.code, "stage_projection_invalid")

        # Forbidden history keys outside validated assertion values must still be rejected.
        with self.assertRaises(CodeSenseiError) as bad_td:
            build_coder_input(**{
                **request, "targeted_diagnostic": {**request["targeted_diagnostic"], "messages": ["nope"]},
            }, input_version=2, _retained_check_verifier=verify_unit)
        self.assertEqual(bad_td.exception.code, "stage_projection_invalid")

        with self.assertRaises(CodeSenseiError) as bad_v1:
            build_coder_input(**request, input_version=1, _retained_check_verifier=verify_unit)
        self.assertEqual(bad_v1.exception.code, "stage_projection_invalid")

    def test_resolve_stage_route_v2_computes_budget_without_routing_override(self) -> None:
        from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA_V2

        v1_cfg = _stage_config()
        v1_resolved = resolve_stage_route(v1_cfg, "Coder")
        self.assertNotIn("budget", v1_resolved)

        v2_cfg = copy.deepcopy(v1_cfg)
        v2_cfg["schema"] = STAGE_CONFIG_SCHEMA_V2
        v2_cfg["default_route"]["max_input_bytes"] = 512_000
        v2_resolved = resolve_stage_route(v2_cfg, "Coder", max_repairs=2)
        self.assertEqual(v2_resolved["budget"]["max_input_bytes"]["effective"], 512_000)
        self.assertEqual(v2_resolved["budget"]["max_calls"]["effective"], 3)
        planner_v2 = resolve_stage_route(v2_cfg, "ImplementationPlanner", max_repairs=2)
        self.assertEqual(planner_v2["budget"]["max_calls"]["effective"], 1)

    def test_v2_cumulative_diagnostic_bytes_capped_before_hashing(self) -> None:
        from unittest.mock import patch
        from code_sensei.staged_workflow import _normalize_diagnostic

        big = ["a" * 100]
        failures = [
            {"check_id": f"chk-{i}", "outcome_ids": ["C1"], "evidence_digest": "a" * 64,
             "diagnostic": big, "diagnostic_sha256": _sha("a" * 100)}
            for i in range(4)
        ]
        with patch("code_sensei.staged_workflow.MAX_RETAINED_SOURCE_BYTES", 250):
            with self.assertRaises(CodeSenseiError) as caught:
                _normalize_diagnostic({"summary": "many", "failures": failures}, input_version=2)
        self.assertEqual(caught.exception.code, "stage_input_capacity")

    def test_v2_sanitizer_expanded_source_pages_instead_of_failing_per_string(self) -> None:
        from code_sensei.validation import MAX_DOCUMENT_BYTES

        raw = "a" * (600 * 1024)
        expanded = "b" * (MAX_DOCUMENT_BYTES + 64 * 1024)
        snippets = [{"path": "src/big.txt", "content": raw, "sha256": _sha(raw)}]

        def expand(payload):
            payload["source_snippets"][0]["content"] = expanded
            return payload

        env_v2 = build_planner_input(
            prepared_task=self.prepared, source_snippets=snippets, qualified_skills=[],
            input_version=2, sanitizer=expand,
        )
        pieces = env_v2["payload"]["source_snippets"]
        self.assertGreater(len(pieces), 1)
        self.assertEqual("".join(p["content"] for p in pieces), expanded)
        with self.assertRaises(CodeSenseiError) as caught_v1:
            build_planner_input(
                prepared_task=self.prepared, source_snippets=snippets, qualified_skills=[],
                input_version=1, sanitizer=expand,
            )
        self.assertEqual(caught_v1.exception.code, "document_too_large")

        from code_sensei.validation import MAX_STAGE_WIRE_BYTES

        huge = "c" * (MAX_STAGE_WIRE_BYTES + 1)

        def expand_over_wire(payload):
            payload["source_snippets"][0]["content"] = huge
            return payload

        with self.assertRaises(CodeSenseiError) as caught_wire:
            build_planner_input(
                prepared_task=self.prepared, source_snippets=snippets, qualified_skills=[],
                input_version=2, sanitizer=expand_over_wire,
            )
        self.assertEqual(caught_wire.exception.code, "stage_input_capacity")
        self.assertEqual(caught_wire.exception.recovery[0]["stage"], "ImplementationPlanner")
        self.assertTrue(caught_wire.exception.recovery[0]["lower_bound"])

    def test_v2_inline_scalar_assertion_report_and_bounded_measurement(self) -> None:
        from unittest.mock import patch
        from code_sensei.staged_evidence import wire_digest
        from code_sensei.staged_workflow import _normalize_diagnostic

        report = {
            "schema": "sensei.code.assertion-failure/1.0",
            "check_id": "chk-scalar",
            "outcome_ids": ["C1"],
            "expected": 5,
            "observed": 6,
        }
        sha = wire_digest(report)
        failure = {
            "check_id": "chk-scalar",
            "outcome_ids": ["C1"],
            "evidence_digest": "a" * 64,
            "diagnostic": report,
            "diagnostic_sha256": sha,
        }
        normalized = _normalize_diagnostic({"summary": "Scalar mismatch", "failures": [failure]}, input_version=2)
        self.assertEqual(normalized["failures"][0]["diagnostic"], report)

        repeated = "x" * 1000
        oversized = {**report, "expected": [repeated] * 20, "observed": "y"}
        oversized_failure = {**failure, "diagnostic": oversized, "diagnostic_sha256": "0" * 64}
        with patch("code_sensei.staged_workflow.MAX_RETAINED_SOURCE_BYTES", 500):
            with self.assertRaises(CodeSenseiError) as caught:
                _normalize_diagnostic({"summary": "Too big", "failures": [oversized_failure]}, input_version=2)
        self.assertEqual(caught.exception.code, "stage_input_capacity")

    def test_common_envelope_and_sentinel_isolation_across_all_stages(self) -> None:
        sentinel = "SENTINEL_NEVER_LEAK_9f8e7d6c"
        tainted_prep = copy.deepcopy(self.prepared)
        tainted_prep["internal_scratchpad"] = sentinel
        tainted_prep["secret_note"] = {"hidden": sentinel}

        tainted_plan = copy.deepcopy(self.plan)
        tainted_plan["planner_reasoning"] = sentinel
        tainted_plan["steps"][0]["private_thought"] = sentinel

        tainted_findings = copy.deepcopy(self.findings)
        tainted_findings["reviewer_chain_of_thought"] = sentinel
        tainted_findings["findings"][0]["raw_prompt"] = sentinel

        clean_planner_env = build_planner_input(
            prepared_task=self.prepared,
            source_snippets=[{"path": "src/app.py", "content": "def add(a, b): pass\n"}],
            qualified_skills=[_skill("code-sensei-prepare")],
        )
        tainted_planner_env = build_planner_input(
            prepared_task=tainted_prep,
            source_snippets=[{"path": "src/app.py", "content": "def add(a, b): pass\n"}],
            qualified_skills=[_skill("code-sensei-prepare")],
        )
        self.assertEqual(set(tainted_planner_env), ENVELOPE_KEYS)
        self.assertEqual(tainted_planner_env["schema"], PLANNER_INPUT_SCHEMA)
        self.assertIs(tainted_planner_env["payload"]["chat_history_included"], False)
        self.assertNotIn(sentinel, json.dumps(tainted_planner_env))
        self.assertEqual(tainted_planner_env["upstream"][0]["projection_digest"], clean_planner_env["upstream"][0]["projection_digest"])
        expected_req_digest = digest({k: v for k, v in tainted_planner_env.items() if k != "request_digest"}, exclude_digest=False)
        self.assertEqual(tainted_planner_env["request_digest"], expected_req_digest)

        clean_coder_env = build_coder_input(
            prepared_task=self.prepared,
            implementation_plan=self.plan,
            selected_step_ids=["step-1"],
            read_context=[{"path": "src/app.py", "content": "def add(a, b): return a - b\n"}],
            writable_outputs=["src/app.py"],
            qualified_skills=[_skill("code-sensei-run")],
            attempt_id="coder-att-2",
            repair_findings=self.findings,
            targeted_diagnostic={"diagnostic_id": "D-1", "check_id": "unit-tests", "summary": "Expected 5, got -1"},
        )
        tainted_coder_env = build_coder_input(
            prepared_task=tainted_prep,
            implementation_plan=tainted_plan,
            selected_step_ids=["step-1"],
            read_context=[{"path": "src/app.py", "content": "def add(a, b): return a - b\n"}],
            writable_outputs=["src/app.py"],
            qualified_skills=[_skill("code-sensei-run")],
            attempt_id="coder-att-2",
            repair_findings=tainted_findings,
            targeted_diagnostic={"diagnostic_id": "D-1", "check_id": "unit-tests", "summary": "Expected 5, got -1"},
        )
        self.assertEqual(set(tainted_coder_env), ENVELOPE_KEYS)
        self.assertEqual(tainted_coder_env["schema"], CODER_INPUT_SCHEMA)
        self.assertIs(tainted_coder_env["payload"]["chat_history_included"], False)
        self.assertNotIn(sentinel, json.dumps(tainted_coder_env))
        self.assertEqual(
            [u["projection_digest"] for u in tainted_coder_env["upstream"]],
            [u["projection_digest"] for u in clean_coder_env["upstream"]],
        )

        sr_env = build_self_reviewer_input(
            prepared_task=tainted_prep,
            actual_diff=DIFF2,
            candidate_commit=HEAD2,
            claimed_outcomes=[{"criterion_id": "AC-1", "claim": "Returns 5"}],
            claimed_effects=[{"effect": "local_edit", "target": "src/app.py"}],
            qualified_skills=[_skill("code-sensei-handoff")],
        )
        self.assertEqual(set(sr_env), ENVELOPE_KEYS)
        self.assertEqual(sr_env["schema"], SELF_REVIEWER_INPUT_SCHEMA)
        self.assertEqual(sr_env["subject"]["head"], HEAD2)
        self.assertIs(sr_env["payload"]["chat_history_included"], False)
        self.assertNotIn(sentinel, json.dumps(sr_env))

    def test_chat_history_and_undeclared_fields_rejected_on_initial_and_repair_calls(self) -> None:
        for forbidden_key in ("chat_history", "messages", "conversation_history", "prior_turns", "undeclared_extra"):
            with self.subTest(stage="ImplementationPlanner", key=forbidden_key):
                with self.assertRaises(CodeSenseiError) as ctx:
                    build_planner_input(
                        prepared_task=self.prepared,
                        source_snippets=[],
                        qualified_skills=[],
                        **{forbidden_key: ["prior turn"]},
                    )
                self.assertEqual(ctx.exception.code, "stage_projection_invalid")

            with self.subTest(stage="Coder-repair", key=forbidden_key):
                with self.assertRaises(CodeSenseiError) as ctx:
                    project_stage_input(
                        "Coder",
                        {
                            "prepared_task": self.prepared,
                            "implementation_plan": self.plan,
                            "selected_step_ids": ["step-1"],
                            "read_context": [],
                            "writable_outputs": ["src/app.py"],
                            "qualified_skills": [],
                            "attempt_id": "coder-repair-1",
                            "repair_findings": self.findings,
                            "targeted_diagnostic": {"summary": "fix operator"},
                            forbidden_key: ["prior turn"],
                        },
                    )
                self.assertEqual(ctx.exception.code, "stage_projection_invalid")

            with self.subTest(stage="SelfReviewer", key=forbidden_key):
                with self.assertRaises(CodeSenseiError) as ctx:
                    build_self_reviewer_input(
                        prepared_task=self.prepared,
                        actual_diff=DIFF2,
                        candidate_commit=HEAD2,
                        claimed_outcomes=[],
                        claimed_effects=[],
                        qualified_skills=[],
                        **{forbidden_key: ["prior turn"]},
                    )
                self.assertEqual(ctx.exception.code, "stage_projection_invalid")

    def test_pluggable_sanitizer_invoked_on_every_outbound_call_including_repair(self) -> None:
        calls: list[str] = []

        def sanitizer(payload: dict) -> dict:
            calls.append(payload.get("attempt_id", "no-attempt"))
            if "goal" in payload:
                payload["goal"] = payload["goal"].replace("deterministic", "[SANITIZED]")
            return payload

        p_env = build_planner_input(
            prepared_task=self.prepared,
            source_snippets=[],
            qualified_skills=[],
            sanitizer=sanitizer,
        )
        c1_env = build_coder_input(
            prepared_task=self.prepared,
            implementation_plan=self.plan,
            selected_step_ids=["step-1"],
            read_context=[],
            writable_outputs=["src/app.py"],
            qualified_skills=[],
            attempt_id="coder-1",
            sanitizer=sanitizer,
        )
        sr_env = build_self_reviewer_input(
            prepared_task=self.prepared,
            actual_diff=DIFF1,
            candidate_commit=HEAD1,
            claimed_outcomes=[],
            claimed_effects=[],
            qualified_skills=[],
            sanitizer=sanitizer,
        )
        c2_env = build_coder_input(
            prepared_task=self.prepared,
            implementation_plan=self.plan,
            selected_step_ids=["step-1"],
            read_context=[],
            writable_outputs=["src/app.py"],
            qualified_skills=[],
            attempt_id="coder-repair-2",
            repair_findings=self.findings,
            targeted_diagnostic={"summary": "Fix subtraction bug"},
            sanitizer=sanitizer,
        )
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls, ["no-attempt", "coder-1", "no-attempt", "coder-repair-2"])
        for env in (p_env, c1_env, sr_env, c2_env):
            self.assertIn("[SANITIZED]", env["payload"]["goal"])

        # Sanitizer must not be able to inject undeclared fields or enable chat history
        def bad_sanitizer(payload: dict) -> dict:
            payload["chat_history"] = ["leak"]
            return payload

        with self.assertRaises(CodeSenseiError) as ctx:
            build_planner_input(prepared_task=self.prepared, source_snippets=[], qualified_skills=[], sanitizer=bad_sanitizer)
        self.assertEqual(ctx.exception.code, "stage_projection_invalid")

    def test_wrong_subject_scope_expansion_and_invariants_rejected(self) -> None:
        other_run = str(uuid.uuid4())
        other_prep = prepare_code_task(
            self.store,
            task_input=_task_input(other_run, base=OTHER_BASE, repo="other/repo"),
            operation_key="op-other-prep",
        )["artifact"]

        # Wrong-subject plan rejected on record and on projection
        with self.assertRaises(CodeSenseiError) as ctx:
            build_coder_input(
                prepared_task=other_prep,
                implementation_plan=self.plan,
                selected_step_ids=["step-1"],
                read_context=[],
                writable_outputs=["src/app.py"],
                qualified_skills=[],
                attempt_id="att-x",
            )
        self.assertEqual(ctx.exception.code, "stage_subject_mismatch")

        # Scope-expanding ImplementationPlan/v1 rejected
        with self.assertRaises(CodeSenseiError) as ctx:
            record_implementation_plan(
                self.store,
                run_id=self.run_id,
                operation_key="op-plan-oob",
                prepared_task=self.prepared,
                plan=_raw_plan(self.prepared, target_paths=["secrets/config.yml"]),
                attempt_id="plan-oob",
                requested_route={"provider": "local-planner", "model": "planner-v2"},
            )
        self.assertEqual(ctx.exception.code, "stage_scope_violation")

        # WorkerProposal/v1 claims_are_evidence=True rejected
        with self.assertRaises(CodeSenseiError) as ctx:
            record_coder_proposal(
                self.store,
                run_id=self.run_id,
                operation_key="op-prop-bad",
                prepared_task=self.prepared,
                implementation_plan=self.plan,
                proposal=_raw_proposal(self.prepared, self.plan, claims_are_evidence=True),
                attempt_id="coder-bad",
                requested_route={"provider": "local-default", "model": "default-v1"},
            )
        self.assertEqual(ctx.exception.code, "stage_invariant_violation")

        # RepairFindings/v1 non-substitution invariant violations rejected
        for key, bad_val in (
            ("self_review_only", False),
            ("substitutes_for_review", True),
            ("substitutes_for_qa", True),
            ("delivery_authorized", True),
            ("publication", {"pr": 1}),
        ):
            with self.subTest(invariant=key):
                with self.assertRaises(CodeSenseiError) as ctx:
                    record_self_review_findings(
                        self.store,
                        run_id=self.run_id,
                        operation_key=f"op-sr-bad-{key}",
                        prepared_task=self.prepared,
                        findings=_raw_self_review(
                            self.prepared,
                            head=HEAD1,
                            diff_text=DIFF1,
                            findings=[],
                            clean=True,
                            overrides={key: bad_val},
                        ),
                        attempt_id="sr-bad",
                        requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
                    )
                self.assertEqual(ctx.exception.code, "stage_invariant_violation")

        # Clean SelfReviewer cannot coexist with blocking findings
        with self.assertRaises(CodeSenseiError) as ctx:
            record_self_review_findings(
                self.store,
                run_id=self.run_id,
                operation_key="op-sr-clean-blocking",
                prepared_task=self.prepared,
                findings=_raw_self_review(
                    self.prepared,
                    head=HEAD1,
                    diff_text=DIFF1,
                    findings=[{
                        "finding_id": "F-blk",
                        "severity": "critical",
                        "path": "src/app.py",
                        "message": "Blocking issue",
                        "blocking": True,
                    }],
                    clean=True,
                ),
                attempt_id="sr-blk",
                requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
            )
        self.assertEqual(ctx.exception.code, "stage_invariant_violation")

        # Python floats rejected everywhere
        bad_task = _task_input(str(uuid.uuid4()))
        bad_task["story_revision"] = 1.5
        with self.assertRaises(CodeSenseiError) as ctx:
            prepare_code_task(self.store, task_input=bad_task, operation_key="op-float")
        self.assertEqual(ctx.exception.code, "invalid_number")

        # project_stage_input screens sensitive credentials before projecting
        with self.assertRaises(CodeSenseiError) as ctx:
            project_stage_input(
                "ImplementationPlanner",
                {
                    "prepared_task": self.prepared,
                    "source_snippets": [{"path": "src/app.py", "content": "api_key=sk-1234567890abcdefghij"}],
                    "qualified_skills": [],
                },
            )
        self.assertEqual(ctx.exception.code, "sensitive_input")


class StagedWorkflowEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name) / "state"
        self.store = Store(self.state_dir)
        self.run_id = str(uuid.uuid4())

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_end_to_end_repair_replan_invalidation_and_idempotency(self) -> None:
        prep_res = prepare_code_task(self.store, task_input=_task_input(self.run_id), operation_key="k-prep")
        self.assertFalse(prep_res["replayed"])
        self.assertEqual(prep_res["artifact"]["schema"], PREPARED_TASK_SCHEMA)
        self.assertEqual(set(prep_res["receipt"]), RECEIPT_KEYS)
        prepared = prep_res["artifact"]

        # Idempotent replay returns retained record with 0 invocations
        prep_replay = prepare_code_task(self.store, task_input=_task_input(self.run_id), operation_key="k-prep")
        self.assertTrue(prep_replay["replayed"])
        self.assertEqual(prep_replay["invocations_performed"], 0)
        self.assertEqual(prep_replay["artifact"]["digest"], prepared["digest"])

        # Conflicting input with same operation_key raises operation_key_conflict
        mutated = _task_input(self.run_id)
        mutated["goal"] = "Different goal"
        with self.assertRaises(CodeSenseiError) as ctx:
            prepare_code_task(self.store, task_input=mutated, operation_key="k-prep")
        self.assertEqual(ctx.exception.code, "operation_key_conflict")

        # Plan -> Coder (pass 1) -> SelfReviewer (blocking finding)
        plan_res = record_implementation_plan(
            self.store,
            run_id=self.run_id,
            operation_key="k-plan-1",
            prepared_task=prepared,
            plan=_raw_plan(prepared),
            attempt_id="plan-1",
            requested_route={"provider": "local-planner", "model": "planner-v2"},
            qualified_skills=[_skill("code-sensei-prepare")],
        )
        plan = plan_res["artifact"]
        self.assertEqual(plan["schema"], IMPLEMENTATION_PLAN_SCHEMA)

        prop1_res = record_coder_proposal(
            self.store,
            run_id=self.run_id,
            operation_key="k-coder-1",
            prepared_task=prepared,
            implementation_plan=plan,
            proposal=_raw_proposal(prepared, plan),
            attempt_id="coder-1",
            requested_route={"provider": "local-default", "model": "default-v1"},
            qualified_skills=[_skill("code-sensei-run")],
        )
        self.assertEqual(prop1_res["artifact"]["schema"], WORKER_PROPOSAL_SCHEMA)
        self.assertIs(prop1_res["artifact"]["claims_are_evidence"], False)

        sr1_res = record_self_review_findings(
            self.store,
            run_id=self.run_id,
            operation_key="k-sr-1",
            prepared_task=prepared,
            findings=_raw_self_review(
                prepared,
                head=HEAD1,
                diff_text=DIFF1,
                findings=[{
                    "finding_id": "F-1",
                    "severity": "high",
                    "path": "src/app.py",
                    "line": 1,
                    "message": "Uses subtraction instead of addition.",
                    "step_id": "step-1",
                    "blocking": True,
                }],
                clean=False,
            ),
            attempt_id="sr-1",
            requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
            qualified_skills=[_skill("code-sensei-handoff")],
        )
        self.assertEqual(sr1_res["artifact"]["schema"], REPAIR_FINDINGS_SCHEMA)
        self.assertIs(sr1_res["artifact"]["clean"], False)

        # Bounded repair pass: fresh projection with targeted diagnostic only (no chat history)
        repair_env = build_coder_input(
            prepared_task=prepared,
            implementation_plan=plan,
            selected_step_ids=["step-1"],
            read_context=[{"path": "src/app.py", "content": "def add(a, b): return a - b\n"}],
            writable_outputs=["src/app.py"],
            qualified_skills=[_skill("code-sensei-run")],
            attempt_id="coder-2",
            repair_findings=sr1_res["artifact"],
            targeted_diagnostic={"diagnostic_id": "D-1", "check_id": "unit-tests", "summary": "add(2, 3) returned -1; expected 5"},
        )
        self.assertIs(repair_env["payload"]["chat_history_included"], False)
        self.assertEqual(repair_env["payload"]["targeted_diagnostic"]["check_id"], "unit-tests")
        self.assertEqual(len(repair_env["upstream"]), 3)

        prop2_res = record_coder_proposal(
            self.store,
            run_id=self.run_id,
            operation_key="k-coder-2",
            prepared_task=prepared,
            implementation_plan=plan,
            proposal=_raw_proposal(prepared, plan),
            attempt_id="coder-2",
            requested_route={"provider": "local-default", "model": "default-v1"},
            input_digest=repair_env["request_digest"],
            predecessor_digests=[u["artifact_digest"] for u in repair_env["upstream"]],
        )
        self.assertEqual(prop2_res["receipt"]["observed_route"], "unknown")
        self.assertEqual(prop2_res["receipt"]["usage_cost"], "unknown")

        sr2_res = record_self_review_findings(
            self.store,
            run_id=self.run_id,
            operation_key="k-sr-2",
            prepared_task=prepared,
            findings=_raw_self_review(prepared, head=HEAD2, diff_text=DIFF2, findings=[], clean=True),
            attempt_id="sr-2",
            requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
        )
        self.assertIs(sr2_res["artifact"]["clean"], True)
        self.assertIs(sr2_res["artifact"]["self_review_only"], True)
        self.assertIs(sr2_res["artifact"]["substitutes_for_review"], False)
        self.assertIs(sr2_res["artifact"]["substitutes_for_qa"], False)
        self.assertIs(sr2_res["artifact"]["delivery_authorized"], False)
        self.assertIsNone(sr2_res["artifact"]["publication"])

        # Exact replay of record_self_review_findings -> 0 extra invocations
        sr2_replay = record_self_review_findings(
            self.store,
            run_id=self.run_id,
            operation_key="k-sr-2",
            prepared_task=prepared,
            findings=_raw_self_review(prepared, head=HEAD2, diff_text=DIFF2, findings=[], clean=True),
            attempt_id="sr-2",
            requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
        )
        self.assertTrue(sr2_replay["replayed"])
        self.assertEqual(sr2_replay["invocations_performed"], 0)

        # RS-00F3FF: replay is stable across qualified_skills list ordering.
        reordered = _task_input(self.run_id)
        reordered["qualified_skills"] = [
            _skill("code-sensei-run", "1.0.0", SKILL_SHA),
            _skill("code-sensei-handoff", "1.0.0", SKILL2_SHA),
        ]
        reordered_rev = _task_input(self.run_id)
        reordered_rev["qualified_skills"] = list(reversed(reordered["qualified_skills"]))
        r_run = str(uuid.uuid4())
        reordered["run_id"] = r_run
        reordered_rev["run_id"] = r_run
        r1 = prepare_code_task(self.store, task_input=reordered, operation_key="k-prep-order")
        r2 = prepare_code_task(self.store, task_input=reordered_rev, operation_key="k-prep-order")
        self.assertTrue(r2["replayed"])
        self.assertEqual(r1["artifact"]["digest"], r2["artifact"]["digest"])

        # RS-132F7B(a) / RS-6D652F: unmocked reaffirmation of identical plan content
        # (same artifact_id, output_digest, and receipt identity) under a fresh operation key
        # does NOT spuriously invalidate valid dependents.
        reaffirmed_plan = record_implementation_plan(
            self.store,
            run_id=self.run_id,
            operation_key="k-plan-1-reaffirm",
            prepared_task=prepared,
            plan=_raw_plan(prepared),
            attempt_id="plan-1-reaffirm",
            requested_route={"provider": "local-planner", "model": "planner-v2"},
            qualified_skills=[_skill("code-sensei-prepare")],
        )
        self.assertEqual(reaffirmed_plan["artifact"]["artifact_id"], plan["artifact_id"])
        self.assertEqual(reaffirmed_plan["artifact"]["digest"], plan["digest"])
        status_reaffirmed = inspect_staged_workflow(self.store, run_id=self.run_id)
        self.assertEqual(status_reaffirmed["stages"]["Coder"]["status"], "valid")
        self.assertEqual(status_reaffirmed["stages"]["SelfReviewer"]["status"], "valid")

        # RS-C9D6F8: changing receipt identity (prompt_version or requested_route) on a
        # re-recorded identical artifact invalidates valid dependents.
        record_implementation_plan(
            self.store,
            run_id=self.run_id,
            operation_key="k-plan-1-prompt-bump",
            prepared_task=prepared,
            plan=_raw_plan(prepared),
            attempt_id="plan-1-prompt-bump",
            requested_route={"provider": "local-planner", "model": "planner-v2"},
            prompt_version="2.0",
            qualified_skills=[_skill("code-sensei-prepare")],
        )
        status_prompt_bump = inspect_staged_workflow(self.store, run_id=self.run_id)
        self.assertEqual(status_prompt_bump["stages"]["Coder"]["status"], "invalidated")
        self.assertEqual(status_prompt_bump["stages"]["SelfReviewer"]["status"], "invalidated")

        # Re-record valid Coder + SelfReviewer before route-change check.
        record_coder_proposal(
            self.store,
            run_id=self.run_id,
            operation_key="k-coder-after-prompt-bump",
            prepared_task=prepared,
            implementation_plan=plan,
            proposal=_raw_proposal(prepared, plan),
            attempt_id="coder-after-prompt-bump",
            requested_route={"provider": "local-default", "model": "default-v1"},
        )
        record_self_review_findings(
            self.store,
            run_id=self.run_id,
            operation_key="k-sr-after-prompt-bump",
            prepared_task=prepared,
            findings=_raw_self_review(prepared, head=HEAD2, diff_text=DIFF2, findings=[], clean=True),
            attempt_id="sr-after-prompt-bump",
            requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
        )

        # RS-1FF056 / RS-6D652F: defensive guard test (mocked _seal_artifact simulates an
        # otherwise unreachable SHA-256 collision where artifact_id changes while output_digest stays equal).
        from unittest import mock as _mock
        renamed_plan_raw = _raw_plan(prepared)
        renamed_plan_raw["artifact_id"] = "plan-custom-renamed-id"
        with _mock.patch("code_sensei.staged_workflow._seal_artifact", side_effect=lambda raw, **_: {**copy.deepcopy(raw), "schema": IMPLEMENTATION_PLAN_SCHEMA, "artifact_id": "plan-custom-renamed-id", "digest": plan["digest"]}):
            record_implementation_plan(
                self.store,
                run_id=self.run_id,
                operation_key="k-plan-1-renamed",
                prepared_task=prepared,
                plan=renamed_plan_raw,
                attempt_id="plan-1-renamed",
                requested_route={"provider": "local-planner", "model": "planner-v2"},
                prompt_version="2.0",
                qualified_skills=[_skill("code-sensei-prepare")],
            )
        status_renamed = inspect_staged_workflow(self.store, run_id=self.run_id)
        self.assertEqual(status_renamed["stages"]["Coder"]["status"], "invalidated")
        self.assertEqual(status_renamed["stages"]["SelfReviewer"]["status"], "invalidated")
        self.assertEqual(
            status_renamed["stages"]["Coder"]["active_receipt"]["invalidation"]["revised_artifact_id"],
            "plan-custom-renamed-id",
        )
        # Re-record valid Coder + SelfReviewer on the active plan digest for subsequent checks.
        record_coder_proposal(
            self.store,
            run_id=self.run_id,
            operation_key="k-coder-after-rename",
            prepared_task=prepared,
            implementation_plan=plan,
            proposal=_raw_proposal(prepared, plan),
            attempt_id="coder-after-rename",
            requested_route={"provider": "local-default", "model": "default-v1"},
        )
        record_self_review_findings(
            self.store,
            run_id=self.run_id,
            operation_key="k-sr-after-rename",
            prepared_task=prepared,
            findings=_raw_self_review(prepared, head=HEAD2, diff_text=DIFF2, findings=[], clean=True),
            attempt_id="sr-after-rename",
            requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
        )

        # RS-132F7B(b) / RS-0C70BA: stale or mismatched explicit predecessor_digests fail closed
        stale_digest = "f" * 64
        with self.assertRaises(CodeSenseiError) as ctx:
            record_coder_proposal(
                self.store,
                run_id=self.run_id,
                operation_key="k-coder-stale-pred",
                prepared_task=prepared,
                implementation_plan=plan,
                proposal=_raw_proposal(prepared, plan),
                attempt_id="coder-stale",
                requested_route={"provider": "local-default", "model": "default-v1"},
                predecessor_digests=[prepared["digest"], plan["digest"], stale_digest],
            )
        self.assertEqual(ctx.exception.code, "stage_subject_mismatch")

        with self.assertRaises(CodeSenseiError) as ctx:
            record_self_review_findings(
                self.store,
                run_id=self.run_id,
                operation_key="k-sr-stale-pred",
                prepared_task=prepared,
                findings=_raw_self_review(prepared, head=HEAD2, diff_text=DIFF2, findings=[], clean=True),
                attempt_id="sr-stale",
                requested_route={"provider": "local-reviewer", "model": "reviewer-v1"},
                predecessor_digests=[stale_digest],
            )
        self.assertEqual(ctx.exception.code, "stage_subject_mismatch")

        # Partial replan: revising ImplementationPlan invalidates Coder & SelfReviewer only
        inv = invalidate_dependents(
            self.store,
            run_id=self.run_id,
            revised_stage="ImplementationPlanner",
            reason="Adjusted step breakdown",
        )
        self.assertEqual(inv["invalidated_stages"], ["Coder", "SelfReviewer"])
        self.assertEqual(inv["preserved_valid_stages"], ["PreparedTask", "ImplementationPlanner"])

        status = inspect_staged_workflow(self.store, run_id=self.run_id)
        self.assertEqual(status["valid_stages"], ["PreparedTask", "ImplementationPlanner"])
        self.assertEqual(status["invalidated_stages"], ["Coder", "SelfReviewer"])
        self.assertEqual(status["stages"]["PreparedTask"]["status"], "valid")
        self.assertEqual(status["stages"]["ImplementationPlanner"]["status"], "valid")
        self.assertEqual(status["stages"]["Coder"]["status"], "invalidated")
        self.assertEqual(status["stages"]["SelfReviewer"]["status"], "invalidated")
        self.assertEqual(status["stages"]["Coder"]["invalidated_count"], 4)
        self.assertEqual(
            status["stages"]["Coder"]["active_receipt"]["invalidation"]["revised_artifact_id"],
            "plan-custom-renamed-id",
        )
        self.assertEqual(
            status["stages"]["Coder"]["active_receipt"]["invalidation"]["revised_output_digest"],
            plan["digest"],
        )
        self.assertIs(status["invariants"]["substitutes_for_review"], False)
        self.assertIs(status["invariants"]["substitutes_for_qa"], False)
        self.assertIs(status["invariants"]["live_multi_agent_qualified"], False)

        # RS-0C70BA: stale plan digest rejected when active ImplementationPlanner was revised
        # Recording a revised ImplementationPlan also invalidates downstream automatically
        # after re-recording Coder + SelfReviewer.
        plan2_raw = _raw_plan(prepared, step_id="step-v2")
        plan2_res = record_implementation_plan(
            self.store,
            run_id=self.run_id,
            operation_key="k-plan-2",
            prepared_task=prepared,
            plan=plan2_raw,
            attempt_id="plan-2",
            requested_route={"provider": "local-planner", "model": "planner-v2"},
        )
        with self.assertRaises(CodeSenseiError) as ctx:
            record_coder_proposal(
                self.store,
                run_id=self.run_id,
                operation_key="k-coder-old-plan",
                prepared_task=prepared,
                implementation_plan=plan,
                proposal=_raw_proposal(prepared, plan),
                attempt_id="coder-old-plan",
                requested_route={"provider": "local-default", "model": "default-v1"},
            )
        self.assertEqual(ctx.exception.code, "stage_subject_mismatch")

        record_coder_proposal(
            self.store,
            run_id=self.run_id,
            operation_key="k-coder-3",
            prepared_task=prepared,
            implementation_plan=plan2_res["artifact"],
            proposal=_raw_proposal(prepared, plan2_res["artifact"]),
            attempt_id="coder-3",
            requested_route={"provider": "local-default", "model": "default-v1"},
        )
        plan3_raw = _raw_plan(prepared, step_id="step-v3")
        record_implementation_plan(
            self.store,
            run_id=self.run_id,
            operation_key="k-plan-3",
            prepared_task=prepared,
            plan=plan3_raw,
            attempt_id="plan-3",
            requested_route={"provider": "local-planner", "model": "planner-v2"},
        )
        status_after = inspect_staged_workflow(self.store, run_id=self.run_id)
        self.assertEqual(status_after["stages"]["PreparedTask"]["status"], "valid")
        self.assertEqual(status_after["stages"]["ImplementationPlanner"]["status"], "valid")
        self.assertEqual(status_after["stages"]["Coder"]["status"], "invalidated")
        self.assertEqual(
            status_after["stages"]["Coder"]["active_receipt"]["invalidation"]["revised_output_digest"],
            status_after["stages"]["ImplementationPlanner"]["active_artifact_digest"],
        )

    def test_cli_roundtrip_and_api_wiring(self) -> None:
        base = Path(self.tmp.name)
        state = base / "cli-state"
        run_id = str(uuid.uuid4())
        task_path = base / "task.json"
        cfg_path = base / "cfg.json"
        avail_path = base / "avail.json"
        proj_path = base / "proj.json"
        plan_req_path = base / "plan-rec.json"
        prop_req_path = base / "prop-rec.json"
        sr_req_path = base / "sr-rec.json"

        task_path.write_text(json.dumps(_task_input(run_id)), encoding="utf-8")
        cfg_path.write_text(json.dumps(_stage_config()), encoding="utf-8")
        avail_path.write_text(json.dumps({"routes": ["local-default/default-v1", "local-planner/planner-v2"]}), encoding="utf-8")

        rc, prep = _run_cli("--state-dir", str(state), "staged-workflow", "prepare-task", "--request", str(task_path), "--key", "cli-prep", "--json")
        self.assertEqual(rc, 0)
        prepared = prep["data"]["artifact"]

        rc, route = _run_cli(
            "staged-workflow", "resolve-route",
            "--repository", str(base),
            "--config", str(cfg_path),
            "--stage", "ImplementationPlanner",
            "--available-routes", str(avail_path),
            "--require-capability", "plan",
            "--json",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(route["data"]["provider"], "local-planner")

        # CLI fails closed when explicit override unavailable
        rc_bad, err_bad = _run_cli(
            "staged-workflow", "resolve-route",
            "--repository", str(base),
            "--config", str(cfg_path),
            "--stage", "SelfReviewer",
            "--available-routes", str(avail_path),
            "--require-capability", "review",
            "--json",
        )
        self.assertEqual(rc_bad, 3)
        self.assertEqual(err_bad["errors"][0]["code"], "stage_route_unavailable")

        proj_path.write_text(json.dumps({
            "prepared_task": prepared,
            "source_snippets": [{"path": "src/app.py", "content": "pass\n"}],
            "qualified_skills": [_skill("code-sensei-prepare")],
        }), encoding="utf-8")
        rc, proj = _run_cli("staged-workflow", "project", "--stage", "ImplementationPlanner", "--request", str(proj_path), "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(proj["data"]["schema"], PLANNER_INPUT_SCHEMA)
        self.assertNotIn("source_coverage", proj["data"]["payload"])
        rc, paged = _run_cli("staged-workflow", "project", "--stage", "ImplementationPlanner",
                              "--request", str(proj_path), "--input-version", "2", "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(paged["data"]["schema"], "sensei.code.implementation-planner-input/2.0")
        self.assertEqual(paged["data"]["payload"]["source_coverage"]["files"], 1)

        # CLI rejects chat_history
        proj_bad = base / "proj-bad.json"
        proj_bad.write_text(json.dumps({
            "prepared_task": prepared,
            "source_snippets": [],
            "qualified_skills": [],
            "chat_history": ["nope"],
        }), encoding="utf-8")
        rc, proj_err = _run_cli("staged-workflow", "project", "--stage", "ImplementationPlanner", "--request", str(proj_bad), "--json")
        self.assertEqual(rc, 2)
        self.assertEqual(proj_err["errors"][0]["code"], "stage_projection_invalid")

        plan_req_path.write_text(json.dumps({
            "run_id": run_id,
            "operation_key": "cli-plan",
            "prepared_task": prepared,
            "plan": _raw_plan(prepared),
            "attempt_id": "cli-plan-1",
            "requested_route": {"provider": "local-planner", "model": "planner-v2"},
        }), encoding="utf-8")

        # RS-BC0BA2: mismatched --key vs request operation_key refuses cleanly
        rc_mismatch, err_mismatch = _run_cli(
            "--state-dir", str(state),
            "staged-workflow", "record-plan",
            "--request", str(plan_req_path),
            "--key", "different-key",
            "--json",
        )
        self.assertEqual(rc_mismatch, 3)
        self.assertEqual(err_mismatch["errors"][0]["code"], "operation_key_conflict")

        # RS-BC0BA2: unexpected field in request fails with stage_artifact_invalid (exit 2)
        plan_extra_path = base / "plan-extra.json"
        plan_extra_path.write_text(json.dumps({
            "run_id": run_id,
            "operation_key": "cli-plan-extra",
            "prepared_task": prepared,
            "plan": _raw_plan(prepared),
            "attempt_id": "cli-plan-extra",
            "requested_route": {"provider": "local-planner", "model": "planner-v2"},
            "unexpected_field": True,
        }), encoding="utf-8")
        rc_extra, err_extra = _run_cli(
            "--state-dir", str(state),
            "staged-workflow", "record-plan",
            "--request", str(plan_extra_path),
            "--json",
        )
        self.assertEqual(rc_extra, 2)
        self.assertEqual(err_extra["errors"][0]["code"], "stage_artifact_invalid")

        # RS-D2564E: CLI rejects untrusted input_digest override
        plan_digest_override = base / "plan-digest-override.json"
        plan_digest_override.write_text(json.dumps({
            "run_id": run_id,
            "operation_key": "cli-plan-override",
            "prepared_task": prepared,
            "plan": _raw_plan(prepared),
            "attempt_id": "cli-plan-override",
            "requested_route": {"provider": "local-planner", "model": "planner-v2"},
            "input_digest": "0" * 64,
        }), encoding="utf-8")
        rc_ov, err_ov = _run_cli(
            "--state-dir", str(state),
            "staged-workflow", "record-plan",
            "--request", str(plan_digest_override),
            "--json",
        )
        self.assertEqual(rc_ov, 2)
        self.assertEqual(err_ov["errors"][0]["code"], "stage_artifact_invalid")

        rc, plan_out = _run_cli("--state-dir", str(state), "staged-workflow", "record-plan", "--request", str(plan_req_path), "--json")
        self.assertEqual(rc, 0)
        plan = plan_out["data"]["artifact"]

        prop_req_path.write_text(json.dumps({
            "run_id": run_id,
            "operation_key": "cli-prop",
            "prepared_task": prepared,
            "implementation_plan": plan,
            "proposal": _raw_proposal(prepared, plan),
            "attempt_id": "cli-prop-1",
            "requested_route": {"provider": "local-default", "model": "default-v1"},
        }), encoding="utf-8")
        rc, _ = _run_cli("--state-dir", str(state), "staged-workflow", "record-proposal", "--request", str(prop_req_path), "--json")
        self.assertEqual(rc, 0)

        sr_req_path.write_text(json.dumps({
            "run_id": run_id,
            "operation_key": "cli-sr",
            "prepared_task": prepared,
            "findings": _raw_self_review(prepared, head=HEAD2, diff_text=DIFF2, findings=[], clean=True),
            "attempt_id": "cli-sr-1",
            "requested_route": {"provider": "local-reviewer", "model": "reviewer-v1"},
        }), encoding="utf-8")
        rc, _ = _run_cli("--state-dir", str(state), "staged-workflow", "record-self-review", "--request", str(sr_req_path), "--json")
        self.assertEqual(rc, 0)

        rc, inv_out = _run_cli(
            "--state-dir", str(state),
            "staged-workflow", "invalidate",
            "--run-id", run_id,
            "--revised-stage", "ImplementationPlanner",
            "--reason", "Replan step 1",
            "--json",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(inv_out["data"]["invalidated_stages"], ["Coder", "SelfReviewer"])

        rc, status_out = _run_cli("--state-dir", str(state), "staged-workflow", "status", "--run-id", run_id, "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(status_out["data"]["valid_stages"], ["PreparedTask", "ImplementationPlanner"])
        self.assertEqual(status_after := status_out["data"]["invalidated_stages"], ["Coder", "SelfReviewer"])

        with RunService(state) as svc:
            svc_status = svc.staged_workflow_status(run_id=run_id)
            self.assertEqual(svc_status["invalidated_stages"], status_after)


if __name__ == "__main__":
    unittest.main()
