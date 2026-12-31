"""Byte-edge and hold cases for complete stage preflight."""
from __future__ import annotations

import json
import tempfile
import unittest
import uuid
from dataclasses import replace
from functools import partial
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock, patch

from code_sensei.context_contracts import ContextRequest
from code_sensei.context_preflight import ExistingFix, Obligation, StagePacket, finalize_context, preflight_context
from code_sensei.context_profiles import NativeReference, TaskSignals, select_context
from code_sensei.errors import CodeSenseiError
from code_sensei.sanitization import SanitizationSession
from code_sensei.staged_api import _encode, _request
from code_sensei.staged_evidence import StageInputBudget, project_source_batches
from code_sensei.staged_runner import _format_stage_prompt, _render_context_wire, _selected_stage_input
from code_sensei.staged_workflow import (
    STAGE_CONFIG_SCHEMA_V2, build_coder_input, build_planner_input, prepare_code_task,
    record_implementation_plan, resolve_stage_route,
)
from code_sensei.store import Store
from code_sensei.validation import digest, stage_projection_digest, stage_wire_bytes
from test_context_components import ENTRY, LIBRARY, SOURCES, ComponentFixture, component_receipt
from test_context_selection import (
    CALLER, CONTENT, DISTRACTOR, FORBIDDEN, GRAPH, POLICY, RULE, TARGET, TEST, FixtureRanker, native, request,
)
from test_staged_workflow import _raw_plan, _task_input

PLANNER = "ImplementationPlanner"
NEW_FILE = "src/report.py"
FRAME = "Synthetic local projection"
SPECIAL = """password = 'demo'
label = "café \\ ore"
"""


class ContextValidationTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="ce07-validation-"))
        store = self.enterContext(Store(Path(tmp) / "state"))
        self.run_id = str(uuid.uuid4())
        self.prepared = prepare_code_task(
            store, task_input=_task_input(self.run_id, base="1" * 40, repo="workshop",
                                         scope=[CALLER, NEW_FILE, "tests/"]),
            operation_key="prepare",
        )["artifact"]
        self.plan_artifact = record_implementation_plan(
            store, run_id=self.run_id, operation_key="plan", prepared_task=self.prepared,
            plan=_raw_plan(self.prepared, target_paths=[CALLER]) | {"scope_summary": [CALLER, "tests/test_app.py"]},
            attempt_id="plan-fixture",
            requested_route={"provider": "offline", "model": "fixture"},
        )["artifact"]
        self.inventory, self.sources = native()
        self.subject = request(stage=PLANNER)
        self.sanitizer = SanitizationSession(task_scope="public-preflight-fixture")
        self.inference = self.enterContext(patch("code_sensei.staged_runner.dispatch_stage_api",
                                                side_effect=AssertionError("unexpected inference")))
        self.addCleanup(self.inference.assert_not_called)

    def plan(self, **kwargs):
        defaults = {
            "signals": TaskSignals("refactor", "Preserve the rendered caption.", ("Keep displayed labels.",)),
            "sources": self.sources, "graph_identity": GRAPH, "ranker": FixtureRanker(),
        }
        return select_context(self.subject, self.inventory, **(defaults | kwargs))

    def native_project(self, rows, _new, session, budget):
        return build_planner_input(prepared_task=self.prepared, source_snippets=rows, qualified_skills=[],
                                   input_version=2, sanitizer=session, _packet_budget=budget)

    def packet(self, *, route_limit=8192, **changes):
        render = lambda envelope: _format_stage_prompt(PLANNER, envelope, system_instruction=FRAME).encode()
        framing = len(render({})) - 2
        return replace(StagePacket("offline/local-fixture", StageInputBudget(route_limit, framing), self.native_project,
                                   render), **changes)

    def preflight(self, *, packet=None, plan=None, **changes):
        return preflight_context(self.subject, self.inventory, plan or self.plan(), packet=packet or self.packet(),
                                 **({"sources": self.sources, "sanitizer": self.sanitizer} | changes))

    def mandatory_only(self):
        return replace(self.plan(), optional_paths=())

    def test_native_exact_fit_one_byte_over_and_no_live_preview_mutation(self):
        baseline = self.preflight(plan=self.mandatory_only(), estimate_tokens=("fixture.estimate/1", lambda wire: 12))
        self.assertEqual(baseline.status, "ready")
        self.assertEqual(baseline.token_estimate, ("fixture.estimate/1", 12))
        self.assertEqual(baseline.selected, (CALLER,))
        exact = baseline.sizing.input_bytes
        session_counts = self.sanitizer.report()
        fit = self.preflight(plan=self.mandatory_only(), packet=self.packet(route_limit=exact))
        self.assertEqual(fit.status, "ready")
        self.assertEqual(fit.sizing.input_bytes, exact)
        over = self.preflight(plan=self.mandatory_only(), packet=self.packet(route_limit=exact - 1))
        self.assertEqual((over.status, over.reasons, over.failure_bytes), ("hold", ("capacity",), (exact, exact - 1)))
        self.assertEqual(self.sanitizer.report(), session_counts)

    def test_native_http_projection_holds_when_the_provider_wrapper_changes(self):
        def renderer(provider):
            def render(envelope):
                prompt = _format_stage_prompt(PLANNER, envelope, system_instruction=FRAME)
                return _encode(_request(provider, "fixture-model", prompt, {}, output_limit=None,
                                        effort=None, upstream="fixture" if provider == "openrouter" else None))
            return render

        for route, provider, wire_provider, incorrect in (
            ("openai/fixture-model", "openai", None, "openrouter"),
            ("custom-api-route", "openrouter", "openrouter", "cloud-ollama"),
            ("cloud-ollama", "cloud-ollama", None, "openrouter"),
            ("gemini", "gemini", None, "openai"),
        ):
            with self.subTest(provider=provider, incorrect=incorrect):
                plan = self.mandatory_only()
                packet = self.packet(route=route, wire_provider=wire_provider, render=renderer(provider))
                ready = self.preflight(plan=plan, packet=packet)
                self.assertEqual(ready.status, "ready")
                wrong_packet = replace(packet, render=renderer(incorrect))
                held = self.preflight(plan=plan, packet=wrong_packet)
                self.assertEqual((held.status, held.reasons), ("hold", ("projection",)))
                with self.assertRaises(CodeSenseiError) as refused:
                    finalize_context(self.subject, self.inventory, ready, packet=wrong_packet,
                                     sources=self.sources, sanitizer=self.sanitizer)
                self.assertEqual(refused.exception.code, "context_projection_mismatch")

    def test_configured_provider_controls_wire_for_custom_id_named_like_another_provider(self):
        route = resolve_stage_route({
            "schema": STAGE_CONFIG_SCHEMA_V2,
            "default_route": {
                "route_id": "openai", "provider": "gemini", "model": "fixture-model",
                "route_mode": "live_provider", "profile_id": "synthetic-profile",
                "qualified": True, "max_output_tokens": 128,
            },
        }, PLANNER)
        self.assertEqual((route["route_id"], route["provider"]), ("openai", "gemini"))
        plan = self.mandatory_only()

        def project(_store, _stage, _attempt, *, packet, sanitizer, repair_priority_paths):
            preview = self.preflight(packet=packet, plan=plan, sanitizer=sanitizer)
            self.assertEqual(preview.status, "ready")
            return finalize_context(self.subject, self.inventory, preview, packet=packet,
                                    sources=self.sources, sanitizer=sanitizer)

        selection = Mock()
        selection.project.side_effect = project
        envelope, wire_digest = _selected_stage_input(
            selection, None, PLANNER, 0, route=route, runtime={"prompt_text": FRAME},
            builder=partial(build_planner_input, prepared_task=self.prepared, qualified_skills=[], input_version=2),
            source_field="source_snippets", source_snippets=[], sanitizer=self.sanitizer,
        )
        packet = selection.project.call_args.kwargs["packet"]
        self.assertEqual((packet.route, packet.wire_provider), ("openai", "gemini"))
        wire = packet.render(envelope)
        self.assertEqual(wire_digest, sha256(wire).hexdigest())
        body = json.loads(wire)
        self.assertEqual(set(body), {"contents", "generationConfig"})
        self.assertEqual(body["generationConfig"]["maxOutputTokens"], 128)

        wrong_packet = replace(packet, render=lambda value: _render_context_wire(
            PLANNER, route | {"provider": "openai"}, value, FRAME,
        ))
        held = self.preflight(packet=wrong_packet, plan=plan)
        self.assertEqual((held.status, held.reasons), ("hold", ("projection",)))

    def test_custom_route_requires_a_wire_provider_for_plain_and_http_renderings(self):
        plain = self.packet().render

        def gemini(envelope):
            return _encode(_request("gemini", "fixture-model", plain(envelope).decode(), {},
                                    output_limit=None, effort=None, upstream=None))

        for provider, render in (("offline", plain), ("gemini", gemini)):
            with self.subTest(provider=provider):
                plan = self.mandatory_only()
                packet = self.packet(route="custom-stage-route", wire_provider=provider, render=render)
                ready = self.preflight(plan=plan, packet=packet)
                self.assertEqual(ready.status, "ready")
                options = {"sources": self.sources, "sanitizer": self.sanitizer}
                final = finalize_context(self.subject, self.inventory, ready, packet=packet, **options)
                self.assertEqual(len(final.wire), ready.sizing.input_bytes)

                ambiguous = replace(packet, wire_provider=None)
                with self.assertRaises(CodeSenseiError) as preview_error:
                    self.preflight(plan=plan, packet=ambiguous)
                with self.assertRaises(CodeSenseiError) as final_error:
                    finalize_context(self.subject, self.inventory, ready, packet=ambiguous, **options)
                for error in (preview_error.exception, final_error.exception):
                    self.assertEqual((error.code, error.effect_outcome), ("context_packet_invalid", "not_sent"))

    def test_finalization_pins_the_provider_even_for_identical_plain_wire(self):
        packet = self.packet(route="custom-stage-route", wire_provider="offline")
        changed = replace(packet, wire_provider="codex")
        plan = self.mandatory_only()
        ready = self.preflight(plan=plan, packet=packet)
        other = self.preflight(plan=plan, packet=changed)
        self.assertEqual((ready.status, other.status, ready.wire_digest), ("ready", "ready", other.wire_digest))
        options = {"sources": self.sources, "sanitizer": self.sanitizer}
        final = finalize_context(self.subject, self.inventory, ready, packet=packet, **options)
        self.assertEqual(final.wire, finalize_context(self.subject, self.inventory, other, packet=changed, **options).wire)
        with self.assertRaises(CodeSenseiError) as refused:
            finalize_context(self.subject, self.inventory, ready, packet=changed, **options)
        self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                         ("context_preview_not_final", "not_sent"))

        inferred = self.packet()
        inferred_preview = self.preflight(plan=plan, packet=inferred)
        explicit = finalize_context(self.subject, self.inventory, inferred_preview,
                                    packet=replace(inferred, wire_provider="offline"), **options)
        self.assertEqual(explicit.wire, final.wire)

    def test_api_render_counts_schema_multibyte_escaping_and_redaction_expansion(self):
        self.inventory, self.sources = native(CONTENT | {CALLER: SPECIAL})
        cli_packet = self.packet()
        schema = {"type": "object", "properties": {"label": {"type": "string", "description": "café"}}}

        def render(envelope):
            prompt = cli_packet.render(envelope).decode()
            return _encode(_request("openai", "fixture-model", prompt, schema,
                                    output_limit=100, effort=None, upstream=None))

        api = replace(cli_packet, route="offline-api-fixture", wire_provider="openai", render=render)
        preview = self.preflight(packet=api, plan=self.mandatory_only())
        self.assertEqual(preview.status, "ready")
        self.assertGreater(preview.sizing.input_bytes, preview.sizing.envelope_bytes)
        self.assertEqual(preview.sizing.source_bytes, len(SPECIAL.encode()))
        self.assertEqual(self.sanitizer.report()["redaction_count"], 0)
        exact = preview.sizing.input_bytes
        held = self.preflight(packet=replace(api, budget=StageInputBudget(exact - 1)),
                              plan=self.mandatory_only())
        self.assertEqual(held.failure_bytes, (exact, exact - 1))
        changed_session = self.sanitizer.preview_copy()
        changed_session.sanitize_text("password='earlier-demo'", path_label="prior-stage")
        prior = changed_session.report()
        with self.assertRaisesRegex(CodeSenseiError, "Final stage bytes differ"):
            finalize_context(self.subject, self.inventory, preview, packet=api, sources=self.sources,
                             sanitizer=changed_session)
        self.assertEqual(changed_session.report(), prior)
        rebuilt = finalize_context(self.subject, self.inventory, preview, packet=api, sources=self.sources,
                                   sanitizer=self.sanitizer)
        self.assertEqual(len(rebuilt.wire), exact)
        self.assertIn("source_coverage", rebuilt.envelope["payload"])
        coverage = rebuilt.envelope["payload"]["source_coverage"]
        self.assertGreater(coverage["source_bytes"], len(SPECIAL.encode()))
        self.assertNotIn(b"'demo'", rebuilt.wire)
        self.assertIn(b"<<CS_SECRET_1>>", rebuilt.wire)
        self.assertEqual(self.sanitizer.report()["redaction_count"], 1)

    def test_optional_whole_files_can_be_omitted_without_hiding_required_files(self):
        self.inventory, self.sources = native(CONTENT | {TEST: "café\\\n" * 400})
        plan = self.plan()
        mandatory = self.preflight(plan=replace(plan, optional_paths=()))
        one_more = self.preflight(plan=replace(plan, optional_paths=(TARGET,)))
        cap = one_more.sizing.input_bytes
        self.assertGreater(cap, mandatory.sizing.input_bytes)
        result = self.preflight(packet=self.packet(route_limit=cap), plan=plan)
        self.assertEqual(result.status, "ready")
        self.assertEqual(result.selected, (CALLER, TARGET))
        self.assertIn((TEST, "wire_capacity"), result.omitted)
        self.assertIn((DISTRACTOR, "no_relevance"), result.omitted)
        selected = [row for row in result.manifest.to_document()["evidence"] if row["disposition"] == "selected"]
        self.assertEqual({row["path"]: row["sha256"] for row in selected},
                         {path: self.inventory.files[path].sha256 for path in (CALLER, TARGET)})

    def test_only_projections_spend_the_optional_probe_limit(self):
        self.inventory, self.sources = native(CONTENT | {TEST: "a" * 500})
        self.subject = request(stage=PLANNER, budget={
            "max_source_bytes": len(CONTENT[CALLER].encode()) + len(CONTENT[TARGET].encode()),
            "max_input_bytes": 8192, "max_evidence_items": 6,
        })
        plan = replace(self.plan(), optional_paths=(TEST, TARGET))
        with patch("code_sensei.context_preflight._MAX_PROBES", 1):
            result = self.preflight(plan=plan)
            self.assertIn((TEST, "source_capacity"), result.omitted)
            self.assertEqual(result.selected, (CALLER, TARGET))
            self.subject = request(stage=PLANNER)
            projected = self.preflight(plan=replace(self.plan(), optional_paths=(TEST, TARGET)))
            self.assertIn((TARGET, "probe_limit"), projected.omitted)

    def test_whole_file_pages_preserve_multibyte_source_identity(self):
        content = "safe caption café\n" * 15_000
        self.inventory, self.sources = native(CONTENT | {CALLER: content})
        self.subject = request(stage=PLANNER, budget={
            "max_source_bytes": 550_000, "max_input_bytes": 600_000, "max_evidence_items": 6,
        })
        packet = self.packet(route_limit=600_000)
        ready = self.preflight(packet=packet, plan=self.mandatory_only())
        self.assertEqual(ready.status, "ready")
        final = finalize_context(self.subject, self.inventory, ready, packet=packet, sources=self.sources,
                                 sanitizer=self.sanitizer)
        pieces = final.envelope["payload"]["source_snippets"]
        self.assertGreater(len(pieces), 1)
        self.assertEqual("".join(piece["content"] for piece in pieces), content)
        self.assertEqual(final.envelope["payload"]["source_coverage"]["entries"][0]["source_sha256"],
                         self.inventory.files[CALLER].sha256)

    def test_whole_file_projection_rejects_a_resealed_truncated_tail(self):
        content = SPECIAL + "safe caption café\n" * 15_000
        self.inventory, self.sources = native(CONTENT | {CALLER: content})
        self.subject = request(stage=PLANNER, budget={
            "max_source_bytes": 550_000, "max_input_bytes": 600_000, "max_evidence_items": 6,
        })
        packet = self.packet(route_limit=600_000)
        plan = self.mandatory_only()
        ready = self.preflight(packet=packet, plan=plan)
        self.assertEqual(ready.status, "ready")

        def drop_tail(rows, targets, session, budget):
            envelope = self.native_project(rows, targets, session, budget)
            payload = envelope["payload"]
            parts = payload["source_snippets"]
            self.assertGreater(len(parts), 1)
            shortened = "".join(page["content"] for page in parts[:-1])
            self.assertIn("<<CS_SECRET_1>>", shortened)
            payload["source_snippets"], payload["source_coverage"] = project_source_batches([
                {**rows[0], "content": shortened},
            ], stage=PLANNER, max_input_bytes=budget.max_input_bytes, compact_coverage=budget.compact_coverage)
            envelope["request_digest"] = stage_projection_digest({
                key: value for key, value in envelope.items() if key != "request_digest"
            })
            return envelope

        truncated = replace(packet, project=drop_tail)
        held = self.preflight(packet=truncated, plan=plan)
        self.assertEqual((held.status, held.reasons, held.wire_digest), ("hold", ("projection",), None))

        # A retained preview with the same shortened wire also fails revalidation.
        rows = [row for row in self.sources if row["path"] == CALLER]
        envelope = drop_tail(rows, (), self.sanitizer.preview_copy(), packet.budget)
        wire = packet.render(envelope)
        stale = replace(ready, wire_digest=sha256(wire).hexdigest(), sizing=replace(
            ready.sizing, input_bytes=len(wire), envelope_bytes=len(stage_wire_bytes(envelope)),
        ))
        with self.assertRaisesRegex(CodeSenseiError, "whole-file coverage"):
            finalize_context(self.subject, self.inventory, stale, packet=truncated, sources=self.sources,
                             sanitizer=self.sanitizer)
        self.assertEqual(self.sanitizer.report()["redaction_count"], 0)

    def test_optional_privacy_rejection_keeps_verified_sources_and_continues(self):
        blocked = "https://user:fixture@'"
        self.inventory, self.sources = native(CONTENT | {TEST: blocked})
        plan = replace(self.plan(), optional_paths=(TEST, TARGET))
        before = self.sanitizer.report()
        preview = self.preflight(plan=plan)
        self.assertEqual((preview.status, preview.reasons, preview.selected), ("ready", (), (CALLER, TARGET)))
        self.assertIn((TEST, "sanitization"), preview.omitted)
        self.assertEqual(self.sanitizer.report(), before)
        packet = self.packet()
        final = finalize_context(self.subject, self.inventory, preview, packet=packet, sources=self.sources,
                                 sanitizer=self.sanitizer)
        self.assertNotIn(blocked.encode(), final.wire)
        required = self.preflight(plan=self.mandatory_only(), obligations=(Obligation(RULE, (TEST,)),))
        self.assertEqual((required.status, required.reasons, required.wire_digest), ("hold", ("sanitization",), None))

    def test_optional_probe_keeps_stage_wide_failures_fail_closed(self):
        plan = replace(self.plan(), optional_paths=(TEST, TARGET))
        for code, reason in (("sanitization_unavailable", "sanitization"),
                             ("sanitization_restricted", "sanitization"),
                             ("context_projection_mismatch", "projection")):
            def project(rows, targets, session, budget, *, refusal=code):
                if any(row["path"] == TEST for row in rows):
                    raise CodeSenseiError(refusal, "Synthetic stage-wide failure")
                return self.native_project(rows, targets, session, budget)

            with self.subTest(code=code):
                native = Mock(side_effect=project)
                preview = self.preflight(plan=plan, packet=self.packet(project=native))
                self.assertEqual((preview.status, preview.reasons, preview.wire_digest), ("hold", (reason,), None))
                self.assertEqual(native.call_count, 2)

    def test_compact_coverage_is_lossless_for_masked_and_paged_source(self):
        from code_sensei.context_preflight import _verify_pages
        from code_sensei.staged_evidence import COMPACT_SOURCE_COVERAGE

        content = CONTENT | {CALLER: SPECIAL, TARGET: "safe caption café\\n" * 15_000}
        self.inventory, self.sources = native(content)
        self.subject = request(stage=PLANNER, budget={
            "max_source_bytes": 550_000, "max_input_bytes": 600_000, "max_evidence_items": 6,
        })
        plan = replace(self.plan(), optional_paths=(TARGET,))
        packet = self.packet(route_limit=600_000)
        compact = replace(packet, budget=replace(packet.budget, compact_coverage=True))
        finals = []
        for candidate in (packet, compact):
            session = self.sanitizer.preview_copy()
            ready = self.preflight(packet=candidate, plan=plan)
            self.assertEqual(ready.status, "ready")
            final = finalize_context(self.subject, self.inventory, ready, packet=candidate,
                                     sources=self.sources, sanitizer=session)
            self.assertEqual(len(final.wire), ready.sizing.input_bytes)
            finals.append(final)
        original, smaller = [final.envelope["payload"] for final in finals]
        self.assertEqual(original["source_snippets"], smaller["source_snippets"])
        self.assertGreater(len(smaller["source_snippets"]), 2)
        self.assertLess(len(finals[1].wire), len(finals[0].wire))
        original_coverage, compressed = original["source_coverage"], smaller["source_coverage"]
        self.assertEqual(compressed["encoding"], COMPACT_SOURCE_COVERAGE)
        self.assertEqual(compressed["entries"][0], original_coverage["entries"][0])
        inherited = compressed["entries"][1]
        self.assertNotIn("projected_sha256", inherited)
        self.assertEqual(inherited | {"projected_sha256": inherited["source_sha256"]},
                         original_coverage["entries"][1])
        self.assertEqual(compressed["batches"], original_coverage["batches"])

        from copy import deepcopy
        from code_sensei.validation import digest

        rows = sorted((row for row in self.sources if row["path"] in (CALLER, TARGET)), key=lambda row: row["path"])
        for mutation in ("drop_changed_hash", "drop_marker", "unknown_marker"):
            with self.subTest(mutation=mutation):
                forged = deepcopy(finals[1].envelope)
                coverage = forged["payload"]["source_coverage"]
                if mutation == "drop_changed_hash":
                    del coverage["entries"][0]["projected_sha256"]
                elif mutation == "drop_marker":
                    del coverage["encoding"]
                else:
                    coverage["encoding"] = "unknown/1"
                coverage["digest"] = digest(coverage)
                forged["request_digest"] = stage_projection_digest({
                    key: value for key, value in forged.items() if key != "request_digest"
                })
                with self.assertRaisesRegex(CodeSenseiError, "whole-file coverage"):
                    _verify_pages(forged, rows, self.subject.to_document(), advisory=False)

    def test_inaccessible_missing_ambiguous_and_contradictory_have_distinct_actions(self):
        project = Mock(side_effect=AssertionError("projection should have held"))
        packet = self.packet(project=project)
        for obligation, reason, action in (
            (Obligation(RULE, (FORBIDDEN,)), "scope_denied", "review_original_read_scope"),
            (Obligation(RULE, (POLICY,), "missing"), "missing", "supply_required_evidence"),
            (Obligation(RULE, (POLICY,), "ambiguous"), "ambiguous", "disambiguate_required_evidence"),
            (Obligation(RULE, (POLICY,), "contradiction"), "contradiction", "reconcile_conflicting_requirements"),
        ):
            with self.subTest(reason=reason):
                result = self.preflight(packet=packet, obligations=(obligation,))
                self.assertEqual((result.status, result.reasons), ("hold", (reason,)))
                self.assertEqual(result.redacted()["remediation"], [action])
                self.assertNotIn(FORBIDDEN, repr(result.redacted()))
        project.assert_not_called()

    def test_per_file_capacity_stale_and_verified_governing_evidence(self):
        pin = self.inventory.files[CALLER]
        result = self.preflight(packet=self.packet(max_file_bytes=pin.bytes - 1))
        self.assertEqual((result.reasons, result.failure_bytes), (("capacity",), (pin.bytes, pin.bytes - 1)))
        changed = [dict(row, content="altered") if row["path"] == CALLER else row for row in self.sources]
        self.assertEqual(self.preflight(sources=changed).reasons, ("stale",))
        ready = self.preflight(plan=self.mandatory_only(), obligations=(Obligation(RULE, (POLICY,)),))
        self.assertEqual(ready.selected, (POLICY, CALLER))
        self.assertEqual(ready.coverage[0].quality, "verified")
        self.assertEqual(len(ready.coverage[0].evidence_id), 64)
        rule = NativeReference(RULE, POLICY, self.inventory.files[POLICY].sha256)
        plan = self.plan(approved_rules=(rule,), signals=TaskSignals(
            "architecture", "Preserve caller authority.", (), required_rule_ids=(RULE,)))
        self.assertIn(POLICY, self.preflight(plan=plan, sources=self.sources).selected)

    def test_adding_a_smaller_optional_alternative_keeps_the_mandatory_evidence_id(self):
        self.assertLess(self.inventory.files[TARGET].bytes, self.inventory.files[CALLER].bytes)
        packet = self.packet()
        plan = self.mandatory_only()
        obligations = (Obligation(RULE, (CALLER, TARGET)),)
        mandatory = self.preflight(plan=plan, packet=packet, obligations=obligations)
        self.assertEqual((mandatory.status, mandatory.selected), ("ready", (CALLER,)))
        evidence_id = digest({"path": CALLER, "sha256": self.inventory.files[CALLER].sha256})
        self.assertEqual(mandatory.coverage[0].evidence_id, evidence_id)

        ready = self.preflight(plan=replace(plan, optional_paths=(TARGET,)), packet=packet, obligations=obligations)
        self.assertEqual((ready.status, ready.selected), ("ready", (CALLER, TARGET)))
        self.assertEqual(ready.coverage, mandatory.coverage)
        final = finalize_context(self.subject, self.inventory, ready, packet=packet, sources=self.sources,
                                 sanitizer=self.sanitizer)
        pieces = final.envelope["payload"]["source_snippets"]
        self.assertEqual({row["path"] for row in pieces}, {CALLER, TARGET})
        self.assertEqual(ready.coverage[0].evidence_id, evidence_id)

    def test_shared_obligation_evidence_can_fit_when_individual_files_do_not(self):
        self.inventory, self.sources = native(CONTENT | {
            CALLER: "\n", TARGET: "first\n", TEST: "other\n", POLICY: "shared\n",
        })
        obligations = (Obligation(RULE, (TARGET, POLICY)), Obligation("b" * 64, (TEST, POLICY)))
        self.subject = request(stage=PLANNER, budget={
            "max_source_bytes": 11, "max_input_bytes": 4096, "max_evidence_items": 6,
        })
        packet = self.packet()
        plan = self.mandatory_only()
        ready = self.preflight(plan=plan, packet=packet, obligations=obligations)
        self.assertEqual((ready.status, ready.selected, ready.sizing.source_bytes),
                         ("ready", (POLICY, CALLER), 8))
        evidence_id = digest({"path": POLICY, "sha256": self.inventory.files[POLICY].sha256})
        self.assertEqual([(row.id, row.quality, row.evidence_id) for row in ready.coverage],
                         [(obligation.id, "verified", evidence_id) for obligation in obligations])
        self.assertEqual(ready, self.preflight(plan=plan, packet=packet, obligations=obligations[::-1]))
        final = finalize_context(self.subject, self.inventory, ready, packet=packet, sources=self.sources,
                                 sanitizer=self.sanitizer)
        self.assertEqual(len(final.wire), ready.sizing.input_bytes)

        self.subject = request(stage=PLANNER, budget={
            "max_source_bytes": 7, "max_input_bytes": 4096, "max_evidence_items": 6,
        })
        project = Mock(side_effect=AssertionError("projection should have held"))
        held = self.preflight(plan=self.mandatory_only(), packet=self.packet(project=project),
                              obligations=obligations)
        self.assertEqual((held.status, held.reasons), ("hold", ("capacity",)))
        project.assert_not_called()

    def test_alternate_cover_backtracks_under_source_limit(self):
        self.inventory, self.sources = native(CONTENT | {
            CALLER: "", TARGET: "cheap", TEST: "last!", POLICY: "complete",
        })
        self.subject = request(stage=PLANNER, budget={
            "max_source_bytes": 8, "max_input_bytes": 4096, "max_evidence_items": 6,
        })
        obligations = tuple(Obligation(str(index) * 64, paths) for index, paths in enumerate(
            [(TARGET, POLICY)] * 3 + [(TEST, POLICY)], 1,
        ))
        plan = self.mandatory_only()
        preview = self.preflight(plan=plan, obligations=obligations)
        self.assertEqual((preview.status, preview.selected, preview.sizing.source_bytes),
                         ("ready", (POLICY, CALLER), 8))
        self.assertEqual(preview, self.preflight(plan=plan, obligations=obligations[::-1], sources=self.sources[::-1]))
        self.assertEqual({row.evidence_id for row in preview.coverage}, {
            digest({"path": POLICY, "sha256": self.inventory.files[POLICY].sha256}),
        })

    def test_alternate_cover_fits_exact_rendered_wire(self):
        self.inventory, self.sources = native(CONTENT | {TARGET: "x", POLICY: "longer"})
        plan = self.mandatory_only()
        frame = self.packet()

        def render(envelope):
            wire = frame.render(envelope)
            if any(row["path"] == TARGET for row in envelope["payload"]["source_snippets"]):
                return wire + b" " * 2000
            return wire

        packet = replace(frame, render=render)
        baseline = self.preflight(plan=plan, packet=packet, obligations=(Obligation(RULE, (POLICY,)),))
        exact = baseline.sizing.input_bytes
        packet = replace(packet, budget=replace(packet.budget, max_input_bytes=exact))
        alternate = (Obligation(RULE, (TARGET, POLICY)),)
        preview = self.preflight(plan=plan, packet=packet, obligations=alternate)
        self.assertEqual((preview.status, preview.selected, preview.sizing.input_bytes),
                         ("ready", (POLICY, CALLER), exact))
        final = finalize_context(self.subject, self.inventory, preview, packet=packet, sources=self.sources,
                                 sanitizer=self.sanitizer)
        self.assertEqual(len(final.wire), exact)
        too_small = replace(packet, budget=replace(packet.budget, max_input_bytes=exact - 1))
        overflow = self.preflight(plan=plan, packet=too_small, obligations=alternate)
        self.assertEqual((overflow.status, overflow.reasons, overflow.failure_bytes),
                         ("hold", ("capacity",), (exact, exact - 1)))
        with patch("code_sensei.context_preflight._MAX_COVER_STATES", 1):
            limited = self.preflight(plan=plan, packet=packet, obligations=alternate)
        self.assertEqual((limited.status, limited.reasons, limited.failure_bytes, limited.wire_digest),
                         ("hold", ("coverage_search_exhausted",), None, None))

    def test_mandatory_cover_can_replace_a_screened_alternative(self):
        blocked = "https://user:fixture@'"
        self.inventory, self.sources = native(CONTENT | {TARGET: blocked, POLICY: "Verified caption requirements.\n"})
        obligations = (Obligation(RULE, (TARGET, POLICY)),)
        packet = self.packet()
        plan = replace(self.mandatory_only(), optional_paths=(TARGET,))
        before = self.sanitizer.report()
        preview = self.preflight(plan=plan, packet=packet, obligations=obligations)
        self.assertEqual((preview.status, preview.selected, preview.reasons), ("ready", (POLICY, CALLER), ()))
        self.assertIn((TARGET, "sanitization"), preview.omitted)
        self.assertEqual(preview.coverage[0].evidence_id,
                         digest({"path": POLICY, "sha256": self.inventory.files[POLICY].sha256}))
        self.assertEqual(self.sanitizer.report(), before)
        final = finalize_context(self.subject, self.inventory, preview, packet=packet, sources=self.sources,
                                 sanitizer=self.sanitizer)
        self.assertNotIn(blocked.encode(), final.wire)

        with patch("code_sensei.context_preflight._MAX_COVER_STATES", 1):
            limited = self.preflight(plan=plan, packet=packet, obligations=obligations)
        self.assertEqual((limited.reasons, limited.failure_bytes, limited.wire_digest),
                         (("coverage_search_exhausted", "sanitization"), None, None))

    def test_mandatory_privacy_failure_holds_when_fixed_or_without_clean_cover(self):
        blocked = "https://user:fixture@'"
        obligations = (Obligation(RULE, (TARGET, POLICY)),)
        for refused in ((CALLER,), (TEST,), (TARGET, POLICY)):
            with self.subTest(refused=refused):
                self.inventory, self.sources = native(CONTENT | dict.fromkeys(refused, blocked))
                project = Mock(side_effect=self.native_project)
                packet = self.packet(project=project)
                # The singleton is mandatory just like the request's fixed read.
                must_cover = obligations + (Obligation("b" * 64, (TEST,)),)
                preview = self.preflight(plan=self.mandatory_only(), packet=packet, obligations=must_cover)
                self.assertEqual((preview.status, preview.reasons, preview.failure_bytes, preview.wire_digest),
                                 ("hold", ("sanitization",), None, None))
                seen = [{row["path"] for row in call.args[0]} for call in project.call_args_list]
                fixed = {CALLER, TEST}
                self.assertEqual(seen, [fixed | {POLICY}, fixed, fixed | {TARGET}]
                                 if refused == (TARGET, POLICY) else [fixed | {TARGET}, fixed])

    def test_provisional_or_mismatching_final_wire_never_becomes_dispatchable(self):
        provisional = self.packet(provisional=True)
        result = self.preflight(packet=provisional)
        self.assertEqual(result.status, "provisional")
        with self.assertRaises(CodeSenseiError) as error:
            finalize_context(self.subject, self.inventory, result, packet=provisional, sources=self.sources,
                             sanitizer=self.sanitizer)
        self.assertEqual(error.exception.code, "context_preview_not_final")
        ready = self.preflight()
        original = self.packet()
        changed = replace(original, render=lambda envelope: original.render(envelope) + b" ")
        before = self.sanitizer.report()
        with self.assertRaises(CodeSenseiError) as error:
            finalize_context(self.subject, self.inventory, ready, packet=changed, sources=self.sources,
                             sanitizer=self.sanitizer)
        self.assertEqual(error.exception.code, "context_projection_mismatch")
        self.assertEqual(error.exception.effect_outcome, "not_sent")
        self.assertEqual(self.sanitizer.report(), before)

    def test_missing_or_truncated_native_coverage_and_unverified_no_change(self):
        def malformed(rows, targets, session, budget):
            envelope = self.native_project(rows, targets, session, budget)
            envelope["payload"]["source_snippets"].pop()
            envelope["request_digest"] = stage_projection_digest(
                {key: value for key, value in envelope.items() if key != "request_digest"})
            return envelope

        held = self.preflight(packet=self.packet(project=malformed))
        self.assertEqual((held.status, held.reasons), ("hold", ("projection",)))
        evidence = ExistingFix(self.subject.to_document()["digest"], self.inventory.commit, self.inventory.tree, RULE)
        self.assertEqual(self.preflight(fix=evidence, verify_fix=lambda _fix: False).status, "ready")
        self.assertEqual(self.preflight(fix=replace(evidence, tree="a" * 40), verify_fix=lambda _fix: True).status,
                         "ready")
        verified = self.preflight(fix=evidence, verify_fix=lambda fix: fix == evidence)
        self.assertEqual((verified.status, verified.wire_digest), ("no_change", None))
        denied = self.preflight(fix=evidence, verify_fix=lambda _fix: True,
                                obligations=(Obligation(RULE, (FORBIDDEN,)),))
        self.assertEqual(denied.status, "hold")

    def assert_component_create_capacity(self):
        temp = self.enterContext(tempfile.TemporaryDirectory(prefix="code-component-installed-"))
        fixture = ComponentFixture()
        fixture.prepare(Path(temp).resolve())
        created = "src/new.ts"
        (fixture.repo / ENTRY).write_bytes(b"dirty working tree canary")

        def measure(rows):
            self.assertEqual({row["path"]: row["content"] for row in rows}, SOURCES)
            return 4096

        raw = b'["src/fixture-only.ts"]'
        _, pin = component_receipt(fixture.payload)
        matching_pin = replace(pin, payload_sha256=sha256(raw).hexdigest())
        unused_measure = Mock()
        with patch("code_sensei.context_components._sources") as read:
            invalid = fixture.preview(raw=raw, pin=matching_pin, required=True, measure_wire=unused_measure)
        self.assertEqual(invalid.redacted(), {
            "status": "hold", "reason": "invalid", "files": 0, "omissions": 0, "selected": 0,
            "source_bytes": 0, "wire_bytes": None, "effect_outcome": "not_sent",
        })
        read.assert_not_called()
        unused_measure.assert_not_called()

        for limit in (2, 3):
            request = ContextRequest.seal({
                **fixture.subject,
                "budget": {**fixture.subject["budget"], "max_evidence_items": limit},
                "write_scopes": [ENTRY, created],
                "edit_targets": [*fixture.subject["edit_targets"], {"path": created, "operation": "create"}],
            })
            native = replace(fixture.native, request_digest=request.to_document()["digest"],
                             new_targets=(created,))
            payload = {**fixture.payload, "request": native.request_digest}
            with self.subTest(component_items=limit):
                result = fixture.preview(payload, request=request, native=native, measure_wire=measure)
                expected = ("hold", "capacity") if limit == 2 else ("agreement", "verified_preview")
                self.assertEqual((result.status, result.reason), expected)
                if limit == 3:
                    self.assertEqual((result.files, result.selected, result.omissions), (2, 2, 0))
                    self.assertEqual(result.wire_bytes, 4096)
                    oversized = fixture.preview(payload, request=request, native=native,
                                              measure_wire=lambda rows: measure(rows) + 1)
                    self.assertEqual((oversized.status, oversized.reason, oversized.wire_bytes),
                                     ("hold", "capacity", 4097))
                with patch("code_sensei.context_components.read_exact_pinned_sources") as read:
                    for targets in ((), (LIBRARY,), (created, created)):
                        wrong = fixture.preview(payload, request=request, native=replace(native, new_targets=targets))
                        self.assertEqual((wrong.status, wrong.reason), ("hold", "native_plan_hold"))
                    outside = {**payload, "files": [payload["files"][0], {
                        **payload["files"][1], "path": "outside/hidden.ts",
                    }]}
                    self.assertEqual(fixture.preview(outside, request=request, native=native).reason, "scope_denied")
                    read.assert_not_called()

    def test_concrete_coder_create_markers_and_legacy_full_scope(self):
        self.subject = request(stage="Coder", write_scopes=[CALLER, NEW_FILE],
                               edit_targets=[{"path": CALLER, "operation": "modify"},
                                             {"path": NEW_FILE, "operation": "create"}])

        def coder(rows, markers, session, budget):
            return build_coder_input(prepared_task=self.prepared, implementation_plan=self.plan_artifact,
                                     selected_step_ids=["step-1"], read_context=rows,
                                     writable_outputs=[CALLER, *markers], qualified_skills=[], attempt_id="one",
                                     input_version=2, sanitizer=session, _packet_budget=budget)

        formatter = lambda envelope: _format_stage_prompt("Coder", envelope, system_instruction=FRAME).encode()
        packet = StagePacket("offline/local-fixture", StageInputBudget(8192), coder, formatter)
        ready = self.preflight(packet=packet)
        self.assertEqual(ready.status, "ready")
        self.assertEqual(ready.new_targets, (NEW_FILE,))
        final = finalize_context(self.subject, self.inventory, ready, packet=packet, sources=self.sources,
                                 sanitizer=self.sanitizer)
        self.assertEqual(final.envelope["payload"]["writable_outputs"], [CALLER, NEW_FILE])
        self.assertNotIn(NEW_FILE, ready.selected)
        self.assert_component_create_capacity()

        self.subject = request(selected=False, stage=PLANNER)
        full = self.preflight()
        self.assertEqual(full.status, "ready")
        expected_paths = sorted(CONTENT.keys() - {FORBIDDEN})
        self.assertEqual(full.selected, tuple(expected_paths))
        packet = self.packet()
        manual = self.native_project(sorted((row for row in self.sources if row["path"] in expected_paths),
                                            key=lambda row: row["path"]), (), self.sanitizer.preview_copy(),
                                     packet.budget)
        finalized = finalize_context(self.subject, self.inventory, full, packet=packet, sources=self.sources,
                                     sanitizer=self.sanitizer)
        self.assertEqual(finalized.wire, packet.render(manual))
