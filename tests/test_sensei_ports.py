"""Tests for passive ProviderAdapter and ExecutionBackend port evaluation (#79)."""
from __future__ import annotations

import json
import unittest

from code_sensei.errors import CodeSenseiError
from code_sensei.local_provider_contract import ProviderLimits
from code_sensei.sensei_ports import (
    ConfiguredLocalProviderAdapter,
    EVALUATION_CASES,
    PORT_EVALUATION_SCHEMA,
    PortConsumerFixture,
    evaluate_ports,
)


def _descriptor(path: str, sha: str = "a") -> dict:
    return {"path": path, "version": "synthetic-1", "sha256": sha * 64}


def _wire(*events: dict) -> bytes:
    return b"".join((json.dumps(event) + "\n").encode("utf-8") for event in events)


def _consumer_fixture(provider: str) -> PortConsumerFixture:
    proposal = {"bundle_digest": "c" * 64, "changes": {"new.txt": "hello\n"}}
    backend = "anthropic" if provider == "claude-code" else None
    if provider == "claude-code":
        inner = {
            "format": "claude-local/1",
            "provider_id": provider,
            "backend": "anthropic",
            "executable": _descriptor("/synthetic/claude"),
            "model": "synthetic-model",
            "expected_reported_model": "synthetic-model",
            "effort": "high",
            "context": "include",
            "backend_config": {
                "transport": "native",
                "endpoint": "https://api.anthropic.com",
                "auth_mode": "existing-account",
            },
            "runtime_closure": {"kind": "native"},
        }
    else:
        inner = {
            "format": "codex-local/1",
            "executable": _descriptor("/synthetic/codex"),
            "model": "synthetic-model",
            "effort": "high",
            "context": "include",
            "runtime_closure": {"kind": "native"},
        }
    configuration = {
        "format": "configured-provider-profile/4",
        "provider": provider,
        "native_roots": {},
        "adapter_configuration": inner,
        "limits": ProviderLimits().to_dict(),
    }
    binding = {
        "provider": provider,
        "backend": backend,
        "run_id": "11111111-1111-4111-8111-111111111111",
        "attempt_id": "22222222-2222-4222-8222-222222222222",
        "bundle_digest": "c" * 64,
        "requested_model": "synthetic-model",
        "requested_effort": "high",
        "context_policy": "include",
        "writable_outputs": {"new.txt": None},
        "workspace": "/synthetic/task/work",
        "control_root": "/synthetic/task/control",
        "prompt_file": "/synthetic/task/control/prompt.txt",
        "result_file": "/synthetic/task/control/result.json",
        "remaining_budget": ProviderLimits().to_dict(),
    }
    if provider == "codex":
        supported_stream = (
            (
                "stdout",
                _wire(
                    {"type": "thread.started", "thread_id": "synthetic-session"},
                    {"type": "turn.completed"},
                ),
            ),
            ("result", json.dumps(proposal).encode("utf-8")),
        )
        interrupted_stream = (
            ("stdout", _wire({"type": "thread.started", "thread_id": "synthetic-session"})),
        )
    else:
        common = {"session_id": binding["attempt_id"], "parent_tool_use_id": None}
        supported_stream = (
            (
                "stdout",
                _wire(
                    common | {"type": "system", "subtype": "init", "model": "synthetic-model", "tools": []},
                    common
                    | {
                        "type": "result",
                        "subtype": "success",
                        "is_error": False,
                        "permission_denials": [],
                        "total_cost_usd": 0.25,
                        "structured_output": proposal,
                    },
                ),
            ),
        )
        interrupted_stream = (
            (
                "stdout",
                _wire(common | {"type": "system", "subtype": "init", "model": "synthetic-model", "tools": []}),
            ),
        )
    return PortConsumerFixture(
        provider_id=provider,
        configuration=configuration,
        binding=binding,
        supported_stream=supported_stream,
        interrupted_stream=interrupted_stream,
    )


class SenseiPortsEvaluationTests(unittest.TestCase):
    def test_requires_at_least_two_distinct_consumers(self):
        one = _consumer_fixture("codex")
        with self.assertRaises(CodeSenseiError) as ctx:
            evaluate_ports([one])
        self.assertEqual(ctx.exception.code, "port_eval_consumers_insufficient")
        with self.assertRaises(CodeSenseiError) as ctx:
            evaluate_ports([one, one])
        self.assertEqual(ctx.exception.code, "port_eval_consumers_insufficient")

    def test_evaluates_codex_and_claude_code_and_records_honest_deferral(self):
        report = evaluate_ports([_consumer_fixture("codex"), _consumer_fixture("claude-code")])
        self.assertEqual(report["schema"], PORT_EVALUATION_SCHEMA)
        self.assertEqual(report["consumers"], ["codex", "claude-code"])
        self.assertEqual(report["cases"], list(EVALUATION_CASES))
        self.assertEqual(len(report["outcomes"]), 8)

        # Admission, evidence, and recovery match across supported/unsupported/conflicting/interrupted.
        for case in ("supported", "unsupported", "conflicting", "interrupted"):
            dims = report["case_equivalence"][case]["dimensions"]
            self.assertTrue(dims["admission"], case)
            self.assertTrue(dims["evidence"], case)
            self.assertTrue(dims["recovery"], case)

        # Usage shape genuinely differs between codex and claude-code decoders, so
        # shared helper extraction is explicitly deferred instead of fabricated.
        self.assertFalse(report["case_equivalence"]["supported"]["dimensions"]["usage"])
        self.assertEqual(report["provider_adapter_decision"], "deferred")
        self.assertIs(report["provider_adapter_shared_helper_authorized"], False)
        self.assertEqual(report["execution_backend_decision"], "deferred")
        self.assertIs(report["execution_backend_shared_helper_authorized"], False)
        self.assertIn("supported:usage_diverged", report["deferral_reasons"])
        self.assertIn("execution_backend:remote_cancellation_unknown", report["deferral_reasons"])
        self.assertIn("execution_backend:native_retry_count_unknown", report["deferral_reasons"])

        # Product retains all ownership and global invariants hold.
        self.assertEqual(
            report["ownership_retained_by_product"],
            [
                "credentials",
                "provider_selection",
                "submission_claims",
                "leases",
                "retries",
                "supervision",
                "acceptance_policy",
            ],
        )
        self.assertIs(report["legacy_production_shim"], False)
        self.assertIs(report["shared_mutable_state"], False)
        self.assertIs(report["delivery_authorized"], False)
        self.assertIsNone(report["publication"])
        self.assertEqual(report["fabricated_passes"], 0)
        self.assertRegex(report["report_sha256"], r"^[0-9a-f]{64}$")

        # Deterministic across repeated evaluations.
        repeat = evaluate_ports([_consumer_fixture("codex"), _consumer_fixture("claude-code")])
        self.assertEqual(report["report_sha256"], repeat["report_sha256"])

    def test_unsupported_conflicting_and_interrupted_outcomes_are_fail_closed(self):
        report = evaluate_ports([_consumer_fixture("codex"), _consumer_fixture("claude-code")])
        by_key = {(o["provider_id"], o["case"]): o for o in report["outcomes"]}
        for provider in ("codex", "claude-code"):
            sup = by_key[(provider, "supported")]
            self.assertEqual(sup["evidence"], "proposal_observed")
            self.assertEqual(sup["effect_outcome"], "confirmed")
            self.assertIs(sup["automatic_retry_allowed"], False)

            unsup = by_key[(provider, "unsupported")]
            self.assertEqual(unsup["error_code"], "local_provider_guarantee_unsupported")
            self.assertEqual(unsup["effect_outcome"], "not_sent")
            self.assertIs(unsup["automatic_retry_allowed"], False)

            conflict = by_key[(provider, "conflicting")]
            self.assertEqual(conflict["error_code"], "local_provider_finish_conflict")
            self.assertEqual(conflict["effect_outcome"], "uncertain")
            self.assertEqual(conflict["recovery"], "hold_and_reconcile")
            self.assertIs(conflict["automatic_retry_allowed"], False)

            inter = by_key[(provider, "interrupted")]
            self.assertEqual(inter["evidence"], "missing")
            self.assertEqual(inter["recovery"], "hold_and_reconcile")
            self.assertEqual(inter["effect_outcome"], "uncertain")
            self.assertIs(inter["automatic_retry_allowed"], False)

    def test_passive_adapter_exposes_no_launch_or_mutation_methods(self):
        adapter = ConfiguredLocalProviderAdapter("codex")
        for forbidden in ("run", "launch", "retry", "acquire_lease", "discover_credentials", "accept"):
            self.assertFalse(hasattr(adapter, forbidden), forbidden)

    def test_build_invocation_requires_explicit_prompt_bytes(self):
        fixture = _consumer_fixture("codex")
        adapter = ConfiguredLocalProviderAdapter("codex")
        cfg = adapter.validate_configuration(fixture.configuration)
        with self.assertRaises(CodeSenseiError) as ctx:
            adapter.build_invocation(cfg, fixture.binding)
        self.assertEqual(ctx.exception.code, "port_eval_prepared_invalid")
        self.assertEqual(ctx.exception.effect_outcome, "not_sent")

    def test_classify_outcome_holds_on_protocol_errors_even_with_structured_result(self):
        from code_sensei.sensei_ports import PassiveLocalExecutionBackend

        fixture = _consumer_fixture("codex")
        adapter = ConfiguredLocalProviderAdapter("codex")
        cfg = adapter.validate_configuration(fixture.configuration)
        backend = PassiveLocalExecutionBackend("codex", adapter, cfg)
        classified = backend.classify_outcome(
            exit_code=0,
            observation={
                "terminal_status": "completed",
                "structured_result": {"bundle_digest": "c" * 64, "changes": {}},
                "protocol_errors": ["runtime_protocol_invalid"],
            },
        )
        self.assertEqual(classified["classification"], "held_incomplete")
        self.assertEqual(classified["effect_outcome"], "uncertain")
        self.assertEqual(classified["recovery"], "hold_and_reconcile")
        self.assertIs(classified["automatic_retry_allowed"], False)

    def test_provider_adapter_eligible_only_when_all_four_dimensions_match(self):
        codex = _consumer_fixture("codex")
        other = PortConsumerFixture(
            provider_id="codex-copy",
            configuration=codex.configuration,
            binding=codex.binding,
            supported_stream=codex.supported_stream,
            interrupted_stream=codex.interrupted_stream,
        )
        # Re-point provider_id cleanly using a valid codex configuration/binding pair
        # by evaluating the real codex adapter under two distinct consumer IDs via patch.
        from unittest.mock import patch
        from code_sensei import sensei_ports

        real_eval = sensei_ports._evaluate_consumer_case

        def matching_eval(fixture, case):
            result = real_eval(codex, case)
            return sensei_ports.PortCaseOutcome(
                provider_id=fixture.provider_id,
                case=result.case,
                admission=result.admission,
                evidence=result.evidence,
                usage_shape=result.usage_shape,
                recovery=result.recovery,
                error_code=result.error_code,
                effect_outcome=result.effect_outcome,
                automatic_retry_allowed=result.automatic_retry_allowed,
            )

        with patch.object(sensei_ports, "_evaluate_consumer_case", side_effect=matching_eval):
            with patch.object(
                sensei_ports,
                "ConfiguredLocalProviderAdapter",
                side_effect=lambda _pid: ConfiguredLocalProviderAdapter("codex"),
            ):
                report = evaluate_ports([codex, other])
        self.assertEqual(report["provider_adapter_decision"], "eligible_for_passive_helper")
        self.assertIs(report["provider_adapter_shared_helper_authorized"], True)
        self.assertEqual(report["execution_backend_decision"], "deferred")
        self.assertIs(report["delivery_authorized"], False)
        self.assertIsNone(report["publication"])
        self.assertEqual(report["fabricated_passes"], 0)


if __name__ == "__main__":
    unittest.main()
