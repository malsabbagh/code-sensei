"""Passive Sensei Core ``ProviderAdapter`` and ``ExecutionBackend`` port evaluation (#79).

Wraps existing passive configured-provider surfaces without duplicating runtime
logic, launching processes, reading credentials, selecting providers, mutating
State, claiming submissions, acquiring leases, retrying, supervising workers,
or making acceptance decisions.

Sharing a helper across consumers is authorized only when admission, evidence,
usage, and recovery outcomes are empirically equivalent. Otherwise this module
records an explicit ``deferred`` decision with reason codes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Mapping, Protocol

from .errors import CodeSenseiError
from .local_provider_adapters import (
    adapter_invocation,
    capabilities as adapter_capabilities,
    decoder as adapter_decoder,
    normalize_configuration,
)
from .local_provider_contract import ProviderDecoder, ProviderLimits
from .portable_candidate_v2 import canonical_sha256

PORT_EVALUATION_SCHEMA = "sensei.port-evaluation/2.0"
EVALUATION_CASES = ("supported", "unsupported", "conflicting", "interrupted")
EQUIVALENCE_DIMENSIONS = ("admission", "evidence", "usage", "recovery")


class ProviderAdapter(Protocol):
    """Passive adapter port aligned with ``ConfiguredProviderAdapter``.

    Owns no credentials, provider selection, claims, leases, retries,
    supervision, or acceptance policy.
    """

    provider_id: str

    def validate_configuration(self, value: dict[str, Any], *, runtime_observation: dict[str, Any] | None = None) -> dict[str, Any]: ...

    def capabilities(self, configuration: dict[str, Any]) -> dict[str, Any]: ...

    def build_invocation(self, configuration: dict[str, Any], prepared: Mapping[str, Any]) -> dict[str, Any]: ...

    def new_decoder(self, binding: Mapping[str, Any], limits: ProviderLimits) -> ProviderDecoder: ...


class ExecutionBackend(Protocol):
    """Passive execution-backend boundary descriptor; grants no dispatch authority."""

    backend_id: str

    def isolation_capabilities(self) -> dict[str, Any]: ...

    def classify_outcome(self, *, exit_code: int | None, observation: Mapping[str, Any]) -> dict[str, Any]: ...


class ConfiguredLocalProviderAdapter:
    """Thin passive adapter delegating to existing ``local_provider_adapters``."""

    def __init__(self, provider_id: str) -> None:
        self.provider_id = provider_id

    def validate_configuration(
        self,
        value: dict[str, Any],
        *,
        runtime_observation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del runtime_observation
        return normalize_configuration(self.provider_id, value)

    def capabilities(self, configuration: dict[str, Any]) -> dict[str, Any]:
        return adapter_capabilities(configuration)

    def build_invocation(self, configuration: dict[str, Any], prepared: Mapping[str, Any]) -> dict[str, Any]:
        if "prompt_bytes" not in prepared:
            raise CodeSenseiError(
                "port_eval_prepared_invalid",
                "prepared must explicitly supply prompt_bytes.",
                exit_code=3,
                effect_outcome="not_sent",
            )
        prompt = prepared["prompt_bytes"]
        return adapter_invocation(configuration, dict(prepared), prompt)

    def new_decoder(self, binding: Mapping[str, Any], limits: ProviderLimits) -> ProviderDecoder:
        configuration = binding["configuration"]
        return adapter_decoder(configuration, dict(binding), limits)


class PassiveLocalExecutionBackend:
    """Read-only descriptor of current local execution-backend boundaries.

    Does not launch processes, own leases/claims, or replace Code #30's
    backend isolation ownership.
    """

    def __init__(self, backend_id: str, adapter: ProviderAdapter, configuration: dict[str, Any]) -> None:
        self.backend_id = backend_id
        self._adapter = adapter
        self._configuration = configuration

    def isolation_capabilities(self) -> dict[str, Any]:
        caps = self._adapter.capabilities(self._configuration)
        return {
            "backend_id": self.backend_id,
            "production_dispatch": caps["production_dispatch"],
            "context_isolation": caps["context_isolation"],
            "tool_containment": caps["tool_containment"],
            "remote_cancellation": caps["remote_cancellation"],
            "native_retry_count": caps["native_retry_count"],
            "hard_cost_cap": caps["hard_cost_cap"],
            "hard_token_cap": caps["hard_token_cap"],
            "owns_credentials": False,
            "owns_provider_selection": False,
            "owns_claims_or_leases": False,
            "owns_retries_or_supervision": False,
            "owns_acceptance_policy": False,
        }

    def classify_outcome(self, *, exit_code: int | None, observation: Mapping[str, Any]) -> dict[str, Any]:
        terminal = observation.get("terminal_status")
        has_result = type(observation.get("structured_result")) is dict
        protocol_errors = observation.get("protocol_errors")
        no_errors = type(protocol_errors) is list and not protocol_errors
        if terminal == "completed" and exit_code == 0 and has_result and no_errors:
            return {
                "classification": "proposal_observed",
                "recovery": "await_independent_verification",
                "automatic_retry_allowed": False,
                "effect_outcome": "confirmed",
            }
        return {
            "classification": "held_incomplete",
            "recovery": "hold_and_reconcile",
            "automatic_retry_allowed": False,
            "effect_outcome": "uncertain",
        }


@dataclass(frozen=True, slots=True)
class PortConsumerFixture:
    """Offline fixture inputs for one passive consumer evaluation."""

    provider_id: str
    configuration: dict[str, Any]
    binding: dict[str, Any]
    supported_stream: tuple[tuple[str, bytes], ...]
    interrupted_stream: tuple[tuple[str, bytes], ...]


@dataclass(frozen=True, slots=True)
class PortCaseOutcome:
    """Normalized outcome for one (consumer, case) evaluation."""

    provider_id: str
    case: str
    admission: str
    evidence: str
    usage_shape: str
    recovery: str
    error_code: str | None
    effect_outcome: str
    automatic_retry_allowed: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _usage_shape(usage: Any) -> str:
    if type(usage) is not dict or not usage:
        return "empty"
    keys = ",".join(sorted(usage.keys()))
    return f"dict:{keys}"


def _evaluate_consumer_case(fixture: PortConsumerFixture, case: str) -> PortCaseOutcome:
    adapter = ConfiguredLocalProviderAdapter(fixture.provider_id)
    normalized = adapter.validate_configuration(fixture.configuration)
    limits = ProviderLimits.from_dict(normalized["limits"])
    backend = PassiveLocalExecutionBackend(fixture.provider_id, adapter, normalized)

    if case == "supported":
        invocation_input = dict(fixture.binding) | {"prompt_bytes": b"passive port evaluation prompt\n"}
        invocation = adapter.build_invocation(normalized, invocation_input)
        if type(invocation.get("argv")) is not list or not invocation["argv"]:
            raise CodeSenseiError("port_eval_invocation_invalid", "Adapter returned empty argv.")
        dec = adapter.new_decoder(fixture.binding | {"configuration": normalized}, limits)
        for stream, chunk in fixture.supported_stream:
            dec.feed(stream, chunk)
        obs = dec.finish(0)
        classified = backend.classify_outcome(exit_code=0, observation=obs)
        return PortCaseOutcome(
            provider_id=fixture.provider_id,
            case=case,
            admission="admitted",
            evidence="proposal_observed" if type(obs["structured_result"]) is dict else "missing",
            usage_shape=_usage_shape(obs["reported_usage"]),
            recovery=classified["recovery"],
            error_code=obs["protocol_errors"][0] if obs["protocol_errors"] else None,
            effect_outcome=classified["effect_outcome"],
            automatic_retry_allowed=classified["automatic_retry_allowed"],
        )

    if case == "unsupported":
        unsupported_binding = fixture.binding | {
            "prompt_bytes": b"passive port evaluation prompt\n",
            "required_guarantees": ["hard_cost_cap"],
        }
        try:
            adapter.build_invocation(normalized, unsupported_binding)
        except CodeSenseiError as exc:
            return PortCaseOutcome(
                provider_id=fixture.provider_id,
                case=case,
                admission=f"refused:{exc.code}",
                evidence="none",
                usage_shape="not_sent",
                recovery="none_not_sent",
                error_code=exc.code,
                effect_outcome=exc.effect_outcome,
                automatic_retry_allowed=False,
            )
        return PortCaseOutcome(
            provider_id=fixture.provider_id,
            case=case,
            admission="unexpectedly_admitted",
            evidence="unexpected",
            usage_shape="unknown",
            recovery="hold_and_reconcile",
            error_code=None,
            effect_outcome="uncertain",
            automatic_retry_allowed=False,
        )

    if case == "conflicting":
        dec = adapter.new_decoder(fixture.binding | {"configuration": normalized}, limits)
        for stream, chunk in fixture.supported_stream:
            dec.feed(stream, chunk)
        dec.finish(0)
        try:
            dec.finish(1)
        except CodeSenseiError as exc:
            return PortCaseOutcome(
                provider_id=fixture.provider_id,
                case=case,
                admission="admitted",
                evidence="conflict_rejected",
                usage_shape="unchanged",
                recovery="hold_and_reconcile",
                error_code=exc.code,
                effect_outcome=exc.effect_outcome,
                automatic_retry_allowed=False,
            )
        return PortCaseOutcome(
            provider_id=fixture.provider_id,
            case=case,
            admission="admitted",
            evidence="conflict_missed",
            usage_shape="unknown",
            recovery="hold_and_reconcile",
            error_code=None,
            effect_outcome="uncertain",
            automatic_retry_allowed=False,
        )

    if case == "interrupted":
        dec = adapter.new_decoder(fixture.binding | {"configuration": normalized}, limits)
        feed_error: str | None = None
        for stream, chunk in fixture.interrupted_stream:
            try:
                dec.feed(stream, chunk)
            except CodeSenseiError as exc:
                feed_error = exc.code
                break
        obs = dec.finish(1)
        classified = backend.classify_outcome(exit_code=1, observation=obs)
        err = obs["protocol_errors"][0] if obs["protocol_errors"] else feed_error
        return PortCaseOutcome(
            provider_id=fixture.provider_id,
            case=case,
            admission="admitted",
            evidence="missing" if obs["structured_result"] is None else "unexpected_result",
            usage_shape=_usage_shape(obs["reported_usage"]),
            recovery=classified["recovery"],
            error_code=err,
            effect_outcome=classified["effect_outcome"],
            automatic_retry_allowed=classified["automatic_retry_allowed"],
        )

    raise CodeSenseiError("port_eval_case_invalid", f"Unsupported evaluation case: {case}")


def evaluate_ports(consumers: list[PortConsumerFixture]) -> dict[str, Any]:
    """Compare ``ProviderAdapter`` and ``ExecutionBackend`` outcomes across consumers.

    Requires at least two distinct working consumers. Authorizes sharing a
    helper only when all four dimensions (admission, evidence, usage, recovery)
    are equivalent across every evaluated consumer; otherwise records an
    explicit ``deferred`` decision with reason codes.
    """
    provider_ids = [item.provider_id for item in consumers]
    if len(consumers) < 2 or len(set(provider_ids)) != len(provider_ids):
        raise CodeSenseiError(
            "port_eval_consumers_insufficient",
            "Port evaluation requires at least two distinct working consumers.",
            exit_code=3,
        )

    outcomes: list[dict[str, Any]] = []
    by_case: dict[str, list[PortCaseOutcome]] = {case: [] for case in EVALUATION_CASES}
    for fixture in consumers:
        for case in EVALUATION_CASES:
            result = _evaluate_consumer_case(fixture, case)
            by_case[case].append(result)
            outcomes.append(result.to_dict())

    case_equivalence: dict[str, dict[str, Any]] = {}
    deferral_reasons: list[str] = []
    for case, items in by_case.items():
        dim_map = {
            "admission": len({i.admission for i in items}) == 1,
            "evidence": len({i.evidence for i in items}) == 1,
            "usage": len({i.usage_shape for i in items}) == 1,
            "recovery": len({i.recovery for i in items}) == 1,
        }
        equivalent = all(dim_map.values())
        case_equivalence[case] = {"dimensions": dim_map, "equivalent": equivalent}
        for dim, ok in dim_map.items():
            if not ok:
                deferral_reasons.append(f"{case}:{dim}_diverged")

    backend_caps: dict[str, dict[str, Any]] = {}
    for fixture in consumers:
        adapter = ConfiguredLocalProviderAdapter(fixture.provider_id)
        normalized = adapter.validate_configuration(fixture.configuration)
        caps = PassiveLocalExecutionBackend(fixture.provider_id, adapter, normalized).isolation_capabilities()
        backend_caps[fixture.provider_id] = caps
        for key in ("remote_cancellation", "native_retry_count", "context_isolation", "tool_containment"):
            if caps[key] in {"unknown", "unqualified"}:
                reason = f"execution_backend:{key}_{caps[key]}"
                if reason not in deferral_reasons:
                    deferral_reasons.append(reason)

    provider_adapter_decision = (
        "eligible_for_passive_helper"
        if all(entry["equivalent"] for entry in case_equivalence.values())
        else "deferred"
    )
    execution_backend_decision = (
        "eligible_for_passive_helper"
        if not any(r.startswith("execution_backend:") for r in deferral_reasons)
        else "deferred"
    )

    report = {
        "schema": PORT_EVALUATION_SCHEMA,
        "consumers": provider_ids,
        "cases": list(EVALUATION_CASES),
        "outcomes": outcomes,
        "case_equivalence": case_equivalence,
        "backend_capabilities": backend_caps,
        "provider_adapter_decision": provider_adapter_decision,
        "provider_adapter_shared_helper_authorized": provider_adapter_decision == "eligible_for_passive_helper",
        "execution_backend_decision": execution_backend_decision,
        "execution_backend_shared_helper_authorized": execution_backend_decision == "eligible_for_passive_helper",
        "deferral_reasons": sorted(deferral_reasons),
        "ownership_retained_by_product": [
            "credentials",
            "provider_selection",
            "submission_claims",
            "leases",
            "retries",
            "supervision",
            "acceptance_policy",
        ],
        "legacy_production_shim": False,
        "shared_mutable_state": False,
        "delivery_authorized": False,
        "publication": None,
        "fabricated_passes": 0,
    }
    return report | {"report_sha256": canonical_sha256(report)}
