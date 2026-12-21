"""Closed Draft 2020-12 Sensei Protocol v1 projections & explicit route selection (#75).

Projects keyed provider operations, frozen candidate receipts, and settled
Manager handoffs into closed ``sensei.task/1.0`` and ``sensei.result/1.0``
documents without conflating execution, assessment, effects, and recovery.
Explicitly distinguishes ``awaiting_candidate_freeze`` from ``execution_unknown``.
"""
from __future__ import annotations

import functools
import json
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from .errors import CodeSenseiError
from .validation import canonical_bytes, digest

TASK_SCHEMA = "sensei.task/1.0"
RESULT_SCHEMA = "sensei.result/1.0"
ARTIFACT_SCHEMA = "sensei.artifact/1.0"
CHECKPOINT_SCHEMA = "code-sensei.provider-checkpoint/1"
QUALIFIED_CODE_ROUTES = frozenset({"codex", "claude-code", "antigravity"})
_VALID_MODES = frozenset({"fixture", "live"})


def _refuse(code: str, message: str) -> None:
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome="not_sent")


@functools.lru_cache(maxsize=1)
def load_projection_schemas() -> tuple[dict[str, dict[str, Any]], Registry]:
    """Load closed Draft 2020-12 projection schemas from package resources."""
    base = resources.files("code_sensei.resources").joinpath("schemas", "v2.13")
    loaded: dict[str, dict[str, Any]] = {}
    for key, filename in (
        ("task", "sensei-task-1.0.schema.json"),
        ("result", "sensei-result-1.0.schema.json"),
        ("checkpoint", "provider-checkpoint.schema.json"),
    ):
        loaded[key] = json.loads(base.joinpath(filename).read_text(encoding="utf-8"))
    registry = Registry().with_resources(
        (doc["$id"], Resource.from_contents(doc)) for doc in loaded.values()
    )
    return loaded, registry


def select_qualified_route(
    provider: str,
    *,
    mode: str = "fixture",
    configured_providers: set[str] | frozenset[str] | None = None,
    excluded_providers: set[str] | frozenset[str] | None = None,
    qualified_live_routes: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Select an explicit qualified route without silent fallback or substitution.

    - ``codex``, ``claude-code``, and ``antigravity`` are covered by
      ``candidate-receipt``.
    - ``muse`` is refused unless explicitly listed in ``qualified_live_routes``.
    - Excluded, unconfigured, or unavailable routes always refuse.
    """
    if type(provider) is not str or not provider.strip():
        _refuse("route_unavailable", "Select an explicit provider route.")
    if mode not in _VALID_MODES:
        _refuse("route_mode_unsupported", "Route mode must be 'fixture' or 'live'.")
    excluded = frozenset(excluded_providers or ())
    if provider in excluded:
        _refuse("route_excluded", f"Route '{provider}' is excluded and will not be substituted.")
    if mode == "fixture":
        if provider == "muse" and (qualified_live_routes is None or provider not in qualified_live_routes):
            _refuse("route_unqualified", "Muse requires explicit qualification metadata before selection.")
        if provider not in QUALIFIED_CODE_ROUTES and (
            qualified_live_routes is None or provider not in qualified_live_routes
        ):
            _refuse("route_unavailable", f"Route '{provider}' is unavailable for fixture mode.")
        if configured_providers is not None and provider not in configured_providers:
            _refuse("route_unavailable", f"Route '{provider}' is not configured in this State.")
        return {"provider": provider, "mode": "fixture", "qualified": True, "substituted": False}

    # Live mode: require explicit qualified route; never substitute fixture or another provider.
    if provider == "fixture":
        _refuse("fixture_in_production", "Fixture provider cannot satisfy a live route selection.")
    allowed = QUALIFIED_CODE_ROUTES | frozenset(qualified_live_routes or ())
    if provider not in allowed:
        _refuse("route_unqualified", f"Route '{provider}' is not qualified for live selection.")
    if configured_providers is not None and provider not in configured_providers:
        _refuse("route_unavailable", f"Route '{provider}' is not configured in this State.")
    return {"provider": provider, "mode": "live", "qualified": True, "substituted": False}


def project_task(
    *,
    subject: dict[str, Any],
    base_commit: str,
    criteria: list[str],
    policy_sha256: str,
    context_sha256: str,
    intent: str = "implement",
) -> dict[str, Any]:
    """Build and validate a closed ``sensei.task/1.0`` projection."""
    doc = {
        "schema": TASK_SCHEMA,
        "subject": dict(subject),
        "intent": intent,
        "base_commit": base_commit,
        "criteria": list(criteria),
        "policy_sha256": policy_sha256,
        "context_sha256": context_sha256,
        "publication": "not_requested",
    }
    schemas, registry = load_projection_schemas()
    err = next(Draft202012Validator(schemas["task"], registry=registry).iter_errors(doc), None)
    if err is not None:
        _refuse("projection_schema_invalid", f"sensei.task/1.0 validation failed: {err.message}")
    return doc


def project_result(
    *,
    subject: dict[str, Any],
    candidate_sha256: str,
    execution: str,
    assessment: str,
    effects: str,
    criteria: list[dict[str, Any]],
    evidence: list[dict[str, Any]],
    obligations: list[str],
) -> dict[str, Any]:
    """Build and validate a closed ``sensei.result/1.0`` projection."""
    doc = {
        "schema": RESULT_SCHEMA,
        "subject": dict(subject),
        "candidate_sha256": candidate_sha256,
        "execution": execution,
        "assessment": assessment,
        "effects": effects,
        "publication": "not_requested",
        "criteria": [dict(c) for c in criteria],
        "evidence": [dict(e) for e in evidence],
        "obligations": list(obligations),
        "recovery": "readback_only",
        "usage": None,
    }
    schemas, registry = load_projection_schemas()
    err = next(Draft202012Validator(schemas["result"], registry=registry).iter_errors(doc), None)
    if err is not None:
        _refuse("projection_schema_invalid", f"sensei.result/1.0 validation failed: {err.message}")
    return doc


def _artifact(kind: str, sha256: str, byte_count: int, producer_revision: str, producer: str = "code-sensei") -> dict[str, Any]:
    return {
        "schema": ARTIFACT_SCHEMA,
        "kind": kind,
        "producer": producer,
        "producer_revision": producer_revision,
        "sha256": sha256,
        "bytes": min(byte_count, 1048576),
    }


def project_provider_checkpoint(
    operation_result: dict[str, Any],
    *,
    subject: dict[str, Any],
    base_commit: str,
    criteria_ids: list[str],
    policy_sha256: str,
    context_sha256: str,
    producer_revision: str,
    candidate_sha256: str | None = None,
    candidate_receipt: dict[str, Any] | None = None,
    settled_receipt: dict[str, Any] | None = None,
    route_selection: dict[str, Any] | None = None,
    store_verified_settled: bool = False,
) -> dict[str, Any]:
    """Project a keyed Code operation into ``code-sensei.provider-checkpoint/1``.

    Distinguishes expected ``awaiting_candidate_freeze`` from ``execution_unknown``
    and keeps ``candidate_observed`` pending independent acceptance.
    """
    if route_selection is None:
        provider = operation_result.get("provider") or "codex"
        route_selection = select_qualified_route(provider, mode="fixture")

    task = project_task(
        subject=subject,
        base_commit=base_commit,
        criteria=criteria_ids,
        policy_sha256=policy_sha256,
        context_sha256=context_sha256,
        intent="implement",
    )

    op_bytes = canonical_bytes(operation_result)
    op_sha = digest(operation_result)
    evidence = [_artifact("code_operation", op_sha, len(op_bytes), producer_revision)]
    effective_candidate_sha = candidate_sha256 or op_sha

    blockers = operation_result.get("blockers") or []
    has_uncertain = (
        operation_result.get("native_state") == "unknown"
        or any(type(b) is dict and b.get("effect_outcome") == "uncertain" for b in blockers)
    )
    state = operation_result.get("state")

    if settled_receipt is not None and settled_receipt.get("state") == "accepted" and settled_receipt.get("independently_accepted") is True:
        if not store_verified_settled:
            _refuse(
                "projection_receipt_unverified",
                "An accepted settled receipt must be loaded and verified from Store state.",
            )
        checkpoint_status = "accepted"
        execution, assessment, effects = "completed", "passed", "confirmed"
        independently_accepted = True
        criterion_outcome = "passed"
        obligations = []
        if "candidate" in settled_receipt and candidate_sha256 is None:
            effective_candidate_sha = digest(settled_receipt["candidate"])
        elif candidate_receipt is not None and "candidate" in candidate_receipt and candidate_sha256 is None:
            effective_candidate_sha = digest(candidate_receipt["candidate"])
        settled_bytes = canonical_bytes(settled_receipt)
        evidence.append(_artifact("code_settlement", digest(settled_receipt), len(settled_bytes), producer_revision))
    elif candidate_receipt is not None and candidate_receipt.get("state") == "candidate_observed":
        checkpoint_status = "candidate_observed"
        execution, assessment, effects = "completed", "pending", "confirmed"
        independently_accepted = False
        criterion_outcome = "not_run"
        obligations = ["review.independent_assessment"]
        if "candidate" in candidate_receipt:
            effective_candidate_sha = digest(candidate_receipt["candidate"])
        cand_bytes = canonical_bytes(candidate_receipt)
        evidence.append(_artifact("code_candidate_receipt", digest(candidate_receipt), len(cand_bytes), producer_revision))
    elif state == "proposal_ready":
        checkpoint_status = "awaiting_candidate_freeze"
        execution, assessment, effects = "completed", "pending", "confirmed"
        independently_accepted = False
        criterion_outcome = "not_run"
        obligations = ["code.freeze_candidate", "review.independent_assessment"]
    elif state == "blocked" and has_uncertain:
        checkpoint_status = "execution_unknown"
        execution, assessment, effects = "indeterminate", "blocked", "unknown"
        independently_accepted = False
        criterion_outcome = "blocked"
        obligations = ["code.reconcile_operation"]
    else:
        checkpoint_status = "blocked"
        not_sent = operation_result.get("remote_usage") == "not_sent"
        execution = "not_run" if not_sent else "completed"
        assessment = "blocked"
        effects = "not_sent" if not_sent else "confirmed"
        independently_accepted = False
        criterion_outcome = "blocked"
        obligations = ["code.resolve_blocker"]

    criteria = [
        {"role": subject["role"], "id": cid, "outcome": criterion_outcome}
        for cid in criteria_ids
    ]
    result = project_result(
        subject=subject,
        candidate_sha256=effective_candidate_sha,
        execution=execution,
        assessment=assessment,
        effects=effects,
        criteria=criteria,
        evidence=evidence,
        obligations=obligations,
    )
    checkpoint = {
        "schema": CHECKPOINT_SCHEMA,
        "checkpoint_status": checkpoint_status,
        "publication": None,
        "independently_accepted": independently_accepted,
        "qa_required_for_delivery": True,
        "route": dict(route_selection),
        "task": task,
        "result": result,
    }
    schemas, registry = load_projection_schemas()
    err = next(Draft202012Validator(schemas["checkpoint"], registry=registry).iter_errors(checkpoint), None)
    if err is not None:
        _refuse("projection_schema_invalid", f"provider-checkpoint validation failed: {err.message}")
    return checkpoint
