"""Bounded validation and target selection for R6 retry_amplification rules."""
from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from itertools import groupby

from .architecture_evidence import closed, h, instant, label, require
from .errors import CodeSenseiError
from .paths import safe_relative

RETRY_OBLIGATIONS = ("budget", "retry_layers", "owner", "backoff", "jitter")
_ASSESSMENT_MATCH_FIELDS = (
    "operation",
    "dependency",
    "unit",
    "proven_bound",
    "limit",
    "ordered_factors",
    "obligations",
    "bound_status",
    "unknown_reasons",
    "basis",
    "comparison",
)


def retry_finding_id(rule_id: str, operation: str, dependency: str, obligation: str) -> str:
    return h([rule_id, operation, dependency, obligation])


def validate_retry_policy(rule: dict, repos: dict, entries: dict | None = None) -> dict:
    policy = rule.get("retry_policy")
    require(isinstance(policy, dict), "architecture_policy_conflict")
    require(policy.get("unit", "attempts_per_request") == "attempts_per_request", "architecture_policy_conflict")
    require(rule["target"] == policy["dependency"], "architecture_policy_conflict")
    path = policy["path"]
    require(isinstance(path, list) and len(path) >= 1, "architecture_policy_conflict")
    layers = [step["layer"] for step in path]
    require(len(set(layers)) == len(layers), "architecture_policy_conflict")
    owners = [step for step in path if step["layer"] == policy["retry_owner"]]
    require(len(owners) == 1, "architecture_ambiguous_owner")
    if rule.get("peer"):
        require(rule["peer"] in repos, "architecture_missing_endpoint")
    for step in path:
        repo_id = step["repo_id"]
        require(repo_id in repos, "architecture_missing_endpoint")
        module = safe_relative(step["module"])
        if entries is not None:
            require(module in entries.get(repo_id, {}), "architecture_missing_endpoint")
    return policy


def _expected_obligations(policy: dict, factors: list[dict], proven_bound: int, active_layers: int) -> dict:
    budget = "pass" if proven_bound <= policy["max_total_attempts"] else "fail"
    retry_layers = "pass" if active_layers <= policy["max_retry_layers"] else "fail"
    owner = "pass" if all(f["normalized_attempts"] == 1 for f in factors if not f["is_owner"]) else "fail"
    retrying = [f for f in factors if f["normalized_attempts"] > 1]

    def _flag(key: str, required: bool) -> str:
        if not required or active_layers == 0:
            return "not_applicable"
        values = {f[key] for f in retrying}
        if "unknown" in values:
            return "unknown"
        return "pass" if values == {"enabled"} else "fail"

    return {
        "budget": budget,
        "retry_layers": retry_layers,
        "owner": owner,
        "backoff": _flag("backoff", policy["require_backoff"]),
        "jitter": _flag("jitter", policy["require_jitter"]),
    }


def validate_retry_assessment(assessment: dict, rule: dict, *, require_proven: bool = False) -> dict:
    policy = rule["retry_policy"]
    require(isinstance(assessment, dict), "architecture_incomplete")
    require(
        assessment.get("rule_id") == rule["rule_id"]
        and assessment.get("repo_id") == rule["repo_id"]
        and assessment.get("operation") == policy["operation"]
        and assessment.get("dependency") == policy["dependency"]
        and assessment.get("unit") == "attempts_per_request"
        and assessment.get("limit") == policy["max_total_attempts"]
        and assessment.get("max_retry_layers") == policy["max_retry_layers"]
        and assessment.get("retry_owner") == policy["retry_owner"]
        and assessment.get("basis") == "static_worst_case_bound",
        "architecture_policy_conflict",
    )
    status = assessment.get("bound_status")
    if status == "unknown":
        require(
            assessment.get("proven_bound") is None and assessment.get("active_retry_layers") is None,
            "architecture_retry_invalid",
        )
        require(not require_proven, "architecture_retry_bound_unknown")
        return assessment
    require(status == "proven", "architecture_retry_bound_unknown")
    factors = assessment.get("ordered_factors")
    path = policy["path"]
    require(isinstance(factors, list) and len(factors) == len(path) and len(factors) >= 1,
            "architecture_retry_incomplete_path")
    owner_count = 0
    budget_ids = set()
    for factor, step in zip(factors, path, strict=True):
        require(
            factor.get("layer") == step["layer"]
            and factor.get("repo") == step["repo_id"]
            and safe_relative(factor["file"]) == safe_relative(step["module"]),
            "architecture_retry_incomplete_path",
        )
        raw_value = factor.get("raw_value")
        raw_unit = factor.get("raw_unit")
        normalized = factor.get("normalized_attempts")
        require(
            raw_unit in ("attempts", "retries")
            and type(raw_value) is int
            and type(normalized) is int
            and normalized >= 1,
            "architecture_retry_invalid",
        )
        expected_normalized = raw_value if raw_unit == "attempts" else raw_value + 1
        require(normalized == expected_normalized, "architecture_retry_invalid")
        # Multiplying per-layer limits requires independent, known retry budgets.
        budget_scope = factor.get("budget_scope")
        require(budget_scope in ("local", "none"), "architecture_retry_invalid")
        budget_id = factor.get("budget_id")
        if budget_id is not None:
            require(type(budget_id) is str and bool(budget_id.strip()) and budget_id not in budget_ids,
                    "architecture_retry_invalid")
            budget_ids.add(budget_id)
        # A declared non-retryable failure cannot multiply this pilot's bound.
        require(factor.get("retryable_predicate") != "non_retryable" or normalized == 1,
                "architecture_retry_invalid")
        expected_owner = factor["layer"] == policy["retry_owner"]
        require(factor.get("is_owner") is expected_owner, "architecture_ambiguous_owner")
        if expected_owner:
            owner_count += 1
    require(owner_count == 1, "architecture_ambiguous_owner")
    product = math.prod(f["normalized_attempts"] for f in factors)
    require(assessment.get("proven_bound") == product, "architecture_retry_invalid")
    active_layers = sum(1 for f in factors if f["normalized_attempts"] > 1)
    require(assessment.get("active_retry_layers") == active_layers, "architecture_retry_invalid")
    expected = _expected_obligations(policy, factors, product, active_layers)
    require(assessment.get("obligations") == expected, "architecture_retry_invalid")
    require(assessment.get("unknown_reasons") == [], "architecture_retry_invalid")
    return assessment


def validate_retry_anchors(assessment: dict, anchors: list[dict]) -> None:
    """Match factor lines in order within Git-validated module witnesses."""
    factors = [(f["repo"], safe_relative(f["file"]), f["line"]) for f in assessment["ordered_factors"]]
    witnesses = [(a["repo_id"], safe_relative(a["path"]), a["line"]) for a in anchors]

    def modules(rows):
        return [endpoint for endpoint, _ in groupby((repo, path) for repo, path, _ in rows)]

    # Native reports may cite the call, loop and configuration separately.
    if modules(factors) != modules(witnesses):
        raise CodeSenseiError(
            "architecture_missing_endpoint",
            "Retry repair requires ordered source evidence for every layer, including aligned rules. "
            "Run a standalone full audit with ReviewSensei 0.9.11 or a compatible full-path producer.",
            exit_code=3,
        )
    remaining = iter(witnesses)
    for factor in factors:
        require(type(factor[2]) is int and factor in remaining, "architecture_line_mismatch")


def validate_retry_finding(finding: dict, rule: dict, assessment: dict) -> None:
    policy = rule["retry_policy"]
    require(finding.get("bound_status") == "proven", "architecture_retry_bound_unknown")
    factors = finding.get("ordered_factors")
    require(isinstance(factors, list) and len(factors) == len(policy["path"]) and len(factors) >= 1,
            "architecture_retry_incomplete_path")
    require(all(finding.get(k) == assessment.get(k) for k in _ASSESSMENT_MATCH_FIELDS),
            "architecture_retry_invalid")
    obligation = finding.get("obligation")
    require(obligation in RETRY_OBLIGATIONS, "architecture_incomplete")
    require(finding["obligations"][obligation] == "fail", "architecture_retry_invalid")
    expected_id = retry_finding_id(rule["rule_id"], policy["operation"], policy["dependency"], obligation)
    require(finding.get("finding_id") == expected_id, "architecture_disposition_mismatch")
    validate_retry_anchors(assessment, finding["evidence"])


def is_retry_assessment_passing(assessment: dict, rule: dict) -> bool:
    validate_retry_assessment(assessment, rule, require_proven=True)
    policy = rule["retry_policy"]
    obligations = assessment["obligations"]
    return (
        assessment["proven_bound"] <= policy["max_total_attempts"]
        and assessment["active_retry_layers"] <= policy["max_retry_layers"]
        and all(obligations[k] == "pass" for k in ("budget", "retry_layers", "owner"))
        and all(obligations[k] in ("pass", "not_applicable") for k in ("backoff", "jitter"))
    )


def select_retry_repair(finding: dict, rule: dict, assessment: dict, entries: dict, subject: str) -> dict:
    from .architecture_evidence import _alias

    validate_retry_assessment(assessment, rule, require_proven=True)
    policy = rule["retry_policy"]
    factors = assessment["ordered_factors"]
    owners = [f for f in factors if f["is_owner"]]
    require(len(owners) == 1, "architecture_ambiguous_owner")
    owner = owners[0]
    non_owner_retrying = [f for f in factors if not f["is_owner"] and f["normalized_attempts"] > 1]
    services = [f for f in non_owner_retrying if f["layer"] == "service"]
    require(services, "architecture_retry_scope_unsupported")
    require(len(services) == 1, "architecture_ambiguous_repair_target")
    target = services[0]
    target_repo = target["repo"]
    target_path = safe_relative(target["file"])
    require(target_path in entries.get(target_repo, {}), "architecture_missing_endpoint")
    owner_path = safe_relative(owner["file"])
    # A file grant cannot distinguish service code from an excluded layer in the same file.
    require(not any(
        f is not target and f["repo"] == target_repo and _alias(safe_relative(f["file"])) == _alias(target_path)
        for f in factors
    ), "architecture_protected_scope")
    remaining = [
        dict(
            layer=f["layer"],
            repo_id=f["repo"],
            path=safe_relative(f["file"]),
            normalized_attempts=f["normalized_attempts"],
            reason="out_of_scope_repo" if f["repo"] != target_repo else "remaining_retry_layer",
        )
        for f in non_owner_retrying
        if f is not target
    ]
    projected = [dict(f, normalized_attempts=1) if f is target else f for f in factors]
    expected_after = math.prod(f["normalized_attempts"] for f in projected)
    active_after = sum(f["normalized_attempts"] > 1 for f in projected)
    obligations = _expected_obligations(policy, projected, expected_after, active_after)
    owner_reasons = []
    if owner["normalized_attempts"] > policy["max_total_attempts"]:
        owner_reasons.append("owner_exceeds_budget")
    if owner["normalized_attempts"] > 1:
        if policy["max_retry_layers"] == 0:
            owner_reasons.append("owner_exceeds_retry_layers")
        for flag in ("backoff", "jitter"):
            if policy[f"require_{flag}"] and owner[flag] != "enabled":
                owner_reasons.append(f"owner_{flag}_{owner[flag]}")
    for reason in owner_reasons:
        remaining.append(
            dict(
                layer=owner["layer"],
                repo_id=owner["repo"],
                path=owner_path,
                normalized_attempts=owner["normalized_attempts"],
                reason=reason,
            )
        )
    complete = all(value in ("pass", "not_applicable") for value in obligations.values())
    doc = rule["document"]
    excluded = sorted(
        {f"{f['repo']}:{safe_relative(f['file'])}" for f in factors if f is not target}
        | {f"{doc['repo_id']}:{safe_relative(doc['path'])}"}
    )
    return dict(
        repo_id=target_repo,
        path=target_path,
        blob=entries[target_repo][target_path],
        layer=target["layer"],
        owner_layer=owner["layer"],
        owner_repo_id=owner["repo"],
        owner_path=owner_path,
        policy_id=policy["id"],
        policy_digest=h(policy),
        operation=policy["operation"],
        dependency=policy["dependency"],
        max_total_attempts=policy["max_total_attempts"],
        max_retry_layers=policy["max_retry_layers"],
        original_bound=assessment["proven_bound"],
        expected_bound_after_repair=expected_after,
        projected_obligations=obligations,
        repair_scope_complete=complete,
        requires_separate_approval=bool(remaining) or not complete,
        remaining_violations=remaining,
        excluded_paths=excluded,
    )


RETRY_EVIDENCE_SCHEMA = "sensei.code.retry-evidence/1.0"
_MAX_SELECTED_LAYERS = 16
_RETRY_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,95}")


def validate_selected_evidence(evidence: dict) -> None:
    """Validate the small, closed in-process adapter or immutable JSON record."""
    closed(evidence, "schema rule_id policy_sha256 report_digest snapshot_sha256 expires_at ordered_attempts")
    require(evidence["schema"] == RETRY_EVIDENCE_SCHEMA and label(evidence["rule_id"]),
            "architecture_retry_evidence_invalid")
    for field in ("policy_sha256", "report_digest", "snapshot_sha256"):
        require(type(evidence[field]) is str and re.fullmatch(r"[a-f0-9]{64}", evidence[field]),
                "architecture_retry_evidence_invalid")
    require(instant(evidence["expires_at"]) > datetime.now(timezone.utc), "architecture_retry_evidence_expired")
    attempts = evidence["ordered_attempts"]
    require(type(attempts) is list and len(attempts) <= _MAX_SELECTED_LAYERS,
            "architecture_retry_evidence_invalid")
    for row in attempts:
        closed(row, "layer normalized_attempts")
        require(type(row["layer"]) is str and _RETRY_LABEL.fullmatch(row["layer"])
                and (row["normalized_attempts"] is None
                     or type(row["normalized_attempts"]) is int and row["normalized_attempts"] >= 1),
                "architecture_retry_evidence_invalid")


def verify_selected_evidence(evidence: dict, request: dict, report: dict, rule: dict, assessment: dict) -> None:
    """Native audit establishes report provenance. The adapter grants no authority."""
    require(request["mode"] == "full" and evidence["rule_id"] == rule["rule_id"]
            and evidence["policy_sha256"] == h(rule["retry_policy"])
            and evidence["report_digest"] == report["report_digest"]
            and evidence["snapshot_sha256"] == h(request["snapshot"]),
            "architecture_retry_evidence_mismatch")
    factors = [
        dict(layer=f["layer"], normalized_attempts=f["normalized_attempts"])
        for f in assessment["ordered_factors"]
    ]
    supplied = evidence["ordered_attempts"]
    require(len(supplied) >= len(factors) and all(row["normalized_attempts"] is not None for row in supplied),
            "architecture_retry_path_evidence_required")
    require(supplied == factors, "architecture_retry_evidence_mismatch")
    operation = assessment["operation"]
    require(label(operation) and len(operation) <= 120 and _RETRY_LABEL.fullmatch(assessment["retry_owner"]),
            "architecture_retry_evidence_invalid")


def retry_feasibility(*, mode: str, request: dict, report: dict, assessment: dict, policy: dict,
                      evidence_sha256: str, finding: dict | None = None, repair: dict | None = None) -> dict:
    """For operator output and replay. This deliberately omits peer paths and text."""
    native_pass = {"pass", "not_applicable"}
    obligations = repair["projected_obligations"] if repair is not None else assessment["obligations"]
    values = set(obligations.values())
    unresolved = not (values <= native_pass | {"fail"})
    if repair is None:
        decision = "no_change"
    elif unresolved:
        decision = "clarification_required"
    elif "fail" in values:
        decision = "infeasible" if mode == "full" else "partial"
    else:
        decision = "feasible" if mode == "full" else "partial_not_needed"
    remaining = [] if repair is None else [
        dict(layer=row["layer"], reason=row["reason"], normalized_attempts=row["normalized_attempts"])
        for row in repair["remaining_violations"]
    ]
    return dict(
        mode=mode, decision=decision, evidence_complete=not unresolved, operation=assessment["operation"],
        owner=assessment["retry_owner"], unit="attempts_per_request",
        ordered_attempts=[dict(layer=f["layer"], normalized_attempts=f["normalized_attempts"])
                          for f in assessment["ordered_factors"]],
        limit=assessment["limit"], before_bound=assessment["proven_bound"],
        after_bound=repair["expected_bound_after_repair"] if repair else assessment["proven_bound"],
        target_repo_id=repair["repo_id"] if repair else None,
        projected_obligations=obligations, remaining_violations=remaining,
        separate_authorization_required=bool(remaining),
        provenance=dict(rule_id=assessment["rule_id"], finding_id=finding["finding_id"] if finding else None,
                        finding_sha256=h(finding) if finding else None, policy_sha256=h(policy),
                        baseline_sha256=request["baseline_digest"], report_digest=report["report_digest"],
                        snapshot=request["snapshot"], evidence_sha256=evidence_sha256),
    )


def retry_stage_goal(feasibility: dict, target: str) -> str:
    """Apply the same approved minimum fact projection to the three native roles."""
    counts = ", ".join(f"{f['layer']}={f['normalized_attempts']}" for f in feasibility["ordered_attempts"])
    reason = ""
    if feasibility["decision"] == "partial":
        residual = ", ".join(dict.fromkeys(row["layer"] for row in feasibility["remaining_violations"]))
        reason = f" Partial progress only. Retain the unresolved retry obligations at {residual}."
    return (
        f"Repair redundant service retries in {target} for {feasibility['operation']}. "
        f"Policy owner is {feasibility['owner']}. Attempts including the initial call: {counts}. "
        f"Projected bound {feasibility['before_bound']} to {feasibility['after_bound']} under "
        f"policy limit {feasibility['limit']}. Preserve owner retries, backoff, jitter, "
        f"successful calls and final error identity.{reason}"
    )
