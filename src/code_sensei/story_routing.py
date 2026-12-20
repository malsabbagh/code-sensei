"""Approved model and harness selection for a bounded story (Code #99).

Preserves ``manager_handoff.py`` untouched, does not expand Code #10's
fixed-route execution slice, enables no new live providers, and keeps
``publication: null``.

Selection reads the story's criteria, permitted write scope, required
capabilities, data restrictions, task complexity, route health, and budget;
ranks exact named, already-qualified routes by expected effectiveness and
measured cost where available; pins eligibility inputs and rationale for
exact restart recovery; enforces bounded escalation only via a fresh
authorized, budgeted attempt strictly after known cessation; holds and
reconciles unknown dispatch; never broadens write scope, data access,
spending, or permissions; and freezes the exact candidate with provenance
ready for independent Review and QA verification.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
import uuid
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from jsonschema import Draft202012Validator

from . import __version__
from .errors import CodeSenseiError
from .validation import canonical_bytes, digest, loads, screen_sensitive
from .workspace import git

ROUTING_SCHEMA = "code-sensei.story-routing/1"
POLICY_SCHEMA = "code-sensei.story-routing-policy/1"

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_COMPLEXITIES = ("simple", "standard", "complex")
_HEALTH_ORDER = {"healthy": 0, "degraded": 1}
_HEALTH_VALUES = frozenset({"healthy", "degraded", "unavailable"})
_REGULAR_MODES = frozenset({"100644", "100755"})
_SUPPORTED_FILE_OPS = ("add", "modify")
_SETTING_PREFIX = "story-routing-v1:"
_SETTING_OP_PREFIX = "story-routing-op:"
_SETTING_ATTEMPT_OP_PREFIX = "story-routing-attempt-op:"
_SETTING_RECONCILE_OP_PREFIX = "story-routing-reconcile-op:"

_SELECT_REQUIRED = frozenset({
    "run_id",
    "operation_key",
    "workflow_id",
    "story_id",
    "story_revision",
    "task_id",
    "repository",
    "base_commit",
    "criteria",
    "permitted_write_scope",
    "permitted_effects",
    "required_capabilities",
    "data_restrictions",
    "task_complexity",
    "budget",
    "escalation_policy",
    "routes",
})
_SELECT_OPTIONAL = frozenset({
    "min_expected_effectiveness",
    "evidence_mode",
    "allow_live_routes",
})
_ROUTE_KEYS = frozenset({
    "route_id",
    "provider",
    "model",
    "harness",
    "profile_id",
    "route_mode",
    "qualified",
    "health",
    "capabilities",
    "data_policy_tags",
    "expected_effectiveness",
    "measured_cost_units",
    "estimated_cost_units",
})
_BUDGET_KEYS = frozenset({"max_cost_units", "max_attempts"})
_ESCALATION_KEYS = frozenset({
    "permitted",
    "max_escalations",
    "allowed_route_ids",
    "require_known_cessation",
    "require_fresh_authorization",
})
_BEGIN_REQUIRED = frozenset({
    "run_id",
    "operation_key",
    "authorization_ref",
    "route_id",
    "permitted_write_scope",
    "permitted_effects",
    "data_restrictions",
    "reserved_cost_units",
})
_BEGIN_OPTIONAL = frozenset({"is_escalation", "escalation_reason", "attempt_id"})
_OUTCOME_REQUIRED = frozenset({"run_id", "attempt_id", "outcome"})
_OUTCOME_OPTIONAL = frozenset({
    "operation_key",
    "actual_cost_units",
    "cessation_evidence_sha256",
    "dispatch_sha256",
    "result_sha256",
    "hold_reason",
})
_RECONCILE_REQUIRED = frozenset({
    "run_id",
    "operation_key",
    "attempt_id",
    "resolution",
    "cessation_evidence_sha256",
})
_RECONCILE_OPTIONAL = frozenset({"actual_cost_units", "result_sha256"})
_FREEZE_REQUIRED = frozenset({
    "run_id",
    "operation_key",
    "attempt_id",
    "commit",
    "proposal_sha256",
    "developer_check_results",
})


def _refuse(code: str, message: str, exit_code: int = 3) -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code)


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _nonempty_str(value: Any, field: str) -> str:
    if type(value) is not str or not value.strip():
        _refuse("story_routing_invalid", f"{field} must be a non-empty string.", exit_code=2)
    return value


def _hex(value: Any, pattern: re.Pattern[str], field: str) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        _refuse("story_routing_invalid", f"{field} has an invalid digest format.", exit_code=2)
    return value


def _uuid_str(value: Any, field: str) -> str:
    text = _nonempty_str(value, field)
    try:
        parsed = str(uuid.UUID(text))
    except ValueError:
        _refuse("story_routing_invalid", f"{field} must be a canonical UUID string.", exit_code=2)
    if parsed != text:
        _refuse("story_routing_invalid", f"{field} must be a canonical UUID string.", exit_code=2)
    return text


def _nonneg_int(value: Any, field: str, *, minimum: int = 0, maximum: int | None = None) -> int:
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        _refuse("story_routing_invalid", f"{field} must be an integer >= {minimum}.", exit_code=2)
    return value


def _str_list(value: Any, field: str, *, allow_empty: bool = False) -> list[str]:
    if (
        type(value) is not list
        or (not allow_empty and not value)
        or any(type(item) is not str or not item.strip() for item in value)
    ):
        _refuse("story_routing_invalid", f"{field} must be a list of non-empty strings.", exit_code=2)
    return list(value)


def _norm_rel(path: str, *, reject_root: bool = False) -> str:
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        _refuse("story_routing_invalid", f"Unsafe relative path: {path!r}.", exit_code=2)
    posix = PurePosixPath(path)
    if posix.is_absolute() or ".." in posix.parts:
        _refuse("story_routing_invalid", f"Path escapes repository root: {path!r}.", exit_code=2)
    normalized = posix.as_posix().rstrip("/")
    if not normalized or (reject_root and normalized == "."):
        _refuse("story_routing_invalid", f"Overbroad or empty path is not allowed: {path!r}.", exit_code=2)
    return normalized


def _path_allowed(rel_path: str, allowed_prefixes: list[str]) -> bool:
    for prefix in allowed_prefixes:
        if prefix and prefix != "." and (rel_path == prefix or rel_path.startswith(prefix + "/")):
            return True
    return False


def _scope_within(requested: list[str], permitted: list[str]) -> bool:
    return all(_path_allowed(path, permitted) for path in requested)


def _check_keys(obj: Any, required: frozenset[str], optional: frozenset[str], label: str) -> dict[str, Any]:
    if type(obj) is not dict:
        _refuse("story_routing_invalid", f"{label} must be a JSON object.", exit_code=2)
    missing = required - set(obj)
    extra = set(obj) - (required | optional)
    if missing or extra:
        _refuse(
            "story_routing_invalid",
            f"Invalid {label} keys (missing={sorted(missing)}, unexpected={sorted(extra)}).",
            exit_code=2,
        )
    return obj


@functools.lru_cache(maxsize=None)
def _schema() -> dict[str, Any]:
    raw = resources.files("code_sensei.resources").joinpath(
        "schemas", "v2.13", "story-routing.schema.json"
    ).read_text(encoding="utf-8")
    doc = json.loads(raw)
    Draft202012Validator.check_schema(doc)
    return doc


def _validate_record(record: dict[str, Any]) -> dict[str, Any]:
    Draft202012Validator(_schema()).validate(record)
    return record


def story_routing_policy() -> dict[str, Any]:
    """Describe bounded story routing capabilities without opening State."""
    return {
        "schema": POLICY_SCHEMA,
        "version": __version__,
        "profile": ROUTING_SCHEMA,
        "complexity_tiers": list(_COMPLEXITIES),
        "supported_file_ops": list(_SUPPORTED_FILE_OPS),
        "new_providers_enabled": False,
        "default_mode_changed": False,
        "silent_fallback": False,
        "automatic_publication": False,
        "dispatch_authorized": False,
    }


def _state_key(run_id: str) -> str:
    return f"{_SETTING_PREFIX}{run_id}:state"


def _select_req_key(run_id: str) -> str:
    return f"{_SETTING_PREFIX}{run_id}:select-req"


def _load_state_row(db: Any, store: Any, run_id: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    row = db.execute("SELECT document FROM settings WHERE name=?", (_state_key(run_id),)).fetchone()
    if row is None:
        return None
    ref = loads(row[0])
    doc = loads(store.get_blob(ref["sha256"]))
    if doc.get("schema") != ROUTING_SCHEMA or doc.get("run_id") != run_id:
        _refuse("story_routing_corrupt", "Persisted story routing record failed integrity checks.", exit_code=70)
    return ref, _validate_record(doc)


def _load_record(store: Any, run_id: str) -> dict[str, Any] | None:
    ref = store.setting(_state_key(run_id))
    if ref is None:
        return None
    doc = loads(store.get_blob(ref["sha256"]))
    if doc.get("schema") != ROUTING_SCHEMA or doc.get("run_id") != run_id:
        _refuse("story_routing_corrupt", "Persisted story routing record failed integrity checks.", exit_code=70)
    return _validate_record(doc)


def _write_record_cas(
    db: Any,
    run_id: str,
    blob_sha256: str,
    *,
    extra_meta: dict[str, Any] | None = None,
) -> None:
    payload: dict[str, Any] = {"sha256": blob_sha256}
    if extra_meta:
        payload.update(extra_meta)
    db.execute(
        "INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
        (_state_key(run_id), canonical_bytes(payload).decode("utf-8")),
    )


def _store_record_blob(store: Any, record: dict[str, Any]) -> str:
    _validate_record(record)
    return store.put_blob(canonical_bytes(record), media_type="application/json")["sha256"]


def _load_routes_snapshot(store: Any, routes_sha256: str) -> dict[str, dict[str, Any]]:
    raw = store.get_blob(routes_sha256)
    doc = loads(raw)
    routes = doc.get("routes")
    if type(routes) is not list:
        _refuse("story_routing_corrupt", "Persisted routes snapshot is malformed.", exit_code=70)
    return {item["route_id"]: item for item in routes}


def _verify_git_base(repository: str, base_commit: str) -> str:
    repo = Path(repository)
    if not repo.is_absolute() or not repo.is_dir():
        _refuse("stale_base", "repository must be an existing absolute directory.")
    resolved = git(repo, "rev-parse", f"{base_commit}^{{commit}}", failure_code="stale_base")
    if resolved != base_commit:
        _refuse("stale_base", "base_commit did not resolve to the exact requested commit.")
    return str(repo.resolve(strict=True))


def _verify_and_extract_changes(
    repository: str,
    base_commit: str,
    commit: str,
    allowed_paths: list[str],
) -> tuple[str, str, list[str], dict[str, str]]:
    repo = Path(repository)
    head_resolved = git(repo, "rev-parse", f"{commit}^{{commit}}", failure_code="stale_base")
    if head_resolved != commit:
        _refuse("stale_base", "commit did not resolve to the exact requested SHA.")
    if git(repo, "merge-base", base_commit, commit, failure_code="stale_base") != base_commit:
        _refuse("stale_base", "base_commit is not an ancestor of commit.")
    tree_sha = git(repo, "rev-parse", f"{commit}^{{tree}}", failure_code="stale_base")
    diff_bytes = git(
        repo, "diff", "--no-ext-diff", "--no-textconv", "--binary", base_commit, commit, "--",
        binary=True, failure_code="candidate_diff_failed",
    )
    status_raw = git(
        repo, "diff", "--name-status", "--no-renames", "-z", base_commit, commit, "--",
        binary=True, failure_code="candidate_diff_failed",
    )
    tokens = status_raw.split(b"\x00")
    changed_paths: list[str] = []
    idx = 0
    while idx < len(tokens) and tokens[idx]:
        code = tokens[idx].decode("ascii", errors="replace")
        if code not in ("A", "M"):
            _refuse(
                "unsupported_file_operation",
                f"Unsupported file change status {code!r}; only add/modify regular files allowed.",
            )
        if idx + 1 >= len(tokens):
            _refuse("candidate_diff_failed", "Malformed git diff --name-status output.")
        rel = _norm_rel(tokens[idx + 1].decode("utf-8"))
        if not _path_allowed(rel, allowed_paths):
            _refuse("unauthorized_edit", f"Changed path {rel!r} is outside permitted_write_scope.")
        changed_paths.append(rel)
        idx += 2
    if not changed_paths:
        _refuse("empty_candidate", "Candidate commit introduces no file changes relative to base_commit.")

    unique_changed = sorted(set(changed_paths))
    tree_raw = git(repo, "ls-tree", "-rz", commit, "--", *unique_changed, binary=True, failure_code="candidate_diff_failed")
    mode_by_path: dict[str, tuple[str, str]] = {}
    for entry in tree_raw.split(b"\x00"):
        if not entry:
            continue
        header, name_b = entry.split(b"\t", 1)
        mode_b, kind_b, _oid_b = header.split(b" ")
        try:
            decoded_name = name_b.decode("utf-8")
        except UnicodeDecodeError:
            _refuse("unsupported_file_operation", "Candidate contains a non-UTF-8 path.")
        mode_by_path[_norm_rel(decoded_name)] = (mode_b.decode("ascii"), kind_b.decode("ascii"))

    postimages: dict[str, str] = {}
    for rel in unique_changed:
        info = mode_by_path.get(rel)
        if info is None or info[1] != "blob" or info[0] not in _REGULAR_MODES:
            _refuse("unsupported_file_operation", f"Changed path {rel!r} is not a regular file (mode/kind={info}).")
        blob = git(repo, "cat-file", "blob", f"{commit}:{rel}", binary=True, failure_code="candidate_diff_failed")
        postimages[rel] = _sha256_bytes(blob)

    return tree_sha, _sha256_bytes(diff_bytes), unique_changed, postimages


def _validate_route(raw: Any, index: int) -> dict[str, Any]:
    obj = _check_keys(raw, _ROUTE_KEYS, frozenset(), f"routes[{index}]")
    if obj["route_mode"] not in ("deterministic_local", "live_provider"):
        _refuse("story_routing_invalid", f"routes[{index}].route_mode is unsupported.", exit_code=2)
    if type(obj["qualified"]) is not bool:
        _refuse("story_routing_invalid", f"routes[{index}].qualified must be a boolean.", exit_code=2)
    if obj["health"] not in _HEALTH_VALUES:
        _refuse("story_routing_invalid", f"routes[{index}].health is unsupported.", exit_code=2)
    measured = obj["measured_cost_units"]
    if measured is not None:
        measured = _nonneg_int(measured, f"routes[{index}].measured_cost_units")
    return {
        "route_id": _nonempty_str(obj["route_id"], f"routes[{index}].route_id"),
        "provider": _nonempty_str(obj["provider"], f"routes[{index}].provider"),
        "model": _nonempty_str(obj["model"], f"routes[{index}].model"),
        "harness": _nonempty_str(obj["harness"], f"routes[{index}].harness"),
        "profile_id": _nonempty_str(obj["profile_id"], f"routes[{index}].profile_id"),
        "route_mode": obj["route_mode"],
        "qualified": obj["qualified"],
        "health": obj["health"],
        "capabilities": sorted(set(_str_list(obj["capabilities"], f"routes[{index}].capabilities", allow_empty=True))),
        "data_policy_tags": sorted(set(_str_list(obj["data_policy_tags"], f"routes[{index}].data_policy_tags", allow_empty=True))),
        "expected_effectiveness": _nonneg_int(
            obj["expected_effectiveness"], f"routes[{index}].expected_effectiveness", minimum=0, maximum=1000
        ),
        "measured_cost_units": measured,
        "estimated_cost_units": _nonneg_int(obj["estimated_cost_units"], f"routes[{index}].estimated_cost_units"),
    }


def _evaluate_route(
    route: dict[str, Any],
    *,
    required_capabilities: list[str],
    data_restrictions: list[str],
    max_cost_units: int,
    min_expected_effectiveness: int | None,
    allow_live_routes: bool,
) -> tuple[list[str], int, str]:
    reasons: list[str] = []
    if not route["qualified"]:
        reasons.append("unqualified")
    if route["route_mode"] == "live_provider" and not allow_live_routes:
        reasons.append("live_provider_not_enabled")
    if route["health"] == "unavailable":
        reasons.append("route_unavailable")
    missing_caps = sorted(set(required_capabilities) - set(route["capabilities"]))
    if missing_caps:
        reasons.append("missing_capabilities")
    missing_tags = sorted(set(data_restrictions) - set(route["data_policy_tags"]))
    if missing_tags:
        reasons.append("data_restriction_violated")
    if route["measured_cost_units"] is not None:
        effective_cost = route["measured_cost_units"]
        cost_basis = "measured"
    else:
        effective_cost = route["estimated_cost_units"]
        cost_basis = "estimated"
    if effective_cost > max_cost_units:
        reasons.append("exceeds_cost_budget")
    if min_expected_effectiveness is not None and route["expected_effectiveness"] < min_expected_effectiveness:
        reasons.append("below_effectiveness_floor")
    return reasons, effective_cost, cost_basis


def _rank_key(complexity: str, route: dict[str, Any], effective_cost: int, cost_basis: str) -> tuple[Any, ...]:
    health_tier = _HEALTH_ORDER[route["health"]]
    basis_rank = 0 if cost_basis == "measured" else 1
    effectiveness = route["expected_effectiveness"]
    if complexity == "simple":
        # Prefer healthy, lowest effective cost, measured cost over estimated, then higher effectiveness.
        return (health_tier, effective_cost, basis_rank, -effectiveness, route["route_id"])
    # Standard and complex stories prioritize expected effectiveness within budget and restrictions.
    return (health_tier, -effectiveness, effective_cost, basis_rank, route["route_id"])


def _selection_digest(record: dict[str, Any]) -> str:
    return digest({
        "run_id": record["run_id"],
        "eligibility_inputs_sha256": record["eligibility_inputs_sha256"],
        "routes_snapshot_sha256": record["routes_snapshot_sha256"],
        "selected_route": record["selected_route"],
        "selection_reason": record["selection_reason"],
        "selection_ranking": record["selection_ranking"],
        "budget_limits": {
            "max_cost_units": record["budget"]["max_cost_units"],
            "max_attempts": record["budget"]["max_attempts"],
        },
        "escalation_policy": record["escalation_policy"],
        "state_at_selection": "refused" if record["refusal"] is not None else "selected",
    })


def select_route(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Select an exact named, already-qualified route for a bounded story and persist it.

    Replays with the same run_id and request digest return the exact original
    selection without re-ranking. Refusals persist durably with zero dispatches
    and raise ``CodeSenseiError("no_qualified_route", ..., exit_code=3)``.
    """
    _check_keys(request, _SELECT_REQUIRED, _SELECT_OPTIONAL, "select request")
    screen_sensitive(request)

    run_id = _uuid_str(request["run_id"], "run_id")
    op_key = _nonempty_str(request["operation_key"], "operation_key")
    if type(request["story_revision"]) is not int or request["story_revision"] < 1:
        _refuse("story_routing_invalid", "story_revision must be an integer >= 1.", exit_code=2)
    complexity = request["task_complexity"]
    if complexity not in _COMPLEXITIES:
        _refuse("story_routing_invalid", "task_complexity must be simple, standard, or complex.", exit_code=2)
    evidence_mode = request.get("evidence_mode", "fixture")
    if evidence_mode not in ("fixture", "actual"):
        _refuse("story_routing_invalid", "evidence_mode must be 'fixture' or 'actual'.", exit_code=2)
    allow_live_routes = request.get("allow_live_routes", False)
    if type(allow_live_routes) is not bool:
        _refuse("story_routing_invalid", "allow_live_routes must be a boolean.", exit_code=2)
    min_eff = request.get("min_expected_effectiveness")
    if min_eff is not None:
        min_eff = _nonneg_int(min_eff, "min_expected_effectiveness", minimum=0, maximum=1000)

    budget_raw = _check_keys(request["budget"], _BUDGET_KEYS, frozenset(), "budget")
    max_cost_units = _nonneg_int(budget_raw["max_cost_units"], "budget.max_cost_units")
    max_attempts = _nonneg_int(budget_raw["max_attempts"], "budget.max_attempts", minimum=1)

    esc_raw = _check_keys(request["escalation_policy"], _ESCALATION_KEYS, frozenset(), "escalation_policy")
    if type(esc_raw["permitted"]) is not bool:
        _refuse("story_routing_invalid", "escalation_policy.permitted must be a boolean.", exit_code=2)
    if esc_raw["require_known_cessation"] is not True or esc_raw["require_fresh_authorization"] is not True:
        _refuse(
            "story_routing_invalid",
            "escalation_policy must require known cessation and fresh authorization.",
            exit_code=2,
        )
    max_escalations = _nonneg_int(esc_raw["max_escalations"], "escalation_policy.max_escalations")
    allowed_esc_routes = _str_list(esc_raw["allowed_route_ids"], "escalation_policy.allowed_route_ids", allow_empty=True)
    if len(set(allowed_esc_routes)) != len(allowed_esc_routes):
        _refuse("story_routing_invalid", "escalation_policy.allowed_route_ids must be unique.", exit_code=2)
    if not esc_raw["permitted"] and (max_escalations != 0 or allowed_esc_routes):
        _refuse(
            "story_routing_invalid",
            "Disabled escalation_policy must have max_escalations=0 and empty allowed_route_ids.",
            exit_code=2,
        )

    raw_routes = request["routes"]
    if type(raw_routes) is not list or not raw_routes:
        _refuse("story_routing_invalid", "routes must be a non-empty list.", exit_code=2)
    routes = [_validate_route(item, idx) for idx, item in enumerate(raw_routes)]
    route_ids = [r["route_id"] for r in routes]
    if len(set(route_ids)) != len(route_ids):
        _refuse("story_routing_invalid", "routes must have unique route_id values.", exit_code=2)
    unknown_esc = sorted(set(allowed_esc_routes) - set(route_ids))
    if unknown_esc:
        _refuse(
            "story_routing_invalid",
            f"escalation_policy.allowed_route_ids references unknown route(s): {unknown_esc}.",
            exit_code=2,
        )

    req_digest = digest(request)

    # Check replay before touching Git or re-ranking so resume always returns original selection.
    with store.transaction() as db:
        existing_req = db.execute("SELECT document FROM settings WHERE name=?", (_select_req_key(run_id),)).fetchone()
        if existing_req is not None:
            meta = loads(existing_req[0])
            if meta.get("request_digest") != req_digest:
                _refuse("story_routing_conflict", f"Run {run_id!r} already bound to different selection inputs.")
            loaded = _load_state_row(db, store, run_id)
            if loaded is None:
                _refuse("story_routing_corrupt", "Persisted story routing record is missing.", exit_code=70)
            _, doc = loaded
            if doc["state"] == "refused":
                _refuse("no_qualified_route", doc["refusal"]["message"])
            return doc | {"replayed": True}

    base_commit = _hex(request["base_commit"], _HEX40, "base_commit")
    resolved_repo = _verify_git_base(_nonempty_str(request["repository"], "repository"), base_commit)
    permitted_scope = sorted(set(_norm_rel(p, reject_root=True) for p in _str_list(request["permitted_write_scope"], "permitted_write_scope")))
    permitted_effects = sorted(set(_str_list(request["permitted_effects"], "permitted_effects", allow_empty=True)))
    required_caps = sorted(set(_str_list(request["required_capabilities"], "required_capabilities")))
    data_restrictions = sorted(set(_str_list(request["data_restrictions"], "data_restrictions", allow_empty=True)))
    criteria = _str_list(request["criteria"], "criteria")

    routes_doc = {"routes": sorted(routes, key=lambda r: r["route_id"])}
    routes_blob = store.put_blob(canonical_bytes(routes_doc), media_type="application/json")
    routes_sha256 = routes_blob["sha256"]

    eligibility_inputs = {
        "story_id": _nonempty_str(request["story_id"], "story_id"),
        "story_revision": request["story_revision"],
        "criteria": criteria,
        "permitted_write_scope": permitted_scope,
        "permitted_effects": permitted_effects,
        "required_capabilities": required_caps,
        "data_restrictions": data_restrictions,
        "task_complexity": complexity,
        "allow_live_routes": allow_live_routes,
        "min_expected_effectiveness": min_eff,
        "allow_live_routes": allow_live_routes,
        "budget": {"max_cost_units": max_cost_units, "max_attempts": max_attempts},
        "escalation_policy": {
            "permitted": esc_raw["permitted"],
            "max_escalations": max_escalations,
            "allowed_route_ids": list(allowed_esc_routes),
            "require_known_cessation": True,
            "require_fresh_authorization": True,
        },
        "routes_snapshot_sha256": routes_sha256,
    }
    eligibility_inputs_sha256 = digest(eligibility_inputs)

    evaluated: list[tuple[dict[str, Any], list[str], int, str]] = []
    for route in routes_doc["routes"]:
        reasons, eff_cost, cost_basis = _evaluate_route(
            route,
            required_capabilities=required_caps,
            data_restrictions=data_restrictions,
            max_cost_units=max_cost_units,
            min_expected_effectiveness=min_eff,
            allow_live_routes=allow_live_routes,
        )
        evaluated.append((route, reasons, eff_cost, cost_basis))

    eligible = [item for item in evaluated if not item[1]]
    eligible.sort(key=lambda item: _rank_key(complexity, item[0], item[2], item[3]))
    rank_by_id = {item[0]["route_id"]: idx + 1 for idx, item in enumerate(eligible)}

    ranking: list[dict[str, Any]] = []
    for route, reasons, eff_cost, cost_basis in evaluated:
        ranking.append({
            "route_id": route["route_id"],
            "eligible": not reasons,
            "disqualification_reasons": reasons,
            "expected_effectiveness": route["expected_effectiveness"],
            "effective_cost_units": eff_cost,
            "cost_basis": cost_basis,
            "health": route["health"],
            "rank": rank_by_id.get(route["route_id"]),
        })

    if eligible:
        chosen, _, chosen_cost, chosen_basis = eligible[0]
        selected_route: dict[str, Any] | None = {
            **chosen,
            "qualified": True,
            "cost_basis": chosen_basis,
        }
        state = "selected"
        selection_reason = (
            f"Selected route {chosen['route_id']!r} ({chosen['provider']}/{chosen['model']} via {chosen['harness']}) "
            f"for {complexity} story: health={chosen['health']}, effectiveness={chosen['expected_effectiveness']}, "
            f"{chosen_basis}_cost={chosen_cost} <= budget={max_cost_units}."
        )
        refusal = None
    else:
        all_reasons = sorted({reason for item in evaluated for reason in item[1]})
        selected_route = None
        state = "refused"
        selection_reason = f"Refused story routing: no qualified route eligible ({', '.join(all_reasons)})."
        refusal = {
            "code": "no_qualified_route",
            "message": f"No qualified route satisfies story constraints ({', '.join(all_reasons)}).",
            "dispatches_attempted": 0,
            "reasons": all_reasons,
        }

    record: dict[str, Any] = {
        "schema": ROUTING_SCHEMA,
        "run_id": run_id,
        "operation_key": op_key,
        "workflow_id": _nonempty_str(request["workflow_id"], "workflow_id"),
        "story_id": _nonempty_str(request["story_id"], "story_id"),
        "story_revision": request["story_revision"],
        "task_id": _nonempty_str(request["task_id"], "task_id"),
        "state": state,
        "evidence_mode": evidence_mode,
        "publication": None,
        "independently_verified": False,
        "default_mode_changed": False,
        "repository": resolved_repo,
        "base_commit": base_commit,
        "criteria": criteria,
        "permitted_write_scope": permitted_scope,
        "permitted_effects": permitted_effects,
        "required_capabilities": required_caps,
        "data_restrictions": data_restrictions,
        "task_complexity": complexity,
        "allow_live_routes": allow_live_routes,
        "min_expected_effectiveness": min_eff,
        "budget": {
            "max_cost_units": max_cost_units,
            "max_attempts": max_attempts,
            "spent_cost_units": 0,
            "used_attempts": 0,
        },
        "escalation_policy": eligibility_inputs["escalation_policy"],
        "eligibility_inputs_sha256": eligibility_inputs_sha256,
        "routes_snapshot_sha256": routes_sha256,
        "selected_route": selected_route,
        "selection_reason": selection_reason,
        "selection_ranking": ranking,
        "selection_sha256": "0" * 64,
        "attempts": [],
        "active_attempt_id": None,
        "hold": None,
        "candidate": None,
        "refusal": refusal,
    }
    record["selection_sha256"] = _selection_digest(record)
    record_sha = _store_record_blob(store, record)

    with store.transaction() as db:
        existing_req = db.execute("SELECT document FROM settings WHERE name=?", (_select_req_key(run_id),)).fetchone()
        if existing_req is not None:
            meta = loads(existing_req[0])
            if meta.get("request_digest") != req_digest:
                _refuse("story_routing_conflict", f"Run {run_id!r} already bound to different selection inputs.")
            _, prior = _load_state_row(db, store, run_id)  # type: ignore[misc]
            if prior["state"] == "refused":
                _refuse("no_qualified_route", prior["refusal"]["message"])
            return prior | {"replayed": True}
        op_cur = db.execute(
            "INSERT OR IGNORE INTO settings VALUES (?,?)",
            (_SETTING_OP_PREFIX + op_key, canonical_bytes({"run_id": run_id}).decode("utf-8")),
        )
        if op_cur.rowcount == 0:
            op_row = db.execute("SELECT document FROM settings WHERE name=?", (_SETTING_OP_PREFIX + op_key,)).fetchone()
            if loads(op_row[0]).get("run_id") != run_id:
                _refuse("story_routing_conflict", f"operation_key {op_key!r} is already bound to another run.")
        db.execute(
            "INSERT INTO settings VALUES (?,?)",
            (_select_req_key(run_id), canonical_bytes({"request_digest": req_digest}).decode("utf-8")),
        )
        _write_record_cas(db, run_id, record_sha)

    if refusal is not None:
        _refuse("no_qualified_route", refusal["message"])
    return record | {"replayed": False}


def begin_attempt(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Durably reserve one authorized, budgeted attempt with zero scope broadening."""
    _check_keys(request, _BEGIN_REQUIRED, _BEGIN_OPTIONAL, "begin-attempt request")
    screen_sensitive(request)

    run_id = _uuid_str(request["run_id"], "run_id")
    op_key = _nonempty_str(request["operation_key"], "operation_key")
    auth_ref = _nonempty_str(request["authorization_ref"], "authorization_ref")
    route_id = _nonempty_str(request["route_id"], "route_id")
    req_scope = sorted(set(_norm_rel(p, reject_root=True) for p in _str_list(request["permitted_write_scope"], "permitted_write_scope")))
    req_effects = sorted(set(_str_list(request["permitted_effects"], "permitted_effects", allow_empty=True)))
    req_restrictions = sorted(set(_str_list(request["data_restrictions"], "data_restrictions", allow_empty=True)))
    reserved_cost = _nonneg_int(request["reserved_cost_units"], "reserved_cost_units")
    is_escalation = request.get("is_escalation", False)
    if type(is_escalation) is not bool:
        _refuse("story_routing_invalid", "is_escalation must be a boolean.", exit_code=2)
    esc_reason = request.get("escalation_reason")
    if esc_reason is not None:
        esc_reason = _nonempty_str(esc_reason, "escalation_reason")
    explicit_attempt_id = request.get("attempt_id")
    if explicit_attempt_id is not None:
        explicit_attempt_id = _uuid_str(explicit_attempt_id, "attempt_id")

    req_digest = digest(request)

    with store.transaction() as db:
        op_row = db.execute("SELECT document FROM settings WHERE name=?", (_SETTING_ATTEMPT_OP_PREFIX + op_key,)).fetchone()
        if op_row is not None:
            meta = loads(op_row[0])
            if meta.get("run_id") != run_id or meta.get("request_digest") != req_digest:
                _refuse("story_routing_conflict", f"Attempt operation_key {op_key!r} already bound to different inputs.")
            loaded = _load_state_row(db, store, run_id)
            if loaded is None:
                _refuse("story_routing_corrupt", "Persisted story routing record is missing.", exit_code=70)
            _, doc = loaded
            return doc | {"replayed": True, "attempt_id": meta["attempt_id"]}

        loaded = _load_state_row(db, store, run_id)
        if loaded is None:
            _refuse("story_routing_not_found", f"No story routing record found for run {run_id!r}.")
        prior_ref, doc = loaded
        prior_sha = prior_ref["sha256"]

        if doc["state"] == "refused":
            _refuse("no_qualified_route", "Refused story routing cannot dispatch attempts.")
        if doc["state"] == "held_unknown" or (doc["hold"] is not None and not doc["hold"]["reconciled"]):
            _refuse("unknown_dispatch_held", "Unknown dispatch must be reconciled before starting another attempt.")
        if doc["active_attempt_id"] is not None:
            _refuse("active_attempt_exists", "An attempt is already active for this run; duplicate active attempts are forbidden.")
        if doc["state"] == "candidate_frozen":
            _refuse("story_routing_closed", "Candidate is already frozen for this run.")

        # Enforce zero broadening of write scope, effects/permissions, or data access.
        if not _scope_within(req_scope, doc["permitted_write_scope"]):
            _refuse("scope_broadening_forbidden", "Attempt write scope cannot broaden story permitted_write_scope.")
        if not set(req_effects).issubset(set(doc["permitted_effects"])):
            _refuse("permission_broadening_forbidden", "Attempt permitted_effects cannot broaden story permissions.")
        if not set(doc["data_restrictions"]).issubset(set(req_restrictions)):
            _refuse("data_access_broadening_forbidden", "Attempt cannot weaken story data_restrictions.")

        budget = doc["budget"]
        if budget["used_attempts"] + 1 > budget["max_attempts"]:
            _refuse("attempt_limit_exceeded", "Story attempt limit has been exhausted.")
        if budget["spent_cost_units"] + reserved_cost > budget["max_cost_units"]:
            _refuse("cost_budget_exceeded", "Attempt reserved cost exceeds remaining story budget.")

        routes_by_id = _load_routes_snapshot(store, doc["routes_snapshot_sha256"])
        attempts = list(doc["attempts"])
        parent_attempt_id: str | None = None

        if not attempts:
            if is_escalation:
                _refuse("story_routing_invalid", "First attempt cannot be an escalation.", exit_code=2)
            if route_id != doc["selected_route"]["route_id"]:
                _refuse("route_selection_mismatch", "First attempt route_id must match the originally selected route.")
            target_route = doc["selected_route"]
        else:
            if not is_escalation:
                _refuse("escalation_required", "Subsequent attempts require an explicit bounded escalation.")
            policy = doc["escalation_policy"]
            if not policy["permitted"]:
                _refuse("escalation_not_permitted", "Story escalation_policy does not permit escalation.")
            esc_count = sum(1 for item in attempts if item["is_escalation"])
            if esc_count >= policy["max_escalations"]:
                _refuse("escalation_limit_exceeded", "Story escalation limit has been exhausted.")
            prior = attempts[-1]
            if not prior["cessation_known"] or prior["status"] not in ("ceased_failed", "ceased_cancelled"):
                _refuse("prior_attempt_not_ceased", "Escalation requires confirmed cessation of the prior attempt.")
            if route_id not in policy["allowed_route_ids"]:
                _refuse("escalation_route_unauthorized", f"Escalation route {route_id!r} is not explicitly permitted.")
            prior_auths = {item["authorization_ref"] for item in attempts}
            if auth_ref in prior_auths:
                _refuse("fresh_authorization_required", "Escalation requires a fresh authorization_ref.")
            if not esc_reason:
                _refuse("story_routing_invalid", "Escalation requires a non-empty escalation_reason.", exit_code=2)
            target_route = routes_by_id.get(route_id)  # type: ignore[assignment]
            if target_route is None or not target_route["qualified"] or target_route["health"] == "unavailable":
                _refuse("escalation_route_ineligible", f"Escalation route {route_id!r} is not qualified and available.")
            if target_route["route_mode"] == "live_provider" and not doc["allow_live_routes"]:
                _refuse("escalation_route_ineligible", f"Escalation route {route_id!r} uses live_provider which is not enabled.")
            if not set(doc["required_capabilities"]).issubset(set(target_route["capabilities"])):
                _refuse("escalation_route_ineligible", f"Escalation route {route_id!r} lacks required capabilities.")
            if not set(req_restrictions).issubset(set(target_route["data_policy_tags"])):
                _refuse("escalation_route_ineligible", f"Escalation route {route_id!r} violates data restrictions.")
            parent_attempt_id = prior["attempt_id"]

        attempt_id = explicit_attempt_id or str(uuid.uuid4())
        if any(item["attempt_id"] == attempt_id for item in attempts):
            _refuse("story_routing_conflict", f"attempt_id {attempt_id!r} already exists on this run.")

        attempt = {
            "attempt_number": len(attempts) + 1,
            "attempt_id": attempt_id,
            "operation_key": op_key,
            "route_id": target_route["route_id"],
            "provider": target_route["provider"],
            "effective_model": target_route["model"],
            "effective_profile": target_route["profile_id"],
            "harness": target_route["harness"],
            "authorization_ref": auth_ref,
            "parent_attempt_id": parent_attempt_id,
            "is_escalation": is_escalation,
            "escalation_reason": esc_reason if is_escalation else None,
            "reserved_cost_units": reserved_cost,
            "actual_cost_units": None,
            "status": "active",
            "cessation_known": False,
            "cessation_evidence_sha256": None,
            "permitted_write_scope": req_scope,
            "permitted_effects": req_effects,
            "data_restrictions": req_restrictions,
            "dispatch_sha256": None,
            "result_sha256": None,
        }
        attempts.append(attempt)
        updated = dict(doc)
        updated["state"] = "dispatched"
        updated["attempts"] = attempts
        updated["active_attempt_id"] = attempt_id
        updated["budget"] = {
            "max_cost_units": budget["max_cost_units"],
            "max_attempts": budget["max_attempts"],
            "spent_cost_units": budget["spent_cost_units"] + reserved_cost,
            "used_attempts": budget["used_attempts"] + 1,
        }

    new_sha = _store_record_blob(store, updated)
    with store.transaction() as db:
        op_row = db.execute("SELECT document FROM settings WHERE name=?", (_SETTING_ATTEMPT_OP_PREFIX + op_key,)).fetchone()
        if op_row is not None:
            meta = loads(op_row[0])
            if meta.get("run_id") != run_id or meta.get("request_digest") != req_digest:
                _refuse("story_routing_conflict", f"Attempt operation_key {op_key!r} already bound to different inputs.")
            loaded_now = _load_state_row(db, store, run_id)
            if loaded_now is None:
                _refuse("story_routing_corrupt", "Persisted story routing record is missing.", exit_code=70)
            _, doc_now = loaded_now
            return doc_now | {"replayed": True, "attempt_id": meta["attempt_id"]}
        cur_row = _load_state_row(db, store, run_id)
        if cur_row is None or cur_row[0]["sha256"] != prior_sha:
            _refuse("story_routing_conflict", "Story routing state changed concurrently during begin-attempt.")
        db.execute(
            "INSERT INTO settings VALUES (?,?)",
            (
                _SETTING_ATTEMPT_OP_PREFIX + op_key,
                canonical_bytes({"run_id": run_id, "attempt_id": attempt_id, "request_digest": req_digest}).decode("utf-8"),
            ),
        )
        _write_record_cas(db, run_id, new_sha)
    return updated | {"replayed": False, "attempt_id": attempt_id}


def record_outcome(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Record confirmed completion, confirmed cessation, or hold an unknown dispatch."""
    _check_keys(request, _OUTCOME_REQUIRED, _OUTCOME_OPTIONAL, "record-outcome request")
    screen_sensitive(request)

    run_id = _uuid_str(request["run_id"], "run_id")
    attempt_id = _uuid_str(request["attempt_id"], "attempt_id")
    outcome = request["outcome"]
    if outcome not in ("completed", "ceased_failed", "ceased_cancelled", "unknown"):
        _refuse("story_routing_invalid", f"Unsupported outcome {outcome!r}.", exit_code=2)

    actual_cost = request.get("actual_cost_units")
    if actual_cost is not None:
        actual_cost = _nonneg_int(actual_cost, "actual_cost_units")
    cess_sha = request.get("cessation_evidence_sha256")
    if cess_sha is not None:
        cess_sha = _hex(cess_sha, _HEX64, "cessation_evidence_sha256")
    dispatch_sha = request.get("dispatch_sha256")
    if dispatch_sha is not None:
        dispatch_sha = _hex(dispatch_sha, _HEX64, "dispatch_sha256")
    result_sha = request.get("result_sha256")
    if result_sha is not None:
        result_sha = _hex(result_sha, _HEX64, "result_sha256")
    hold_reason = request.get("hold_reason")
    if hold_reason is not None:
        hold_reason = _nonempty_str(hold_reason, "hold_reason")

    if outcome in ("ceased_failed", "ceased_cancelled") and cess_sha is None:
        _refuse("story_routing_invalid", "Ceased outcome requires cessation_evidence_sha256.", exit_code=2)
    if outcome == "completed" and (dispatch_sha is None or result_sha is None or cess_sha is None):
        _refuse(
            "story_routing_invalid",
            "Completed outcome requires dispatch_sha256, result_sha256, and cessation_evidence_sha256.",
            exit_code=2,
        )

    with store.transaction() as db:
        loaded = _load_state_row(db, store, run_id)
        if loaded is None:
            _refuse("story_routing_not_found", f"No story routing record found for run {run_id!r}.")
        prior_ref, doc = loaded
        prior_sha = prior_ref["sha256"]
        attempts = [dict(item) for item in doc["attempts"]]
        idx = next((i for i, item in enumerate(attempts) if item["attempt_id"] == attempt_id), None)
        if idx is None:
            _refuse("story_routing_not_found", f"Attempt {attempt_id!r} not found on run {run_id!r}.")
        target = attempts[idx]

        # Idempotent replay check when the attempt already holds the exact recorded outcome.
        if target["status"] == outcome:
            if (
                target["actual_cost_units"] == actual_cost
                and target["cessation_evidence_sha256"] == cess_sha
                and target["dispatch_sha256"] == dispatch_sha
                and target["result_sha256"] == result_sha
            ):
                return doc | {"replayed": True}
            _refuse("story_routing_conflict", f"Attempt {attempt_id!r} already recorded a different outcome.")

        if doc["active_attempt_id"] != attempt_id or target["status"] != "active":
            _refuse("story_routing_conflict", f"Attempt {attempt_id!r} is not the active attempt.")

        updated = dict(doc)
        budget = dict(doc["budget"])
        if actual_cost is not None:
            budget["spent_cost_units"] = max(0, budget["spent_cost_units"] - target["reserved_cost_units"] + actual_cost)
            target["actual_cost_units"] = actual_cost
        target["dispatch_sha256"] = dispatch_sha
        target["result_sha256"] = result_sha
        target["cessation_evidence_sha256"] = cess_sha

        if outcome == "unknown":
            target["status"] = "unknown"
            target["cessation_known"] = False
            updated["state"] = "held_unknown"
            updated["hold"] = {
                "code": "unknown_dispatch",
                "attempt_id": attempt_id,
                "reason": hold_reason or "Dispatch outcome is unknown; hold and reconcile before any further attempt.",
                "dispatch_sha256": dispatch_sha,
                "reconciled": False,
                "reconciliation_operation_key": None,
                "resolution": None,
                "cessation_evidence_sha256": None,
            }
        elif outcome == "completed":
            target["status"] = "completed"
            target["cessation_known"] = True
            updated["state"] = "attempt_completed"
            updated["active_attempt_id"] = None
        else:
            target["status"] = outcome
            target["cessation_known"] = True
            updated["state"] = "ceased"
            updated["active_attempt_id"] = None

        attempts[idx] = target
        updated["attempts"] = attempts
        updated["budget"] = budget

    new_sha = _store_record_blob(store, updated)
    with store.transaction() as db:
        cur_row = _load_state_row(db, store, run_id)
        if cur_row is None or cur_row[0]["sha256"] != prior_sha:
            _refuse("story_routing_conflict", "Story routing state changed concurrently during record-outcome.")
        _write_record_cas(db, run_id, new_sha)
    return updated | {"replayed": False}


def reconcile_dispatch(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Reconcile a held unknown dispatch using explicit cessation/completion evidence."""
    _check_keys(request, _RECONCILE_REQUIRED, _RECONCILE_OPTIONAL, "reconcile request")
    screen_sensitive(request)

    run_id = _uuid_str(request["run_id"], "run_id")
    op_key = _nonempty_str(request["operation_key"], "operation_key")
    attempt_id = _uuid_str(request["attempt_id"], "attempt_id")
    resolution = request["resolution"]
    if resolution not in ("confirmed_ceased_failed", "confirmed_ceased_cancelled", "confirmed_completed"):
        _refuse("story_routing_invalid", f"Unsupported resolution {resolution!r}.", exit_code=2)
    cess_sha = _hex(request["cessation_evidence_sha256"], _HEX64, "cessation_evidence_sha256")
    actual_cost = request.get("actual_cost_units")
    if actual_cost is not None:
        actual_cost = _nonneg_int(actual_cost, "actual_cost_units")
    result_sha = request.get("result_sha256")
    if result_sha is not None:
        result_sha = _hex(result_sha, _HEX64, "result_sha256")
    if resolution == "confirmed_completed" and result_sha is None:
        _refuse("story_routing_invalid", "confirmed_completed requires result_sha256.", exit_code=2)

    req_digest = digest(request)

    with store.transaction() as db:
        op_row = db.execute("SELECT document FROM settings WHERE name=?", (_SETTING_RECONCILE_OP_PREFIX + op_key,)).fetchone()
        if op_row is not None:
            meta = loads(op_row[0])
            if meta.get("run_id") != run_id or meta.get("request_digest") != req_digest:
                _refuse("story_routing_conflict", f"Reconciliation operation_key {op_key!r} bound to different inputs.")
            loaded = _load_state_row(db, store, run_id)
            if loaded is None:
                _refuse("story_routing_corrupt", "Persisted story routing record is missing.", exit_code=70)
            _, doc = loaded
            return doc | {"replayed": True}

        loaded = _load_state_row(db, store, run_id)
        if loaded is None:
            _refuse("story_routing_not_found", f"No story routing record found for run {run_id!r}.")
        prior_ref, doc = loaded
        prior_sha = prior_ref["sha256"]
        hold = doc["hold"]
        if doc["state"] != "held_unknown" or hold is None or hold["reconciled"] or hold["attempt_id"] != attempt_id:
            _refuse("story_routing_conflict", "No matching unreconciled unknown dispatch hold exists for this attempt.")

        attempts = [dict(item) for item in doc["attempts"]]
        idx = next((i for i, item in enumerate(attempts) if item["attempt_id"] == attempt_id), None)
        if idx is None:
            _refuse("story_routing_corrupt", "Held attempt is missing from attempt history.", exit_code=70)
        target = attempts[idx]
        budget = dict(doc["budget"])
        if actual_cost is not None:
            budget["spent_cost_units"] = max(0, budget["spent_cost_units"] - target["reserved_cost_units"] + actual_cost)
            target["actual_cost_units"] = actual_cost
        if result_sha is not None:
            target["result_sha256"] = result_sha
        target["cessation_known"] = True
        target["cessation_evidence_sha256"] = cess_sha
        if resolution == "confirmed_completed":
            target["status"] = "completed"
            next_state = "attempt_completed"
        elif resolution == "confirmed_ceased_cancelled":
            target["status"] = "ceased_cancelled"
            next_state = "ceased"
        else:
            target["status"] = "ceased_failed"
            next_state = "ceased"
        attempts[idx] = target

        updated = dict(doc)
        updated["state"] = next_state
        updated["attempts"] = attempts
        updated["active_attempt_id"] = None
        updated["budget"] = budget
        updated["hold"] = {
            **hold,
            "reconciled": True,
            "reconciliation_operation_key": op_key,
            "resolution": resolution,
            "cessation_evidence_sha256": cess_sha,
        }

    new_sha = _store_record_blob(store, updated)
    with store.transaction() as db:
        op_row = db.execute("SELECT document FROM settings WHERE name=?", (_SETTING_RECONCILE_OP_PREFIX + op_key,)).fetchone()
        if op_row is not None:
            meta = loads(op_row[0])
            if meta.get("run_id") != run_id or meta.get("request_digest") != req_digest:
                _refuse("story_routing_conflict", f"Reconciliation operation_key {op_key!r} bound to different inputs.")
            loaded_now = _load_state_row(db, store, run_id)
            if loaded_now is None:
                _refuse("story_routing_corrupt", "Persisted story routing record is missing.", exit_code=70)
            _, doc_now = loaded_now
            return doc_now | {"replayed": True}
        cur_row = _load_state_row(db, store, run_id)
        if cur_row is None or cur_row[0]["sha256"] != prior_sha:
            _refuse("story_routing_conflict", "Story routing state changed concurrently during reconcile.")
        db.execute(
            "INSERT INTO settings VALUES (?,?)",
            (
                _SETTING_RECONCILE_OP_PREFIX + op_key,
                canonical_bytes({"run_id": run_id, "request_digest": req_digest}).decode("utf-8"),
            ),
        )
        _write_record_cas(db, run_id, new_sha)
    return updated | {"replayed": False}


def dispatch_attempt(
    store: Any,
    begin_request: dict[str, Any],
    *,
    runner: Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    """Execute one bounded attempt via an offline provider double without duplicate dispatches."""
    begun = begin_attempt(store, begin_request)
    attempt_id = begun["attempt_id"]
    if begun.get("replayed"):
        # Never re-invoke the provider on replay or crash-resume.
        return begun

    attempt = next(item for item in begun["attempts"] if item["attempt_id"] == attempt_id)
    packet = {
        "run_id": begun["run_id"],
        "attempt_id": attempt_id,
        "attempt_number": attempt["attempt_number"],
        "route_id": attempt["route_id"],
        "provider": attempt["provider"],
        "effective_model": attempt["effective_model"],
        "effective_profile": attempt["effective_profile"],
        "harness": attempt["harness"],
        "permitted_write_scope": list(attempt["permitted_write_scope"]),
        "permitted_effects": list(attempt["permitted_effects"]),
        "data_restrictions": list(attempt["data_restrictions"]),
        "reserved_cost_units": attempt["reserved_cost_units"],
        "criteria": list(begun["criteria"]),
        "repository": begun["repository"],
        "base_commit": begun["base_commit"],
    }
    try:
        response = runner(packet)
    except Exception:
        return record_outcome(store, {
            "run_id": begun["run_id"],
            "attempt_id": attempt_id,
            "outcome": "unknown",
            "hold_reason": "Provider raised an uncertain failure; hold and reconcile before retry or escalation.",
        })
    if type(response) is not dict or "outcome" not in response:
        return record_outcome(store, {
            "run_id": begun["run_id"],
            "attempt_id": attempt_id,
            "outcome": "unknown",
            "hold_reason": "Provider returned a malformed response; hold and reconcile before retry or escalation.",
        })
    outcome_req: dict[str, Any] = {
        "run_id": begun["run_id"],
        "attempt_id": attempt_id,
        "outcome": response["outcome"],
    }
    for key in ("actual_cost_units", "cessation_evidence_sha256", "dispatch_sha256", "result_sha256", "hold_reason"):
        if key in response and response[key] is not None:
            outcome_req[key] = response[key]
    return record_outcome(store, outcome_req)


def freeze_candidate(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Freeze the exact committed candidate and record provenance (publication stays null)."""
    _check_keys(request, _FREEZE_REQUIRED, frozenset(), "freeze request")
    screen_sensitive(request)

    run_id = _uuid_str(request["run_id"], "run_id")
    op_key = _nonempty_str(request["operation_key"], "operation_key")
    attempt_id = _uuid_str(request["attempt_id"], "attempt_id")
    commit = _hex(request["commit"], _HEX40, "commit")
    proposal_sha256 = _hex(request["proposal_sha256"], _HEX64, "proposal_sha256")
    req_digest = digest(request)

    with store.transaction() as db:
        loaded = _load_state_row(db, store, run_id)
        if loaded is None:
            _refuse("story_routing_not_found", f"No story routing record found for run {run_id!r}.")
        ref, doc = loaded
        if doc["state"] == "candidate_frozen":
            if ref.get("freeze_request_digest") == req_digest:
                return doc | {"replayed": True}
            _refuse("story_routing_conflict", "Candidate is already frozen with different inputs.")
        if doc["state"] != "attempt_completed":
            _refuse("story_routing_not_ready", "Freezing requires a completed, reconciled attempt with no active hold.")
        if doc["hold"] is not None and not doc["hold"]["reconciled"]:
            _refuse("unknown_dispatch_held", "Unreconciled dispatch hold prevents freezing.")
        if doc["active_attempt_id"] is not None:
            _refuse("active_attempt_exists", "Cannot freeze while an attempt is still active.")
        attempt = next((item for item in doc["attempts"] if item["attempt_id"] == attempt_id), None)
        if attempt is None or attempt["status"] != "completed" or not attempt["cessation_known"]:
            _refuse("story_routing_not_ready", "Freeze attempt_id must refer to a completed attempt with known cessation.")

    tree_sha, diff_sha256, changed_paths, postimages = _verify_and_extract_changes(
        doc["repository"], doc["base_commit"], commit, attempt["permitted_write_scope"]
    )
    if proposal_sha256 == diff_sha256:
        _refuse("digest_collision", "proposal_sha256 and diff_sha256 must remain distinct.")

    checks = request["developer_check_results"]
    if type(checks) is not list or not checks:
        _refuse("developer_checks_incomplete", "developer_check_results must be a non-empty list.")
    seen_checks: set[str] = set()
    normalized_checks: list[dict[str, Any]] = []
    for item in checks:
        _check_keys(item, frozenset({"check_id", "passed", "evidence_sha256", "run_id", "commit", "tree"}), frozenset(), "developer check")
        cid = _nonempty_str(item["check_id"], "check_id")
        if cid in seen_checks:
            _refuse("story_routing_invalid", f"Duplicate developer check {cid!r}.", exit_code=2)
        if item["run_id"] != run_id or item["commit"] != commit or item["tree"] != tree_sha:
            _refuse("developer_check_unbound", f"Developer check {cid!r} is not bound to this run/commit/tree.")
        if item["passed"] is not True:
            _refuse("developer_check_failed", f"Developer check {cid!r} did not pass.")
        seen_checks.add(cid)
        normalized_checks.append({
            "check_id": cid,
            "passed": True,
            "evidence_sha256": _hex(item["evidence_sha256"], _HEX64, "evidence_sha256"),
            "run_id": run_id,
            "commit": commit,
            "tree": tree_sha,
        })

    # Reconstruct escalation chain from root to winning attempt.
    by_id = {item["attempt_id"]: item for item in doc["attempts"]}
    chain: list[str] = []
    cursor: str | None = attempt_id
    while cursor is not None:
        chain.append(cursor)
        cursor = by_id[cursor]["parent_attempt_id"]
    chain.reverse()

    candidate_body: dict[str, Any] = {
        "commit": commit,
        "tree": tree_sha,
        "diff_sha256": diff_sha256,
        "proposal_sha256": proposal_sha256,
        "changed_paths": changed_paths,
        "observed_postimages": postimages,
        "developer_check_results": sorted(normalized_checks, key=lambda c: c["check_id"]),
        "provenance": {
            "attempt_id": attempt_id,
            "route_id": attempt["route_id"],
            "provider": attempt["provider"],
            "effective_model": attempt["effective_model"],
            "effective_profile": attempt["effective_profile"],
            "harness": attempt["harness"],
            "eligibility_inputs_sha256": doc["eligibility_inputs_sha256"],
            "selection_reason": doc["selection_reason"],
            "escalation_chain": chain,
            "total_cost_units": doc["budget"]["spent_cost_units"],
            "total_attempts": doc["budget"]["used_attempts"],
            "evidence_mode": doc["evidence_mode"],
        },
        "review_required": True,
        "qa_required": True,
    }
    candidate_body["frozen_sha256"] = digest(candidate_body)

    updated = dict(doc)
    updated["state"] = "candidate_frozen"
    updated["publication"] = None
    updated["independently_verified"] = False
    updated["candidate"] = candidate_body
    new_sha = _store_record_blob(store, updated)

    with store.transaction() as db:
        loaded = _load_state_row(db, store, run_id)
        if loaded is None:
            _refuse("story_routing_not_found", f"No story routing record found for run {run_id!r}.")
        ref, current = loaded
        if current["state"] == "candidate_frozen":
            if ref.get("freeze_request_digest") == req_digest:
                return current | {"replayed": True}
            _refuse("story_routing_conflict", "Candidate is already frozen with different inputs.")
        if current["state"] != "attempt_completed" or current["active_attempt_id"] is not None:
            _refuse("story_routing_conflict", "Story routing state changed before freeze completed.")
        _write_record_cas(
            db,
            run_id,
            new_sha,
            extra_meta={"freeze_request_digest": req_digest, "freeze_operation_key": op_key},
        )
    return updated | {"replayed": False}


def read_story_routing(store: Any, *, run_id: str) -> dict[str, Any]:
    """Read back the latest durable story routing state after restart without dispatch."""
    run_id = _uuid_str(run_id, "run_id")
    doc = _load_record(store, run_id)
    if doc is None:
        _refuse("story_routing_not_found", f"No story routing record found for run {run_id!r}.")
    return doc


def route_story(store: Any, phase: str, *, request: dict[str, Any] | None = None, run_id: str | None = None) -> dict[str, Any]:
    if phase == "read":
        if not run_id:
            _refuse("invalid_cli", "story-routing read requires --run-id.", exit_code=2)
        return read_story_routing(store, run_id=run_id)
    if request is None:
        _refuse("invalid_cli", f"story-routing {phase} requires --request.", exit_code=2)
    if phase == "select":
        return select_route(store, request)
    if phase == "begin-attempt":
        return begin_attempt(store, request)
    if phase == "record-outcome":
        return record_outcome(store, request)
    if phase == "reconcile":
        return reconcile_dispatch(store, request)
    if phase == "freeze":
        return freeze_candidate(store, request)
    _refuse("invalid_cli", f"Unsupported story-routing phase: {phase!r}.", exit_code=2)
