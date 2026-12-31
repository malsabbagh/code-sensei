"""Configurable staged standalone implementation workflow contracts and durable orchestration.

Refines standalone implementation into separately configurable stages:
``CodeTaskInput/v1`` -> ``PreparedTask/v1`` -> ``ImplementationPlanner`` ->
``Coder`` -> ``SelfReviewer``.

Target contract/orchestration layer only:
- Does NOT claim live multi-agent vendor qualification.
- Does NOT enable hidden fallback when a resolved stage route is unavailable or unqualified.
- Does NOT accumulate growing chat history across calls or repair/retry attempts.
- ``WorkerProposal/v1`` claims are never evidence (``claims_are_evidence: False``).
- ``RepairFindings/v1`` is internal repair guidance only and never substitutes for
  independent ``ReviewSensei`` or ``QASensei`` verification.
- Persists durably in ``Store`` via ``put_blob`` + ``settings`` without altering
  SQLite ``user_version=13``.
"""
from __future__ import annotations

import copy
import functools
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from importlib import resources
from pathlib import PurePosixPath
from typing import Any, Callable

from jsonschema import Draft202012Validator

from .errors import CodeSenseiError
from .staged_api import API_ROUTES, validate_api_route
from .staged_cli_contract import CLI_PROFILES, validate_cli_contract
from .staged_evidence import (
    MAX_RETAINED_SOURCE_BYTES, StageInputBudget, capacity_error, project_source_batches, projected_utf8_pages, stage_budget, wire_digest,
)
from .llm_routing import (
    OPERATION_FIELDS, STAGED_ROLE_IDS, CodeRouteOverrides, SelectedRoute, require_staged_adapter, route_fields, staged_native_effort,
)
from .sanitization import SanitizationSession
from .validation import (
    MAX_DOCUMENT_BYTES, MAX_STAGE_WIRE_BYTES, bounded_stage_wire_size, canonical_bytes, digest, loads, loads_stage_wire,
    screen_sensitive, screen_sensitive_text, stage_projection_digest, stage_wire_bytes,
    validate_stage_shape,
)

STAGE_CONFIG_SCHEMA = "sensei.code.staged-workflow-config/1"
STAGE_CONFIG_SCHEMA_V2 = "sensei.code.staged-workflow-config/2"
STATUS_SCHEMA = "sensei.code.staged-workflow-status/1"
CODE_TASK_INPUT_SCHEMAS = frozenset({"sensei.code.code-task-input/1", "CodeTaskInput/v1"})
PREPARED_TASK_SCHEMA = "sensei.code.prepared-task/1.0"
PLANNER_INPUT_SCHEMA = "sensei.code.implementation-planner-input/1.0"
IMPLEMENTATION_PLAN_SCHEMA = "sensei.code.implementation-plan/1.0"
CODER_INPUT_SCHEMA = "sensei.code.coder-input/1.0"
WORKER_PROPOSAL_SCHEMA = "sensei.code.worker-proposal/1.0"
SELF_REVIEWER_INPUT_SCHEMA = "sensei.code.self-reviewer-input/1.0"
REPAIR_FINDINGS_SCHEMA = "sensei.code.repair-findings/1.0"
ADVISORY_INPUT_SCHEMA = "sensei.code.advisory-input/1.0"
ASSERTION_JSON_EVIDENCE_SCHEMA = "sensei.code.assertion-json-evidence/1.0"
ADVISORY_OUTPUT_SCHEMA = "sensei.code.advisory-output/1.0"

_ADVICE_ITEM_KEYS = frozenset({
    "specialist_id",
    "status",
    "artifact_id",
    "artifact_digest",
    "summary",
    "notes",
    "risks",
    "constraints",
    "questions",
    "limitations",
})
_ADVICE_STATUSES = frozenset({"completed", "absent_optional"})
_ADVISORY_PAYLOAD_ALLOWED_KEYS = frozenset({
    "specialist_id",
    "role",
    "before",
    "deliver_to",
    "reads",
    "projected_reads",
    "prompt_version",
    "qualified_skills",
    "chat_history_included",
})
_ADVICE_CONSUMER_PORTS = frozenset({
    "ImplementationPlanner.advice",
    "Coder.advice",
    "SelfReviewer.advice",
})

STAGES = ("ImplementationPlanner", "Coder", "SelfReviewer")
ALL_STAGE_NAMES = ("PreparedTask", *STAGES)

_STAGE_INPUT_SCHEMAS = {
    "ImplementationPlanner": {1: PLANNER_INPUT_SCHEMA, 2: "sensei.code.implementation-planner-input/2.0"},
    "Coder": {1: CODER_INPUT_SCHEMA, 2: "sensei.code.coder-input/2.0"},
    "SelfReviewer": {1: SELF_REVIEWER_INPUT_SCHEMA, 2: "sensei.code.self-reviewer-input/2.0"},
    "Advisory": {1: ADVISORY_INPUT_SCHEMA, 2: "sensei.code.advisory-input/2.0"},
}
_STAGE_OUTPUT_SCHEMAS = {
    "PreparedTask": PREPARED_TASK_SCHEMA,
    "ImplementationPlanner": IMPLEMENTATION_PLAN_SCHEMA,
    "Coder": WORKER_PROPOSAL_SCHEMA,
    "SelfReviewer": REPAIR_FINDINGS_SCHEMA,
}
_DEPENDENTS: dict[str, tuple[str, ...]] = {
    "PreparedTask": ("ImplementationPlanner", "Coder", "SelfReviewer"),
    "ImplementationPlanner": ("Coder", "SelfReviewer"),
    "Coder": ("SelfReviewer",),
    "SelfReviewer": (),
}
_REQUIRED_UPSTREAMS: dict[str, tuple[str, ...]] = {
    "PreparedTask": (),
    "ImplementationPlanner": ("PreparedTask",),
    "Coder": ("PreparedTask", "ImplementationPlanner"),
    "SelfReviewer": ("PreparedTask",),
}
_OPTIONAL_UPSTREAMS: dict[str, tuple[str, ...]] = {
    "PreparedTask": (),
    "ImplementationPlanner": (),
    "Coder": ("SelfReviewer",),
    "SelfReviewer": ("ImplementationPlanner", "Coder"),
}

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEALTH_VALUES = frozenset({"healthy", "degraded", "unavailable"})
_ROUTE_MODES = frozenset({"deterministic_local", "live_provider"})
_FORBIDDEN_HISTORY_KEYS = frozenset({
    "chat_history",
    "messages",
    "conversation_history",
    "prior_turns",
})
_SETTING_STATE_PREFIX = "staged-workflow-v1:"
_SETTING_OP_PREFIX = "staged-workflow-op:"

_NON_SUBSTITUTION_LIMITATION = (
    "SelfReviewer findings are internal repair guidance only and do not substitute "
    "for independent ReviewSensei or QASensei."
)
_NO_LIVE_QUAL_LIMITATION = (
    "Staged workflow records contract/orchestration evidence only and does not claim "
    "live multi-agent vendor qualification."
)

_TASK_INPUT_REQUIRED = frozenset({
    "run_id",
    "repository",
    "base_commit",
    "story_id",
    "goal",
    "acceptance_criteria",
    "permitted_write_scope",
})
_TASK_INPUT_OPTIONAL = frozenset({
    "schema",
    "story_revision",
    "non_goals",
    "read_scope",
    "permitted_effects",
    "data_restrictions",
    "developer_checks",
    "constraints",
    "method_version",
    "requested_route",
    "observed_route",
    "qualified_skills",
    "sanitizer",
    "limitations",
})

_SNIPPET_REQUIRED = frozenset({"path", "content"})
_SNIPPET_OPTIONAL = frozenset({"sha256"})
_SKILL_KEYS = frozenset({"skill_id", "version", "sha256"})
_DIAGNOSTIC_KEYS = frozenset({"diagnostic_id", "check_id", "summary", "path", "line", "excerpt"})
_CLAIMED_OUTCOME_KEYS = frozenset({"criterion_id", "claim", "evidence_ref"})
_CLAIMED_EFFECT_KEYS = frozenset({"effect", "target", "status"})

_PLAN_PREP_FIELDS = (
    "goal",
    "non_goals",
    "acceptance_criteria",
    "permitted_write_scope",
    "read_scope",
    "constraints",
    "developer_checks",
)
_CODER_PREP_FIELDS = (
    "goal",
    "acceptance_criteria",
    "permitted_write_scope",
)
_SELF_REVIEW_PREP_FIELDS = (
    "goal",
    "non_goals",
    "acceptance_criteria",
    "permitted_write_scope",
    "permitted_effects",
    "data_restrictions",
    "developer_checks",
    "constraints",
)
_STEP_ALLOWED_KEYS = ("step_id", "order", "description", "target_paths", "verification_checks")
_FINDING_ALLOWED_KEYS = ("finding_id", "severity", "path", "line", "message", "step_id", "blocking")

_ENVELOPE_REQUIRED_KEYS = frozenset({
    "schema",
    "stage",
    "subject",
    "request_digest",
    "upstream",
    "payload",
})

_PROJECT_ALLOWED_KWARGS = {
    "ImplementationPlanner": frozenset({
        "prepared_task",
        "source_snippets",
        "qualified_skills",
        "prompt_version",
        "advice",
    }),
    "Coder": frozenset({
        "prepared_task",
        "implementation_plan",
        "selected_step_ids",
        "read_context",
        "writable_outputs",
        "qualified_skills",
        "attempt_id",
        "repair_findings",
        "targeted_diagnostic",
        "method_refs",
        "prompt_version",
        "advice",
    }),
    "SelfReviewer": frozenset({
        "prepared_task",
        "actual_diff",
        "candidate_commit",
        "claimed_outcomes",
        "claimed_effects",
        "read_context",
        "qualified_skills",
        "prompt_version",
        "advice",
    }),
}

_PAYLOAD_ALLOWED_KEYS = {
    "ImplementationPlanner": frozenset({
        "prompt_version",
        "qualified_skills",
        "chat_history_included",
        *_PLAN_PREP_FIELDS,
        "source_snippets",
        "advice",
    }),
    "Coder": frozenset({
        "prompt_version",
        "qualified_skills",
        "chat_history_included",
        "attempt_id",
        *_CODER_PREP_FIELDS,
        "selected_steps",
        "read_context",
        "writable_outputs",
        "method_refs",
        "repair_findings",
        "targeted_diagnostic",
        "advice",
    }),
    "SelfReviewer": frozenset({
        "prompt_version",
        "qualified_skills",
        "chat_history_included",
        "goal",
        "non_goals",
        "acceptance_criteria",
        "permitted_write_scope",
        "permitted_effects",
        "data_restrictions",
        "developer_checks",
        "constraints",
        "actual_diff",
        "actual_diff_sha256",
        "candidate_commit",
        "claimed_outcomes",
        "claimed_effects",
        "read_context",
        "advice",
    }),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _refuse(code: str, message: str, exit_code: int = 3) -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _reject_floats_and_non_json(value: Any) -> None:
    canonical_bytes(value)


def _reject_forbidden_history(value: Any, *, label: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if type(key) is str and key in _FORBIDDEN_HISTORY_KEYS:
                _refuse(
                    "stage_projection_invalid",
                    f"Forbidden chat-history field {key!r} is rejected in {label}.",
                    exit_code=2,
                )
            _reject_forbidden_history(item, label=label)
    elif isinstance(value, list):
        for item in value:
            _reject_forbidden_history(item, label=label)


def _nonempty_str(value: Any, field: str, *, code: str = "stage_projection_invalid") -> str:
    if type(value) is not str or not value.strip():
        _refuse(code, f"{field} must be a non-empty string.", exit_code=2)
    return value


def _hex(value: Any, pattern: re.Pattern[str], field: str, *, code: str = "stage_projection_invalid") -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        _refuse(code, f"{field} has an invalid digest format.", exit_code=2)
    return value


def _uuid_str(value: Any, field: str, *, code: str = "stage_projection_invalid") -> str:
    text = _nonempty_str(value, field, code=code)
    try:
        parsed = str(uuid.UUID(text))
    except ValueError:
        _refuse(code, f"{field} must be a canonical UUID string.", exit_code=2)
    if parsed != text:
        _refuse(code, f"{field} must be a canonical UUID string.", exit_code=2)
    return text


def _str_list(value: Any, field: str, *, allow_empty: bool = False, code: str = "stage_projection_invalid") -> list[str]:
    if type(value) is not list or (not allow_empty and not value):
        _refuse(code, f"{field} must be a list of strings.", exit_code=2)
    out: list[str] = []
    for item in value:
        if type(item) is not str or (not item.strip() and not allow_empty):
            _refuse(code, f"{field} must contain non-empty strings.", exit_code=2)
        out.append(item)
    return out


def _nonempty_str_list(value: Any, field: str, *, allow_empty: bool = False, code: str = "stage_projection_invalid") -> list[str]:
    if type(value) is not list or (not allow_empty and not value):
        _refuse(code, f"{field} must be a list of non-empty strings.", exit_code=2)
    for item in value:
        if type(item) is not str or not item.strip():
            _refuse(code, f"{field} must contain only non-empty strings.", exit_code=2)
    return list(value)


def _norm_rel(path: Any, field: str, *, reject_root: bool = False, code: str = "stage_projection_invalid") -> str:
    raw = _nonempty_str(path, field, code=code)
    if raw.startswith(("/", "-")) or any(ch in raw for ch in ("\\", "\x00", "\n", "\r")):
        _refuse(code, f"Unsafe relative path in {field}: {raw!r}.", exit_code=2)
    posix = PurePosixPath(raw)
    if posix.is_absolute() or ".." in posix.parts:
        _refuse(code, f"Path escapes repository root in {field}: {raw!r}.", exit_code=2)
    normalized = posix.as_posix().rstrip("/")
    if not normalized or (reject_root and normalized == "."):
        _refuse(code, f"Empty or overbroad path is not allowed in {field}: {raw!r}.", exit_code=2)
    return normalized


def _path_allowed(rel_path: str, allowed_prefixes: list[str]) -> bool:
    return any(p and p != "." and (rel_path == p or rel_path.startswith(p + "/")) for p in allowed_prefixes)


def _check_keys(obj: Any, required: frozenset[str], optional: frozenset[str], label: str, *, code: str = "stage_projection_invalid") -> dict[str, Any]:
    if type(obj) is not dict:
        _refuse(code, f"{label} must be a JSON object.", exit_code=2)
    _reject_forbidden_history(obj, label=label)
    missing = required - set(obj)
    extra = set(obj) - (required | optional)
    if missing or extra:
        _refuse(code, f"Invalid {label} keys (missing={sorted(missing)}, unexpected={sorted(extra)}).", exit_code=2)
    return obj


@functools.lru_cache(maxsize=None)
def _load_schema(filename: str) -> dict[str, Any]:
    raw = resources.files("code_sensei.resources").joinpath("schemas", "v2.14", filename).read_text(encoding="utf-8")
    doc = json.loads(raw)
    Draft202012Validator.check_schema(doc)
    return doc


def _validate_schema(filename: str, document: dict[str, Any], *, code: str = "stage_artifact_invalid") -> dict[str, Any]:
    _reject_floats_and_non_json(document)
    validator = Draft202012Validator(_load_schema(filename))
    error = next(validator.iter_errors(document), None)
    if error is not None:
        location = ".".join(str(p) for p in error.absolute_schema_path)
        _refuse(code, f"Document failed schema {filename} at {location}.", exit_code=2)
    return document


def _normalize_skills(skills: Any, field: str = "qualified_skills", *, code: str = "stage_projection_invalid") -> list[dict[str, str]]:
    if type(skills) not in (list, tuple):
        _refuse(code, f"{field} must be a list or tuple of skill descriptors.", exit_code=2)
    seen: set[str] = set()
    normalized: list[dict[str, str]] = []
    for idx, item in enumerate(skills):
        obj = _check_keys(item, _SKILL_KEYS, frozenset(), f"{field}[{idx}]", code=code)
        skill_id = _nonempty_str(obj["skill_id"], f"{field}[{idx}].skill_id", code=code)
        if skill_id in seen:
            _refuse(code, f"Duplicate skill_id {skill_id!r} in {field}.", exit_code=2)
        seen.add(skill_id)
        normalized.append({
            "skill_id": skill_id,
            "version": _nonempty_str(obj["version"], f"{field}[{idx}].version", code=code),
            "sha256": _hex(obj["sha256"], _HEX64, f"{field}[{idx}].sha256", code=code),
        })
    return sorted(normalized, key=lambda entry: entry["skill_id"])


def _normalize_route(raw: Any, label: str) -> dict[str, Any]:
    if type(raw) is not dict:
        _refuse("stage_route_invalid", f"{label} must be a JSON object.", exit_code=2)
    _reject_forbidden_history(raw, label=label)
    allowed = frozenset({"provider", "model", "route_id", "harness", "profile_id", "route_mode", "qualified", "health", "capabilities", "reasoning", "provider_options", *OPERATION_FIELDS})
    extra = set(raw) - allowed
    if extra or "provider" not in raw or "model" not in raw:
        _refuse("stage_route_invalid", f"Invalid {label} keys (unexpected={sorted(extra)}).", exit_code=2)
    route_mode = raw.get("route_mode", "deterministic_local")
    if type(route_mode) is not str or route_mode not in _ROUTE_MODES:
        _refuse("stage_route_invalid", f"{label}.route_mode is unsupported.", exit_code=2)
    qualified = raw.get("qualified", True)
    if type(qualified) is not bool:
        _refuse("stage_route_invalid", f"{label}.qualified must be a boolean.", exit_code=2)
    health = raw.get("health", "healthy")
    if type(health) is not str or health not in _HEALTH_VALUES:
        _refuse("stage_route_invalid", f"{label}.health is unsupported.", exit_code=2)
    caps = _nonempty_str_list(raw.get("capabilities", []), f"{label}.capabilities", allow_empty=True, code="stage_route_invalid")
    provider = _nonempty_str(raw["provider"], f"{label}.provider", code="stage_route_invalid")
    model = _nonempty_str(raw["model"], f"{label}.model", code="stage_route_invalid")
    out: dict[str, Any] = {
        "provider": provider,
        "model": model,
        "route_id": _nonempty_str(raw["route_id"], f"{label}.route_id", code="stage_route_invalid") if "route_id" in raw else f"{provider}/{model}",
        "route_mode": route_mode,
        # A named profile must carry its own qualification evidence. Preserve
        # omission through normalization, including the runner's second pass.
        **({"qualified": qualified} if "qualified" in raw or "profile_id" not in raw else {}),
        "health": health,
        "capabilities": sorted(set(caps)),
    }
    options = route_fields(raw, label)
    out.update({k: options[k] for k in ("reasoning", "provider_options", *OPERATION_FIELDS) if k in options})
    if "harness" in raw:
        out["harness"] = _nonempty_str(raw["harness"], f"{label}.harness", code="stage_route_invalid")
    if "profile_id" in raw:
        out["profile_id"] = _nonempty_str(raw["profile_id"], f"{label}.profile_id", code="stage_route_invalid")
    return out


def validate_stage_config(config: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a staged workflow routing and skill configuration."""
    if type(config) is not dict:
        _refuse("stage_route_invalid", "Stage config must be a JSON object.", exit_code=2)
    _reject_floats_and_non_json(config)
    _reject_forbidden_history(config, label="stage_config")
    screen_sensitive(config)
    version = "v2" if config.get("schema") == STAGE_CONFIG_SCHEMA_V2 else "v1"
    _validate_schema(f"staged-workflow-config-{version}.schema.json", config, code="stage_route_invalid")

    default_route = _normalize_route(config["default_route"], "default_route") if "default_route" in config else None
    overrides: dict[str, dict[str, Any]] = {}
    for stage, route in config.get("stage_overrides", {}).items():
        if stage not in STAGES:
            _refuse("stage_route_invalid", f"Unknown stage override {stage!r}.", exit_code=2)
        overrides[stage] = _normalize_route(route, f"stage_overrides.{stage}")
    skills: dict[str, list[dict[str, str]]] = {}
    for stage, skill_list in config.get("qualified_skills", {}).items():
        if stage not in STAGES:
            _refuse("stage_route_invalid", f"Unknown qualified_skills stage {stage!r}.", exit_code=2)
        skills[stage] = _normalize_skills(skill_list, f"qualified_skills.{stage}", code="stage_route_invalid")
    prompt_versions = {}
    for stage, ver in config.get("prompt_versions", {}).items():
        if stage not in STAGES:
            _refuse("stage_route_invalid", f"Unknown prompt_versions stage {stage!r}.", exit_code=2)
        prompt_versions[stage] = _nonempty_str(ver, f"prompt_versions.{stage}", code="stage_route_invalid")

    normalized: dict[str, Any] = {
        "schema": config["schema"],
        **({"default_route": default_route} if default_route is not None else {}),
        "stage_overrides": overrides,
        "qualified_skills": skills,
        "method_version": _nonempty_str(config.get("method_version", "1.0"), "method_version", code="stage_route_invalid"),
        "prompt_versions": prompt_versions,
    }
    if "named_routes" in config:
        raw_named = config["named_routes"]
        if type(raw_named) is not dict:
            _refuse("stage_route_invalid", "named_routes must be a JSON object.", exit_code=2)
        named_routes: dict[str, dict[str, Any]] = {}
        for name, route in raw_named.items():
            name_str = _nonempty_str(name, "named_routes key", code="stage_route_invalid")
            named_routes[name_str] = _normalize_route(route, f"named_routes.{name_str}")
        normalized["named_routes"] = named_routes
    return normalized


def _match_available_route(route: dict[str, Any], available_routes: Any) -> tuple[bool, dict[str, Any] | None]:
    target_key = f"{route['provider']}/{route['model']}"
    matched_label = False
    matched_entry = None
    for candidate in available_routes:
        if type(candidate) is str:
            # Legacy pair labels cannot attest availability of a named profile.
            if "profile_id" not in route and candidate in (target_key, route["route_id"]):
                matched_label = True
            continue
        if type(candidate) is not dict:
            continue
        if any(candidate.get(key) != route.get(key) for key in ("provider", "model", "profile_id")):
            continue
        if any(key in candidate and candidate[key] != route.get(key) for key in ("route_id", "harness", "route_mode")):
            continue
        # Check raw evidence before equality (in Python 1 == True). Keep
        # omitted fields absent so a partial record only narrows supplied fields.
        _normalize_route(candidate, "available_route")
        if matched_entry is not None and matched_entry != candidate:
            _refuse("stage_route_unavailable", "Conflicting availability records for the same Code profile.")
        matched_entry = candidate
    return matched_entry is not None or matched_label, matched_entry


def resolve_route_entry(
    route: dict[str, Any],
    *,
    label: str,
    source: str,
    available_routes: Any = None,
    required_capabilities: tuple[str, ...] | list[str] = (),
    method_version: str = "1.0",
    prompt_version: str = "1.0",
    qualified_skills: list[dict[str, str]] | tuple[dict[str, str], ...] = (),
    selected: SelectedRoute | None = None,
) -> dict[str, Any]:
    """Validate and resolve a single normalized or raw route object with zero hidden fallback."""
    norm_route = _normalize_route(route, label)
    req_caps = set(_nonempty_str_list(list(required_capabilities), "required_capabilities", allow_empty=True, code="stage_route_invalid"))

    provider = norm_route["provider"]
    api_binding: dict[str, str] = {}
    if norm_route["route_mode"] == "live_provider":
        require_staged_adapter(provider)
    if provider in API_ROUTES:
        if (norm_route["route_mode"] != "live_provider" or not norm_route.get("profile_id")
                or norm_route.get("qualified") is not True):
            _refuse("stage_route_unavailable", "A staged API requires an explicitly qualified named live profile.")
        # Stage selection resolves provider-specific options before admission.
        # Direct resolve callers (without a SelectedRoute) use the same rules.
        if selected is None:
            selected = SelectedRoute(provider, norm_route["model"], source, source).with_options(source, norm_route)
        api_binding = validate_api_route(provider, norm_route["model"], selected.provider_options or {})
    if provider in CLI_PROFILES and (
        norm_route["route_mode"] != "live_provider" or not norm_route.get("profile_id")
        or norm_route.get("qualified") is not True
    ):
        _refuse("stage_route_unavailable", "A staged native CLI requires an explicitly qualified named profile.")
    if provider in CLI_PROFILES and selected is None:
        selected = SelectedRoute(provider, norm_route["model"], source, source).with_options(source, norm_route)
    if not norm_route.get("qualified", True):
        _refuse("stage_route_unavailable", f"Resolved {source} for {label!r} is not qualified (no hidden fallback).")
    if norm_route["health"] == "unavailable":
        _refuse("stage_route_unavailable", f"Resolved {source} for {label!r} is unavailable (no hidden fallback).")

    effective_caps = set(norm_route["capabilities"])
    if available_routes is not None:
        matched, entry = _match_available_route(norm_route, available_routes)
        if not matched:
            _refuse("stage_route_unavailable", f"Resolved {source} ({norm_route['provider']}/{norm_route['model']}) for {label!r} is not available (no hidden fallback).")
        if entry is not None:
            if entry.get("qualified") is False:
                _refuse("stage_route_unavailable", f"Available route entry for {label!r} is unqualified (no hidden fallback).")
            if entry.get("health") == "unavailable":
                _refuse("stage_route_unavailable", f"Available route entry for {label!r} is unavailable (no hidden fallback).")
            if "capabilities" in entry:
                avail_caps = set(_nonempty_str_list(entry["capabilities"], "available_route.capabilities", allow_empty=True, code="stage_route_invalid"))
                effective_caps = (effective_caps & avail_caps) if effective_caps else avail_caps

    missing_caps = sorted(req_caps - effective_caps)
    if missing_caps:
        _refuse(
            "stage_route_unavailable",
            f"Resolved {source} for {label!r} lacks required capabilities {missing_caps} (no hidden fallback).",
        )

    effort_fields: dict[str, str] = {}
    if selected is not None:
        effort = staged_native_effort(selected, effective_caps)
        if effort is not None:
            effort_fields["native_reasoning_effort"] = effort
            native_source = (selected.provider_options_source if "reasoning_effort" in (selected.provider_options or {})
                             else selected.reasoning_source)
            if native_source is not None:
                effort_fields["native_reasoning_source"] = native_source
        if selected.reasoning is not None:
            effort_fields["reasoning"] = selected.reasoning
        if selected.reasoning_source is not None:
            effort_fields["reasoning_source"] = selected.reasoning_source
    cli_binding = (validate_cli_contract(provider, norm_route["model"], effort_fields.get("native_reasoning_effort"))
                   if provider in CLI_PROFILES else {})
    requested_route: dict[str, Any] = {
        "provider": norm_route["provider"],
        "model": norm_route["model"],
        "route_id": norm_route["route_id"],
        "source": source,
        **effort_fields,
        **api_binding,
        **cli_binding,
    }
    if "harness" in norm_route:
        requested_route["harness"] = norm_route["harness"]
    if "profile_id" in norm_route:
        requested_route["profile_id"] = norm_route["profile_id"]

    return {
        "stage": label,
        "provider": norm_route["provider"],
        "model": norm_route["model"],
        "route_id": norm_route["route_id"],
        "route_mode": norm_route["route_mode"],
        "qualified": True,
        "health": norm_route["health"],
        "capabilities": sorted(effective_caps),
        "source": source,
        "fallback_used": False,
        "qualified_skills": copy.deepcopy(list(qualified_skills)),
        "method_version": method_version,
        "prompt_version": prompt_version,
        "requested_route": requested_route,
        **effort_fields,
        **api_binding,
        **cli_binding,
    }


def select_stage_route_entry(
    routing: CodeRouteOverrides,
    stage: str,
    native_stage: dict[str, Any] | None,
    native_default: dict[str, Any] | None,
    native_source: str,
    *,
    named_routes: dict[str, dict[str, Any]],
    available_routes: Any,
) -> tuple[dict[str, Any], str, SelectedRoute]:
    """Resolve the pair, then use only capabilities bound to that exact pair."""
    selected = routing.resolve(stage, native=native_stage, native_default=native_default)
    source = selected.source
    if selected.provider_source.startswith("native.") and selected.model_source.startswith("native."):
        source = native_source if selected.model_source == "native.stage" else "default_route"

    def matches(route: Any) -> bool:
        return (type(route) is dict and route.get("provider") == selected.provider
                and route.get("model") == selected.model)

    external_pair = any(source.startswith(("shared.", "env."))
                        for source in (selected.provider_source, selected.model_source))

    def bind(candidate: dict[str, Any], origin: str) -> tuple[dict[str, Any], str, SelectedRoute]:
        if external_pair and (not candidate.get("profile_id") or candidate.get("qualified") is not True):
            _refuse("stage_route_unavailable", "The selected Code role needs an explicitly qualified named profile.")
        # Native stage/default intent is already resolved. A newly
        # selected inventory record can supply its own remaining options.
        bound = selected.with_options(origin, candidate)
        return copy.deepcopy(candidate), source, bound

    # The first binding for the selected pair owns it even when unusable.
    # Do not substitute a healthy default for an unqualified role.
    if matches(native_stage):
        return bind(native_stage, "native.stage")
    if matches(native_default):
        return bind(native_default, "native.tool")
    # A new pair needs independent evidence. Availability narrows a declared
    # named binding in resolve_route_entry and cannot change its identity.
    for origin, entries in (("native.named", named_routes.values()), ("native.available", available_routes or ())):
        matching = {}
        for candidate in entries:
            if matches(candidate):
                route = _normalize_route(candidate, origin)
                matching[digest(route)] = route
        if len(matching) > 1:
            _refuse("stage_route_unavailable", "Multiple capability records match the selected Code model route.")
        if matching:
            return bind(next(iter(matching.values())), origin)
    _refuse("stage_route_unavailable", "Select capability evidence for the exact requested Code provider/model.")
    raise AssertionError("unreachable")


def resolve_stage_route(
    config: dict[str, Any],
    stage: str,
    *,
    available_routes: Any = None,
    required_capabilities: tuple[str, ...] | list[str] = (),
    routing: CodeRouteOverrides | None = None,
    max_repairs: int = 1,
) -> dict[str, Any]:
    """Resolve a route without dispatch, preserving explicit plan callers by default."""
    normalized = validate_stage_config(config)
    if stage not in STAGES:
        _refuse("stage_route_invalid", f"Unsupported stage {stage!r}; expected one of {list(STAGES)}.", exit_code=2)

    route, source, selected = select_stage_route_entry(
        routing or CodeRouteOverrides.load(environ={}),
        STAGED_ROLE_IDS[stage],
        normalized["stage_overrides"].get(stage),
        normalized.get("default_route"),
        "stage_override",
        named_routes=normalized.get("named_routes", {}),
        available_routes=available_routes,
    )
    resolved = resolve_route_entry(
        route,
        label=stage,
        source=source,
        available_routes=available_routes,
        required_capabilities=required_capabilities,
        method_version=normalized["method_version"],
        prompt_version=normalized["prompt_versions"].get(stage, "1.0"),
        qualified_skills=normalized["qualified_skills"].get(stage, []),
        selected=selected,
    )
    if routing is not None or normalized["schema"] == STAGE_CONFIG_SCHEMA_V2:
        if type(max_repairs) is not int or max_repairs < 0:
            _refuse("stage_projection_invalid", "max_repairs must be a non-negative integer.", exit_code=2)
        resolved["budget"] = stage_budget(selected, launches=1 if stage == "ImplementationPlanner" else 1 + max_repairs)
    return resolved


def _extract_subject(artifact: dict[str, Any], label: str) -> dict[str, Any]:
    subject = artifact.get("subject")
    if type(subject) is not dict or "repo" not in subject or "base" not in subject:
        _refuse("stage_subject_mismatch", f"{label} is missing a valid subject object.", exit_code=2)
    repo = _nonempty_str(subject["repo"], f"{label}.subject.repo", code="stage_subject_mismatch")
    base = _hex(subject["base"], _HEX40, f"{label}.subject.base", code="stage_subject_mismatch")
    head = subject.get("head")
    if head is not None:
        head = _hex(head, _HEX40, f"{label}.subject.head", code="stage_subject_mismatch")
    return {"repo": repo, "base": base, "head": head}


def _verify_upstream_header(artifact: Any, expected_schema: str, label: str) -> tuple[str, str, dict[str, Any]]:
    if type(artifact) is not dict:
        _refuse("stage_projection_invalid", f"{label} must be a JSON object.", exit_code=2)
    if artifact.get("schema") != expected_schema:
        _refuse("stage_projection_invalid", f"{label} must have schema {expected_schema!r}.", exit_code=2)
    artifact_id = _nonempty_str(artifact.get("artifact_id"), f"{label}.artifact_id")
    artifact_digest = _hex(artifact.get("digest"), _HEX64, f"{label}.digest")
    subject = _extract_subject(artifact, label)
    return artifact_id, artifact_digest, subject


def _normalize_snippets(items: Any, field: str) -> list[dict[str, str]]:
    if type(items) not in (list, tuple):
        _refuse("stage_projection_invalid", f"{field} must be a list of snippet objects.", exit_code=2)
    normalized: list[dict[str, str]] = []
    for idx, item in enumerate(items):
        obj = _check_keys(item, _SNIPPET_REQUIRED, _SNIPPET_OPTIONAL, f"{field}[{idx}]")
        rel = _norm_rel(obj["path"], f"{field}[{idx}].path")
        content = obj["content"]
        if type(content) is not str:
            _refuse("stage_projection_invalid", f"{field}[{idx}].content must be a string.", exit_code=2)
        computed = _sha256_text(content)
        if "sha256" in obj:
            given = _hex(obj["sha256"], _HEX64, f"{field}[{idx}].sha256")
            if given != computed:
                _refuse("stage_projection_invalid", f"{field}[{idx}].sha256 does not match snippet content.", exit_code=2)
        normalized.append({"path": rel, "content": content, "sha256": computed})
    return normalized


_ASSERTION_REPORT_FIELDS = frozenset({"schema", "check_id", "outcome_ids", "expected", "observed"})
_RESERVED_CONTROL_KWARGS = frozenset({
    "input_version", "sanitizer", "_packet_budget", "_retained_check_verifier",
})


def _wrap_assertion_evidence(report: dict[str, Any]) -> dict[str, Any]:
    raw = stage_wire_bytes(report)
    return {
        "schema": ASSERTION_JSON_EVIDENCE_SCHEMA,
        "report_json": [chunk.decode("utf-8") for chunk in projected_utf8_pages(raw, MAX_DOCUMENT_BYTES)],
    }


def _maybe_wrap_inline_assertion_report(entry: Any) -> Any:
    """Wrap a validated v2 inline assertion report with structured values into inert JSON chunks."""
    if type(entry) is not dict or type(entry.get("diagnostic")) is not dict:
        return entry
    report = entry["diagnostic"]
    if (set(report) != _ASSERTION_REPORT_FIELDS
            or report.get("schema") != "sensei.code.assertion-failure/1.0"
            or type(entry.get("check_id")) is not str
            or report.get("check_id") != entry["check_id"]
            or type(entry.get("outcome_ids")) is not list
            or report.get("outcome_ids") != entry["outcome_ids"]
            or type(entry.get("diagnostic_sha256")) is not str):
        return entry
    if type(report["expected"]) not in (dict, list) and type(report["observed"]) not in (dict, list):
        return entry
    validate_stage_shape(report)
    if wire_digest(report) != entry["diagnostic_sha256"]:
        return entry
    return {**entry, "diagnostic": _wrap_assertion_evidence(report)}


def _diagnostic_digest(
    entry: dict[str, Any],
    *,
    screen: bool = True,
    allow_history_keys: bool = False,
) -> str:
    content = entry["diagnostic"]
    validate_stage_shape(content)
    if type(content) is dict:
        if content.get("schema") == ASSERTION_JSON_EVIDENCE_SCHEMA:
            _check_keys(content, frozenset({"schema", "report_json"}), frozenset(), "assertion JSON evidence")
            parts = content["report_json"]
            if type(parts) is not list or not parts or any(type(p) is not str or not p for p in parts):
                _refuse("stage_projection_invalid", "Invalid assertion JSON chunks.", exit_code=2)
            # Validate each page against the remaining UTF-8 byte allowance.
            # Repeated references must never produce an unbounded joined string.
            encoded = bytearray()
            for part in parts:
                chunk = part.encode("utf-8")
                if len(chunk) > MAX_STAGE_WIRE_BYTES - len(encoded):
                    _refuse("document_too_large", "The JSON input exceeds its byte limit.", exit_code=2)
                encoded.extend(chunk)
            raw = bytes(encoded)
            content = loads_stage_wire(raw)
            if set(content) != _ASSERTION_REPORT_FIELDS or stage_wire_bytes(content) != raw:
                _refuse("stage_projection_invalid", "Expected a canonical assertion report.", exit_code=2)
            if not allow_history_keys:
                _reject_forbidden_history(content, label="assertion JSON evidence")
            if screen:
                screen_sensitive(content)
        else:
            _check_keys(content, _ASSERTION_REPORT_FIELDS, frozenset(), "assertion report")
            if screen:
                screen_sensitive(content)
        if (content["schema"] != "sensei.code.assertion-failure/1.0"
                or content["check_id"] != entry["check_id"]
                or content["outcome_ids"] != entry["outcome_ids"]):
            _refuse("stage_projection_invalid", "Mismatched assertion report identity.", exit_code=2)
        return wire_digest(content)
    if type(content) is list:
        if not content or any(type(part) is not str or not part for part in content):
            _refuse("stage_projection_invalid", "Invalid diagnostic text chunks.", exit_code=2)
        result = hashlib.sha256()
        remaining = MAX_STAGE_WIRE_BYTES
        for part in content:
            chunk = part.encode("utf-8")
            if len(chunk) > remaining:
                _refuse("document_too_large", "The diagnostic exceeds its byte limit.", exit_code=2)
            remaining -= len(chunk)
            result.update(chunk)
        if screen:
            screen_sensitive_text("".join(content), max_bytes=MAX_STAGE_WIRE_BYTES)
        return result.hexdigest()
    return _sha256_text(_nonempty_str(content, "diagnostic"))


def _diagnostic_byte_count(value: Any, remaining: int) -> int:
    """Measure raw diagnostic bytes without materializing repeated chunks past ``remaining``."""
    if type(value) is str:
        size = len(value.encode("utf-8"))
        if size > remaining:
            _refuse("stage_input_capacity", "Cumulative repair diagnostic bytes exceed the retained ceiling.", exit_code=2)
        return size
    if type(value) is list and all(type(part) is str for part in value):
        total = 0
        for part in value:
            total += len(part.encode("utf-8"))
            if total > remaining:
                _refuse("stage_input_capacity", "Cumulative repair diagnostic bytes exceed the retained ceiling.", exit_code=2)
        return total
    if type(value) is dict and value.get("schema") == ASSERTION_JSON_EVIDENCE_SCHEMA:
        parts = value.get("report_json")
        if type(parts) is list and all(type(part) is str for part in parts):
            total = 0
            for part in parts:
                total += len(part.encode("utf-8"))
                if total > remaining:
                    _refuse("stage_input_capacity", "Cumulative repair diagnostic bytes exceed the retained ceiling.", exit_code=2)
            return total
    if type(value) is dict:
        try:
            return bounded_stage_wire_size(value, remaining)
        except CodeSenseiError as exc:
            if exc.code == "document_too_large":
                _refuse("stage_input_capacity", "Cumulative repair diagnostic bytes exceed the retained ceiling.", exit_code=2)
            raise
    return 0


def _normalize_diagnostic(
    value: Any,
    *,
    input_version: int,
    screen: bool = True,
    _retained_check_verifier: Callable[[dict[str, Any]], bool] | None = None,
    _verified_check_ids: set[str] | None = None,
) -> dict[str, Any] | str | None:
    if value is None:
        return None
    if type(value) is str:
        if not value.strip():
            _refuse("stage_projection_invalid", "targeted_diagnostic string must be non-empty.", exit_code=2)
        return value
    if _retained_check_verifier is not None and not callable(_retained_check_verifier):
        _refuse("stage_projection_invalid", "_retained_check_verifier must be callable.", exit_code=2)
    allowed = _DIAGNOSTIC_KEYS | {"failures"} if input_version == 2 else _DIAGNOSTIC_KEYS
    raw_failures: list[Any] | None = None
    verified_indices: set[int] = set()
    if input_version == 2 and type(value) is dict and type(value.get("failures")) is list:
        raw_failures = value["failures"]
        if _retained_check_verifier is not None:
            wrapped_failures: list[Any] = []
            changed = False
            for idx, entry in enumerate(raw_failures):
                if bool(_retained_check_verifier(entry)):
                    verified_indices.add(idx)
                    wrapped = _maybe_wrap_inline_assertion_report(entry)
                    if wrapped is not entry:
                        changed = True
                    wrapped_failures.append(wrapped)
                else:
                    wrapped_failures.append(entry)
            if changed:
                value = {**value, "failures": wrapped_failures}
    obj = _check_keys(value, frozenset({"summary"}), allowed - {"summary"}, "targeted_diagnostic")
    out: dict[str, Any] = {"summary": _nonempty_str(obj["summary"], "targeted_diagnostic.summary")}
    if "diagnostic_id" in obj:
        out["diagnostic_id"] = _nonempty_str(obj["diagnostic_id"], "targeted_diagnostic.diagnostic_id")
    if "check_id" in obj:
        out["check_id"] = _nonempty_str(obj["check_id"], "targeted_diagnostic.check_id")
    if "path" in obj:
        out["path"] = _norm_rel(obj["path"], "targeted_diagnostic.path")
    if "line" in obj:
        if obj["line"] is not None and (type(obj["line"]) is not int or obj["line"] < 1):
            _refuse("stage_projection_invalid", "targeted_diagnostic.line must be a positive integer or null.", exit_code=2)
        out["line"] = obj["line"]
    if "excerpt" in obj:
        if type(obj["excerpt"]) is not str:
            _refuse("stage_projection_invalid", "targeted_diagnostic.excerpt must be a string.", exit_code=2)
        out["excerpt"] = obj["excerpt"]
    if "failures" in obj:
        items = obj["failures"]
        if type(items) is not list or not items:
            _refuse("stage_projection_invalid", "Expected non-empty repair failures.", exit_code=2)
        fields = frozenset({"check_id", "outcome_ids", "evidence_digest", "diagnostic_sha256", "diagnostic"})
        seen = set()
        total_diagnostic_bytes = 0
        for idx, entry in enumerate(items):
            _check_keys(entry, fields, frozenset(), "targeted_diagnostic.failures")
            check_id = _nonempty_str(entry["check_id"], "check_id")
            _nonempty_str_list(entry["outcome_ids"], "outcome_ids", allow_empty=True)
            _hex(entry["evidence_digest"], _HEX64, "evidence_digest")
            total_diagnostic_bytes += _diagnostic_byte_count(
                entry["diagnostic"], MAX_RETAINED_SOURCE_BYTES - total_diagnostic_bytes,
            )
            allow_history = idx in verified_indices
            if check_id in seen or _diagnostic_digest(
                entry, screen=screen, allow_history_keys=allow_history,
            ) != entry["diagnostic_sha256"]:
                _refuse("stage_projection_invalid", "Duplicate or mismatched repair evidence.", exit_code=2)
            seen.add(check_id)
            if allow_history and _verified_check_ids is not None:
                _verified_check_ids.add(check_id)
        out["failures"] = copy.deepcopy(items)
    return out


def _bind_projected_diagnostics(
    original: Any,
    projected: Any,
    *,
    verified_check_ids: frozenset[str] = frozenset(),
) -> None:
    """Keep the retained blob reference distinct from the bytes sent to Coder."""
    before = original.get("failures") if type(original) is dict else None
    after = projected.get("failures") if type(projected) is dict else None
    if before is None and not (type(projected) is dict and "failures" in projected):
        return
    if type(before) is not list or type(after) is not list or len(after) != len(before):
        _refuse("stage_projection_invalid", "Projection changed the repair failure inventory.", exit_code=2)
    for source, row in zip(before, after, strict=True):
        if (type(row) is not dict or row.keys() != source.keys()
                or any(row[key] != source[key] for key in source if key != "diagnostic")):
            _refuse("stage_projection_invalid", "Projection changed the repair evidence identity.", exit_code=2)
        projected_hash = _diagnostic_digest(
            row, allow_history_keys=(row["check_id"] in verified_check_ids),
        )
        if projected_hash != row["diagnostic_sha256"]:
            row["retained_diagnostic_sha256"] = row["diagnostic_sha256"]
            row["diagnostic_sha256"] = projected_hash


def _normalize_claims(items: Any, field: str, allowed_keys: frozenset[str], required_key: str) -> list[dict[str, str] | str]:
    if type(items) not in (list, tuple):
        _refuse("stage_projection_invalid", f"{field} must be a list or tuple.", exit_code=2)
    out: list[dict[str, str] | str] = []
    for idx, item in enumerate(items):
        if type(item) is str:
            out.append(item)
        elif type(item) is dict:
            obj = _check_keys(item, frozenset({required_key}), allowed_keys - {required_key}, f"{field}[{idx}]")
            entry: dict[str, str] = {}
            for key in sorted(obj):
                if type(obj[key]) is not str or not obj[key].strip():
                    _refuse("stage_projection_invalid", f"{field}[{idx}].{key} must be a non-empty string.", exit_code=2)
                entry[key] = obj[key]
            out.append(entry)
        else:
            _refuse("stage_projection_invalid", f"{field}[{idx}] must be a string or object.", exit_code=2)
    return out


def _sanitize_whole_diagnostic(
    sanitizer: SanitizationSession,
    diagnostic: Any,
    *,
    path_label: str,
) -> Any | None:
    """Sanitize chunked text or canonical assertion JSON as one complete value before re-chunking."""
    if type(diagnostic) is list and diagnostic and all(type(part) is str for part in diagnostic):
        full_text = "".join(diagnostic)
        safe_text = sanitizer.sanitize_text(full_text, path_label=path_label)
        return [chunk.decode("utf-8") for chunk in projected_utf8_pages(safe_text.encode("utf-8"), MAX_DOCUMENT_BYTES)]
    if type(diagnostic) is dict and diagnostic.get("schema") == ASSERTION_JSON_EVIDENCE_SCHEMA:
        parts = diagnostic.get("report_json")
        if type(parts) is list and parts and all(type(p) is str and p for p in parts):
            encoded = bytearray()
            for part in parts:
                chunk = part.encode("utf-8")
                if len(chunk) > MAX_STAGE_WIRE_BYTES - len(encoded):
                    _refuse("document_too_large", "The JSON input exceeds its byte limit.", exit_code=2)
                encoded.extend(chunk)
            report = loads_stage_wire(bytes(encoded))
            sanitized_report = {
                **report,
                "expected": sanitizer.sanitize_structure(report["expected"], path_label=f"{path_label}.expected"),
                "observed": sanitizer.sanitize_structure(report["observed"], path_label=f"{path_label}.observed"),
            }
            return _wrap_assertion_evidence(sanitized_report)
    return None


def _apply_sanitizer(
    stage: str,
    payload: dict[str, Any],
    sanitizer: SanitizationSession | Callable[[dict[str, Any]], dict[str, Any]] | None,
    *,
    is_advisory: bool = False,
    input_version: int = 1,
) -> tuple[dict[str, Any], dict[str, Any]]:
    validate_stage_shape(payload)
    _reject_forbidden_history(payload, label=f"{stage}.payload")
    if is_advisory:
        allowed_keys = _ADVISORY_PAYLOAD_ALLOWED_KEYS
    elif stage in _PAYLOAD_ALLOWED_KEYS:
        allowed_keys = _PAYLOAD_ALLOWED_KEYS[stage]
    else:
        _refuse("stage_route_invalid", f"Unknown stage {stage!r} for outbound sanitization.", exit_code=2)
    if sanitizer is None:
        screen_sensitive(payload)
        return payload, {"applied": False, "id": "none", "version": "none"}
    if isinstance(sanitizer, SanitizationSession):
        work_payload = copy.deepcopy(payload)
        whole_diagnostics: dict[int, Any] = {}
        if stage == "Coder" and not is_advisory:
            td = work_payload.get("targeted_diagnostic")
            if type(td) is dict and type(td.get("failures")) is list:
                for idx, row in enumerate(td["failures"]):
                    if type(row) is not dict or "diagnostic" not in row:
                        continue
                    replaced = _sanitize_whole_diagnostic(
                        sanitizer,
                        row["diagnostic"],
                        path_label=f"stage:{stage}.targeted_diagnostic.failures[{idx}].diagnostic",
                    )
                    if replaced is not None:
                        whole_diagnostics[idx] = replaced
                        row["diagnostic"] = []
        sanitized = sanitizer.sanitize_structure(work_payload, path_label=f"stage:{stage}")
        if whole_diagnostics and type(sanitized) is dict:
            std = sanitized.get("targeted_diagnostic")
            if type(std) is dict and type(std.get("failures")) is list:
                for idx, replaced in whole_diagnostics.items():
                    if idx < len(std["failures"]) and type(std["failures"][idx]) is dict:
                        std["failures"][idx]["diagnostic"] = replaced
        report = sanitizer.report()
        meta: dict[str, Any] = {
            "applied": True,
            "id": report["backend"],
            "version": report["sanitizer_version"],
            "report": report,
        }
    else:
        if not callable(sanitizer):
            _refuse("stage_projection_invalid", "sanitizer must be callable when provided.", exit_code=2)
        sanitized = sanitizer(copy.deepcopy(payload))
        sanitizer_id = getattr(sanitizer, "sanitizer_id", None) or getattr(sanitizer, "session_id", None) or getattr(sanitizer, "__name__", "custom")
        sanitizer_version = getattr(sanitizer, "version", "1.0")
        meta = {
            "applied": True,
            "id": str(sanitizer_id) if type(sanitizer_id) is str and sanitizer_id.strip() else "custom",
            "version": str(sanitizer_version) if type(sanitizer_version) is str and sanitizer_version.strip() else "1.0",
        }
    if type(sanitized) is not dict:
        _refuse("stage_projection_invalid", "sanitizer must return a JSON object.", exit_code=2)
    expanded_source_rows: list[tuple[dict[str, Any], str]] = []
    if input_version == 2:
        source_port = "source.snippets" if is_advisory else (
            "source_snippets" if stage == "ImplementationPlanner" else "read_context"
        )
        container = sanitized.get("projected_reads") if is_advisory else sanitized
        rows = container.get(source_port) if type(container) is dict else None
        if type(rows) is list:
            for row in rows:
                if type(row) is dict and type(row.get("content")) is str:
                    text = row["content"]
                    size = len(text.encode("utf-8"))
                    if size > MAX_STAGE_WIRE_BYTES:
                        raise capacity_error("stage_wire_bytes", size, MAX_STAGE_WIRE_BYTES,
                                             stage=stage, lower_bound=True)
                    if size > MAX_DOCUMENT_BYTES:
                        screen_sensitive_text(text, max_bytes=MAX_STAGE_WIRE_BYTES)
                        expanded_source_rows.append((row, text))
                        row["content"] = ""
    validate_stage_shape(sanitized)
    _reject_forbidden_history(sanitized, label=f"{stage}.sanitized_payload")
    extra_keys = set(sanitized) - allowed_keys
    if extra_keys:
        _refuse(
            "stage_projection_invalid",
            f"Sanitizer introduced undeclared field(s) {sorted(extra_keys)} for stage {stage!r}.",
            exit_code=2,
        )
    if sanitized.get("chat_history_included") is not False:
        _refuse("stage_projection_invalid", "chat_history_included must remain false after sanitization.", exit_code=2)
    screen_sensitive(sanitized)
    for row, text in expanded_source_rows:
        row["content"] = text
    return sanitized, meta


def _normalize_advice_items(
    advice: Any,
    label: str = "advice",
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Validate closed advisory items and produce upstream binding entries for completed ones."""
    if type(advice) not in (list, tuple):
        _refuse("stage_projection_invalid", f"{label} must be a list of closed advisory objects.", exit_code=2)
    normalized: list[dict[str, Any]] = []
    upstream_refs: list[dict[str, str]] = []
    for idx, item in enumerate(advice):
        item_label = f"{label}[{idx}]"
        obj = _check_keys(item, _ADVICE_ITEM_KEYS, frozenset(), item_label)
        specialist_id = _nonempty_str(obj["specialist_id"], f"{item_label}.specialist_id")
        status = obj["status"]
        if status not in _ADVICE_STATUSES:
            _refuse("stage_projection_invalid", f"{item_label}.status must be one of {sorted(_ADVICE_STATUSES)}.", exit_code=2)
        summary = obj["summary"]
        if type(summary) is not str:
            _refuse("stage_projection_invalid", f"{item_label}.summary must be a string.", exit_code=2)
        if status == "completed":
            artifact_id: str | None = _nonempty_str(obj["artifact_id"], f"{item_label}.artifact_id")
            artifact_digest: str | None = _hex(obj["artifact_digest"], _HEX64, f"{item_label}.artifact_digest")
        else:
            raw_aid = obj["artifact_id"]
            raw_adig = obj["artifact_digest"]
            artifact_id = _nonempty_str(raw_aid, f"{item_label}.artifact_id") if raw_aid is not None else None
            artifact_digest = _hex(raw_adig, _HEX64, f"{item_label}.artifact_digest") if raw_adig is not None else None
        clean_entry: dict[str, Any] = {
            "specialist_id": specialist_id,
            "status": status,
            "artifact_id": artifact_id,
            "artifact_digest": artifact_digest,
            "summary": summary,
        }
        for list_field in ("notes", "risks", "constraints", "questions", "limitations"):
            raw_list = obj[list_field]
            if type(raw_list) is not list or any(type(v) is not str for v in raw_list):
                _refuse("stage_projection_invalid", f"{item_label}.{list_field} must be a list of strings.", exit_code=2)
            clean_entry[list_field] = list(raw_list)
        normalized.append(clean_entry)
        if status == "completed" and artifact_id is not None and artifact_digest is not None:
            upstream_refs.append({
                "artifact_id": artifact_id,
                "artifact_digest": artifact_digest,
                "projection_digest": digest(clean_entry, exclude_digest=False),
            })
    return normalized, upstream_refs


def _build_envelope(
    *,
    stage: str,
    subject: dict[str, Any],
    upstream: list[dict[str, str]],
    payload: dict[str, Any],
    sanitizer: Callable[[dict[str, Any]], dict[str, Any]] | None,
    input_version: int = 1,
    is_advisory: bool = False,
    _packet_budget: StageInputBudget = StageInputBudget(),
    _verified_check_ids: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    if type(input_version) is not int or input_version not in (1, 2):
        _refuse("stage_projection_invalid", "input_version must be 1 or 2.", exit_code=2)
    sanitized_payload, _ = _apply_sanitizer(
        stage, payload, sanitizer, is_advisory=is_advisory, input_version=input_version,
    )
    if stage == "Coder" and not is_advisory and input_version == 2:
        _bind_projected_diagnostics(
            payload.get("targeted_diagnostic"),
            sanitized_payload.get("targeted_diagnostic"),
            verified_check_ids=_verified_check_ids,
        )
    # Partition only after the existing whole-field sanitization and screening.
    # All parts travel together in this request, with no additional model calls.
    source_port = "source.snippets" if is_advisory else (
        "source_snippets" if stage == "ImplementationPlanner" else "read_context"
    )
    if input_version == 2:
        selected = payload["projected_reads"] if is_advisory else payload
        ports = sanitized_payload.get("projected_reads") if is_advisory else sanitized_payload
        if type(ports) is not dict:
            _refuse("stage_projection_invalid", "Projection omitted the declared reads.", exit_code=2)
        if source_port in selected or source_port in ports:
            original, projected = selected.get(source_port), ports.get(source_port)
            if type(original) is not list or type(projected) is not list or len(original) != len(projected):
                _refuse("stage_projection_invalid", "Projection changed the source file inventory.", exit_code=2)
            for before, after in zip(original, projected, strict=True):
                if (type(after) is not dict or type(after.get("content")) is not str
                        or after.get("path") != before["path"] or after.get("sha256") != before["sha256"]):
                    _refuse("stage_projection_invalid", "Projection changed an ordered source identity.", exit_code=2)
            parts, coverage = project_source_batches(
                projected, stage=stage, max_input_bytes=_packet_budget.max_input_bytes,
                compact_coverage=_packet_budget.compact_coverage,
            )
            ports[source_port] = parts
            sanitized_payload["source_coverage"] = coverage
    body = {
        "schema": _STAGE_INPUT_SCHEMAS["Advisory" if is_advisory else stage][input_version],
        "stage": stage,
        "subject": subject,
        "upstream": upstream,
        "payload": sanitized_payload,
    }
    if input_version == 1:
        envelope = {**body, "request_digest": digest(body, exclude_digest=False)}
        canonical_bytes(envelope)  # The returned document must also fit with its digest.
    else:
        envelope = {**body, "request_digest": stage_projection_digest(body)}
        _packet_budget.require(stage, envelope)
    if set(envelope) != _ENVELOPE_REQUIRED_KEYS:
        _refuse("stage_projection_invalid", "Outbound envelope keys do not match the closed contract.", exit_code=2)
    return envelope


def preflight_source_input(
    stage: str, snippets: list[dict[str, str]], *, is_advisory: bool,
    sanitizer: SanitizationSession, budget: StageInputBudget,
) -> None:
    """Check the source inventory without charging preview-only labels.

    A different allocation order changes both label widths and page splits.
    For variable content count only the mandatory file identity and a single
    empty piece. The live projection still checks every actual byte.
    """
    port = "source.snippets" if is_advisory else (
        "source_snippets" if stage == "ImplementationPlanner" else "read_context"
    )
    payload: dict[str, Any] = {"chat_history_included": False}
    if is_advisory:
        payload["projected_reads"] = {port: snippets}
    else:
        payload[port] = snippets

    def minimum_projection(value: dict[str, Any]) -> dict[str, Any]:
        preview = sanitizer.sanitize_structure(value, path_label=f"stage:{stage}")
        screen_sensitive(preview)
        rows = preview["projected_reads"][port] if is_advisory else preview[port]
        for row, original in zip(rows, snippets, strict=True):
            text = row["content"]
            # A bare value can also acquire a label from earlier task text.
            # Keep literal bytes only when a replacement cannot shorten the
            # JSON line. The staged text fields use single-line assignments;
            # exclude numeric spans (phones can cross a newline), multiline
            # blocks and escaped characters from this fast path.
            shortest_label = len("<<CS_SSN_1>>")
            if (text != original["content"] or re.search(r'[\d"\\\x00-\x09\x0b-\x1f]', text)
                    or any(len(line.encode("utf-8")) > shortest_label for line in text.split("\n"))):
                row["content"] = ""
        return preview

    _build_envelope(
        stage=stage, subject={}, upstream=[], payload=payload, sanitizer=minimum_projection,
        is_advisory=is_advisory, input_version=2,
        _packet_budget=budget,
    )


def _reject_extra_kwargs(stage: str, unexpected: dict[str, Any]) -> None:
    if unexpected:
        _reject_forbidden_history(unexpected, label=f"{stage} kwargs")
        _refuse(
            "stage_projection_invalid",
            f"Unexpected field(s) {sorted(unexpected)} for stage {stage!r}.",
            exit_code=2,
        )


def _project_prepared_fields(prepared_task: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    """Copy strictly allowlisted fields from PreparedTask/v1, dropping any undeclared keys."""
    projected: dict[str, Any] = {}
    for field in fields:
        if field not in prepared_task:
            _refuse("stage_projection_invalid", f"prepared_task is missing required field {field!r}.", exit_code=2)
        value = prepared_task[field]
        if field in ("permitted_write_scope", "read_scope"):
            projected[field] = [_norm_rel(p, f"prepared_task.{field}", reject_root=(field == "permitted_write_scope")) for p in value]
        elif field in ("acceptance_criteria",):
            projected[field] = _nonempty_str_list(value, f"prepared_task.{field}")
        elif field in ("permitted_effects", "data_restrictions", "developer_checks", "constraints"):
            projected[field] = _nonempty_str_list(value, f"prepared_task.{field}", allow_empty=True)
        elif field == "non_goals":
            projected[field] = _str_list(value, f"prepared_task.{field}", allow_empty=True)
        else:
            projected[field] = _nonempty_str(value, f"prepared_task.{field}")
    return projected


def _require_packet_budget(budget: Any) -> StageInputBudget:
    if not isinstance(budget, StageInputBudget):
        _refuse("stage_projection_invalid", "_packet_budget must be a StageInputBudget.", exit_code=2)
    return budget


def build_planner_input(
    *,
    input_version: int = 1,
    prepared_task: dict[str, Any],
    source_snippets: list[dict[str, Any]],
    qualified_skills: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    prompt_version: str = "1.0",
    advice: list[dict[str, Any]] | None = None,
    sanitizer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    _packet_budget: StageInputBudget = StageInputBudget(),
    _retained_check_verifier: Callable[[dict[str, Any]], bool] | None = None,
    **unexpected: Any,
) -> dict[str, Any]:
    """Build a closed, sentinel-isolated outbound envelope for ImplementationPlanner."""
    _reject_extra_kwargs("ImplementationPlanner", unexpected)
    budget = _require_packet_budget(_packet_budget)
    prep_id, prep_digest, subject = _verify_upstream_header(prepared_task, PREPARED_TASK_SCHEMA, "prepared_task")
    prep_proj = _project_prepared_fields(prepared_task, _PLAN_PREP_FIELDS)
    snippets = _normalize_snippets(source_snippets, "source_snippets")
    skills = _normalize_skills(qualified_skills)
    pver = _nonempty_str(prompt_version, "prompt_version")

    upstream = [{
        "artifact_id": prep_id,
        "artifact_digest": prep_digest,
        "projection_digest": digest(prep_proj, exclude_digest=False),
    }]
    payload: dict[str, Any] = {
        "prompt_version": pver,
        "qualified_skills": skills,
        "chat_history_included": False,
        **prep_proj,
        "source_snippets": snippets,
    }
    if advice is not None:
        norm_advice, adv_upstream = _normalize_advice_items(advice, "ImplementationPlanner.advice")
        upstream.extend(adv_upstream)
        payload["advice"] = norm_advice
    return _build_envelope(
        stage="ImplementationPlanner",
        input_version=input_version,
        subject={"repo": subject["repo"], "base": subject["base"], "head": None},
        upstream=upstream,
        payload=payload,
        sanitizer=sanitizer,
        _packet_budget=budget,
    )


def _project_plan_steps(plan: dict[str, Any], selected_step_ids: list[str]) -> list[dict[str, Any]]:
    raw_steps = plan.get("steps")
    if type(raw_steps) is not list or not raw_steps:
        _refuse("stage_projection_invalid", "implementation_plan.steps must be a non-empty list.", exit_code=2)
    by_id: dict[str, dict[str, Any]] = {}
    for idx, step in enumerate(raw_steps):
        if type(step) is not dict:
            _refuse("stage_projection_invalid", f"implementation_plan.steps[{idx}] must be an object.", exit_code=2)
        sid = _nonempty_str(step.get("step_id"), f"implementation_plan.steps[{idx}].step_id")
        if sid in by_id:
            _refuse("stage_projection_invalid", f"Duplicate step_id {sid!r} in implementation_plan.", exit_code=2)
        by_id[sid] = {
            "step_id": sid,
            "order": step.get("order"),
            "description": _nonempty_str(step.get("description"), f"implementation_plan.steps[{idx}].description"),
            "target_paths": [_norm_rel(p, f"implementation_plan.steps[{idx}].target_paths", reject_root=True) for p in _nonempty_str_list(step.get("target_paths"), f"implementation_plan.steps[{idx}].target_paths")],
            "verification_checks": _nonempty_str_list(step.get("verification_checks", []), f"implementation_plan.steps[{idx}].verification_checks", allow_empty=True),
        }
        if type(by_id[sid]["order"]) is not int or by_id[sid]["order"] < 1:
            _refuse("stage_projection_invalid", f"implementation_plan.steps[{idx}].order must be an integer >= 1.", exit_code=2)

    missing = [sid for sid in selected_step_ids if sid not in by_id]
    if missing:
        _refuse("stage_projection_invalid", f"selected_step_ids not found in implementation_plan: {missing}.", exit_code=2)
    return [copy.deepcopy(by_id[sid]) for sid in selected_step_ids]


def _project_repair_findings(repair_findings: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    subject = _extract_subject(repair_findings, "repair_findings")
    diff_sha = _hex(repair_findings.get("actual_diff_sha256"), _HEX64, "repair_findings.actual_diff_sha256")
    cand = _hex(repair_findings.get("candidate_commit"), _HEX40, "repair_findings.candidate_commit")
    raw_items = repair_findings.get("findings")
    if type(raw_items) is not list:
        _refuse("stage_projection_invalid", "repair_findings.findings must be a list.", exit_code=2)
    projected_items: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_items):
        if type(item) is not dict:
            _refuse("stage_projection_invalid", f"repair_findings.findings[{idx}] must be an object.", exit_code=2)
        entry: dict[str, Any] = {
            "finding_id": _nonempty_str(item.get("finding_id"), f"repair_findings.findings[{idx}].finding_id"),
            "severity": _nonempty_str(item.get("severity"), f"repair_findings.findings[{idx}].severity"),
            "path": _norm_rel(item.get("path"), f"repair_findings.findings[{idx}].path"),
            "message": _nonempty_str(item.get("message"), f"repair_findings.findings[{idx}].message"),
            "blocking": item.get("blocking"),
        }
        if type(entry["blocking"]) is not bool:
            _refuse("stage_projection_invalid", f"repair_findings.findings[{idx}].blocking must be boolean.", exit_code=2)
        if "line" in item:
            if item["line"] is not None and (type(item["line"]) is not int or item["line"] < 1):
                _refuse("stage_projection_invalid", f"repair_findings.findings[{idx}].line must be a positive integer or null.", exit_code=2)
            entry["line"] = item["line"]
        if "step_id" in item:
            if item["step_id"] is not None:
                entry["step_id"] = _nonempty_str(item["step_id"], f"repair_findings.findings[{idx}].step_id")
            else:
                entry["step_id"] = None
        projected_items.append(entry)
    return subject, {
        "actual_diff_sha256": diff_sha,
        "candidate_commit": cand,
        "findings": projected_items,
    }


def build_coder_input(
    *,
    input_version: int = 1,
    prepared_task: dict[str, Any],
    implementation_plan: dict[str, Any],
    selected_step_ids: list[str] | tuple[str, ...],
    read_context: list[dict[str, Any]],
    writable_outputs: list[str] | tuple[str, ...],
    qualified_skills: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    attempt_id: str,
    repair_findings: dict[str, Any] | None = None,
    targeted_diagnostic: dict[str, Any] | str | None = None,
    method_refs: list[str] | tuple[str, ...] = (),
    prompt_version: str = "1.0",
    advice: list[dict[str, Any]] | None = None,
    sanitizer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    _packet_budget: StageInputBudget = StageInputBudget(),
    _retained_check_verifier: Callable[[dict[str, Any]], bool] | None = None,
    **unexpected: Any,
) -> dict[str, Any]:
    """Build a closed, sentinel-isolated outbound envelope for Coder (initial or repair pass)."""
    _reject_extra_kwargs("Coder", unexpected)
    budget = _require_packet_budget(_packet_budget)
    prep_id, prep_digest, prep_subject = _verify_upstream_header(prepared_task, PREPARED_TASK_SCHEMA, "prepared_task")
    plan_id, plan_digest, plan_subject = _verify_upstream_header(implementation_plan, IMPLEMENTATION_PLAN_SCHEMA, "implementation_plan")
    if (plan_subject["repo"], plan_subject["base"]) != (prep_subject["repo"], prep_subject["base"]):
        _refuse("stage_subject_mismatch", "implementation_plan subject does not match prepared_task subject.")
    if implementation_plan.get("prepared_task_digest") != prep_digest:
        _refuse("stage_subject_mismatch", "implementation_plan.prepared_task_digest does not match prepared_task.digest.")

    prep_proj = _project_prepared_fields(prepared_task, _CODER_PREP_FIELDS)
    permitted = prep_proj["permitted_write_scope"]
    step_ids = _nonempty_str_list(list(selected_step_ids), "selected_step_ids")
    if len(set(step_ids)) != len(step_ids):
        _refuse("stage_projection_invalid", "selected_step_ids must be unique.", exit_code=2)
    selected_steps = _project_plan_steps(implementation_plan, step_ids)
    for step in selected_steps:
        for tp in step["target_paths"]:
            if not _path_allowed(tp, permitted):
                _refuse("stage_scope_violation", f"Selected step target path {tp!r} is outside permitted_write_scope.")

    norm_outputs = [_norm_rel(p, "writable_outputs", reject_root=True) for p in _nonempty_str_list(list(writable_outputs), "writable_outputs")]
    for wp in norm_outputs:
        if not _path_allowed(wp, permitted):
            _refuse("stage_scope_violation", f"writable_outputs path {wp!r} is outside permitted_write_scope.")

    ctx = _normalize_snippets(read_context, "read_context")
    skills = _normalize_skills(qualified_skills)
    refs = _nonempty_str_list(list(method_refs), "method_refs", allow_empty=True)
    att_id = _nonempty_str(attempt_id, "attempt_id")
    pver = _nonempty_str(prompt_version, "prompt_version")
    verified_check_ids: set[str] = set()
    diag = _normalize_diagnostic(
        targeted_diagnostic,
        input_version=input_version,
        screen=(sanitizer is None),
        _retained_check_verifier=_retained_check_verifier,
        _verified_check_ids=verified_check_ids,
    )

    upstream = [
        {
            "artifact_id": prep_id,
            "artifact_digest": prep_digest,
            "projection_digest": digest(prep_proj, exclude_digest=False),
        },
        {
            "artifact_id": plan_id,
            "artifact_digest": plan_digest,
            "projection_digest": digest({"selected_steps": selected_steps}, exclude_digest=False),
        },
    ]

    rf_proj: dict[str, Any] | None = None
    if repair_findings is not None:
        rf_id, rf_digest, _ = _verify_upstream_header(repair_findings, REPAIR_FINDINGS_SCHEMA, "repair_findings")
        rf_subject, rf_proj = _project_repair_findings(repair_findings)
        if (rf_subject["repo"], rf_subject["base"]) != (prep_subject["repo"], prep_subject["base"]):
            _refuse("stage_subject_mismatch", "repair_findings subject does not match prepared_task subject.")
        upstream.append({
            "artifact_id": rf_id,
            "artifact_digest": rf_digest,
            "projection_digest": digest(rf_proj, exclude_digest=False),
        })

    payload: dict[str, Any] = {
        "prompt_version": pver,
        "qualified_skills": skills,
        "chat_history_included": False,
        "attempt_id": att_id,
        **prep_proj,
        "selected_steps": selected_steps,
        "read_context": ctx,
        "writable_outputs": sorted(set(norm_outputs)),
        "method_refs": refs,
        "repair_findings": rf_proj,
        "targeted_diagnostic": diag,
    }
    if advice is not None:
        norm_advice, adv_upstream = _normalize_advice_items(advice, "Coder.advice")
        upstream.extend(adv_upstream)
        payload["advice"] = norm_advice
    return _build_envelope(
        stage="Coder",
        input_version=input_version,
        subject={"repo": prep_subject["repo"], "base": prep_subject["base"], "head": None},
        upstream=upstream,
        payload=payload,
        sanitizer=sanitizer,
        _packet_budget=budget,
        _verified_check_ids=frozenset(verified_check_ids),
    )


def build_self_reviewer_input(
    *,
    input_version: int = 1,
    prepared_task: dict[str, Any],
    actual_diff: str,
    candidate_commit: str,
    claimed_outcomes: list[dict[str, str] | str] | tuple[dict[str, str] | str, ...],
    claimed_effects: list[dict[str, str] | str] | tuple[dict[str, str] | str, ...],
    qualified_skills: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    read_context: list[dict[str, Any]] | None = None,
    prompt_version: str = "1.0",
    advice: list[dict[str, Any]] | None = None,
    sanitizer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    _packet_budget: StageInputBudget = StageInputBudget(),
    _retained_check_verifier: Callable[[dict[str, Any]], bool] | None = None,
    **unexpected: Any,
) -> dict[str, Any]:
    """Build a closed, sentinel-isolated outbound envelope for SelfReviewer."""
    _reject_extra_kwargs("SelfReviewer", unexpected)
    budget = _require_packet_budget(_packet_budget)
    prep_id, prep_digest, prep_subject = _verify_upstream_header(prepared_task, PREPARED_TASK_SCHEMA, "prepared_task")
    prep_proj = _project_prepared_fields(prepared_task, _SELF_REVIEW_PREP_FIELDS)
    if type(actual_diff) is not str:
        _refuse("stage_projection_invalid", "actual_diff must be a string.", exit_code=2)
    cand = _hex(candidate_commit, _HEX40, "candidate_commit")
    outcomes = _normalize_claims(claimed_outcomes, "claimed_outcomes", _CLAIMED_OUTCOME_KEYS, "claim")
    effects = _normalize_claims(claimed_effects, "claimed_effects", _CLAIMED_EFFECT_KEYS, "effect")
    skills = _normalize_skills(qualified_skills)
    pver = _nonempty_str(prompt_version, "prompt_version")

    upstream = [{
        "artifact_id": prep_id,
        "artifact_digest": prep_digest,
        "projection_digest": digest(prep_proj, exclude_digest=False),
    }]
    payload: dict[str, Any] = {
        "prompt_version": pver,
        "qualified_skills": skills,
        "chat_history_included": False,
        **prep_proj,
        "actual_diff": actual_diff,
        "actual_diff_sha256": _sha256_text(actual_diff),
        "candidate_commit": cand,
        "claimed_outcomes": outcomes,
        "claimed_effects": effects,
    }
    if read_context is not None:
        if input_version != 2:
            _refuse("stage_projection_invalid", "SelfReviewer governing evidence requires input version 2.")
        payload["read_context"] = _normalize_snippets(read_context, "read_context")
    if advice is not None:
        norm_advice, adv_upstream = _normalize_advice_items(advice, "SelfReviewer.advice")
        upstream.extend(adv_upstream)
        payload["advice"] = norm_advice
    return _build_envelope(
        stage="SelfReviewer",
        input_version=input_version,
        subject={"repo": prep_subject["repo"], "base": prep_subject["base"], "head": cand},
        upstream=upstream,
        payload=payload,
        sanitizer=sanitizer,
        _packet_budget=budget,
    )


def build_advisory_input(
    *,
    input_version: int = 1,
    specialist_id: str,
    role: str,
    before: str,
    deliver_to: str,
    reads: list[str] | tuple[str, ...],
    projected_reads: dict[str, Any],
    prepared_task: dict[str, Any],
    qualified_skills: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    upstream_artifacts: list[dict[str, str]] | tuple[dict[str, str], ...] = (),
    candidate_commit: str | None = None,
    prompt_version: str = "1.0",
    sanitizer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    _packet_budget: StageInputBudget = StageInputBudget(),
    _retained_check_verifier: Callable[[dict[str, Any]], bool] | None = None,
    **unexpected: Any,
) -> dict[str, Any]:
    """Build a closed six-key advisory envelope for the selected input version.

    Programmatic specialist projector used by ``persona_workflow`` and
    ``staged_runner``. ``project_stage_input`` retains its closed built-in
    ``STAGES`` contract.
    """
    _reject_extra_kwargs(specialist_id, unexpected)
    budget = _require_packet_budget(_packet_budget)
    sid = _nonempty_str(specialist_id, "specialist_id")
    role_str = _nonempty_str(role, "role")
    if before not in STAGES:
        _refuse("stage_projection_invalid", f"Invalid advisory target stage {before!r}.", exit_code=2)
    if deliver_to not in _ADVICE_CONSUMER_PORTS:
        _refuse("stage_projection_invalid", f"Invalid advisory deliver_to port {deliver_to!r}.", exit_code=2)
    read_list = _nonempty_str_list(list(reads), "reads")
    if type(projected_reads) is not dict:
        _refuse("stage_projection_invalid", "projected_reads must be a JSON object.", exit_code=2)
    if input_version == 2 and "source.snippets" in projected_reads:
        projected_reads = {
            **projected_reads,
            "source.snippets": _normalize_snippets(projected_reads["source.snippets"], "source.snippets"),
        }
    projection_digest = (
        stage_projection_digest(projected_reads)
        if input_version == 2
        else digest(projected_reads, exclude_digest=False)
    )
    _reject_forbidden_history(projected_reads, label=f"{sid}.projected_reads")
    if set(projected_reads) != set(read_list):
        _refuse(
            "stage_projection_invalid",
            f"projected_reads keys {sorted(projected_reads)} do not match declared reads {sorted(read_list)}.",
            exit_code=2,
        )

    prep_id, prep_digest, prep_subject = _verify_upstream_header(prepared_task, PREPARED_TASK_SCHEMA, "prepared_task")
    skills = _normalize_skills(qualified_skills)
    pver = _nonempty_str(prompt_version, "prompt_version")
    head = _hex(candidate_commit, _HEX40, "candidate_commit") if candidate_commit is not None else None

    upstream = [{
        "artifact_id": prep_id,
        "artifact_digest": prep_digest,
        "projection_digest": projection_digest,
    }]
    for idx, ref in enumerate(upstream_artifacts):
        obj = _check_keys(ref, frozenset({"artifact_id", "artifact_digest", "projection_digest"}), frozenset(), f"upstream_artifacts[{idx}]")
        upstream.append({
            "artifact_id": _nonempty_str(obj["artifact_id"], f"upstream_artifacts[{idx}].artifact_id"),
            "artifact_digest": _hex(obj["artifact_digest"], _HEX64, f"upstream_artifacts[{idx}].artifact_digest"),
            "projection_digest": _hex(obj["projection_digest"], _HEX64, f"upstream_artifacts[{idx}].projection_digest"),
        })

    payload: dict[str, Any] = {
        "specialist_id": sid,
        "role": role_str,
        "before": before,
        "deliver_to": deliver_to,
        "reads": read_list,
        "projected_reads": copy.deepcopy(projected_reads),
        "prompt_version": pver,
        "qualified_skills": skills,
        "chat_history_included": False,
    }
    return _build_envelope(
        stage=sid,
        subject={"repo": prep_subject["repo"], "base": prep_subject["base"], "head": head},
        upstream=upstream,
        payload=payload,
        sanitizer=sanitizer,
        _packet_budget=budget,
        input_version=input_version,
        is_advisory=True,
    )


def project_stage_input(
    stage: str,
    request: dict[str, Any],
    *,
    input_version: int = 1,
    sanitizer: SanitizationSession | Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate and project a JSON request dict into the outbound envelope for ``stage``."""
    if stage not in STAGES:
        _refuse("stage_route_invalid", f"Unsupported stage {stage!r}; expected one of {list(STAGES)}.", exit_code=2)
    if type(request) is not dict:
        _refuse("stage_projection_invalid", "Projection request must be a JSON object.", exit_code=2)
    allowed = _PROJECT_ALLOWED_KWARGS[stage]
    reserved = sorted((set(request) & _RESERVED_CONTROL_KWARGS) - allowed)
    if reserved:
        _refuse("stage_projection_invalid", f"Undeclared field(s) {reserved} in {stage!r} projection request.", exit_code=2)
    if input_version == 2:
        # CLI files have a separate ingress bound. An in-memory projection
        # is charged for the returned envelope, including its digest.
        validate_stage_shape(request)
    else:
        _reject_floats_and_non_json(request)
    _reject_forbidden_history(request, label=f"{stage} projection request")
    if sanitizer is None:
        screen_sensitive(request)
    extra = set(request) - allowed
    if extra:
        _refuse("stage_projection_invalid", f"Undeclared field(s) {sorted(extra)} in {stage!r} projection request.", exit_code=2)
    forwarded = {key: request[key] for key in allowed if key in request}
    if stage == "ImplementationPlanner":
        for key in ("prepared_task", "source_snippets", "qualified_skills"):
            if key not in forwarded:
                _refuse("stage_projection_invalid", f"Missing required field {key!r} for {stage!r}.", exit_code=2)
        return build_planner_input(sanitizer=sanitizer, input_version=input_version, **forwarded)
    if stage == "Coder":
        for key in ("prepared_task", "implementation_plan", "selected_step_ids", "read_context", "writable_outputs", "qualified_skills", "attempt_id"):
            if key not in forwarded:
                _refuse("stage_projection_invalid", f"Missing required field {key!r} for {stage!r}.", exit_code=2)
        return build_coder_input(sanitizer=sanitizer, input_version=input_version, **forwarded)
    for key in ("prepared_task", "actual_diff", "candidate_commit", "claimed_outcomes", "claimed_effects", "qualified_skills"):
        if key not in forwarded:
            _refuse("stage_projection_invalid", f"Missing required field {key!r} for {stage!r}.", exit_code=2)
    return build_self_reviewer_input(sanitizer=sanitizer, input_version=input_version, **forwarded)


def _state_key(run_id: str) -> str:
    return f"{_SETTING_STATE_PREFIX}{run_id}"


def _op_key(run_id: str, stage: str, operation_key: str) -> str:
    token = hashlib.sha256(f"{run_id}\x00{stage}\x00{operation_key}".encode("utf-8")).hexdigest()
    return f"{_SETTING_OP_PREFIX}{token}"


def _load_state(db: Any, run_id: str) -> dict[str, Any]:
    row = db.execute("SELECT document FROM settings WHERE name=?", (_state_key(run_id),)).fetchone()
    if row is None:
        return {"run_id": run_id, "stages": {name: [] for name in ALL_STAGE_NAMES}}
    doc = loads(row[0])
    if doc.get("run_id") != run_id or type(doc.get("stages")) is not dict:
        _refuse("staged_workflow_corrupt", "Persisted staged workflow index failed integrity checks.", exit_code=70)
    return doc


def _save_state(db: Any, run_id: str, state: dict[str, Any]) -> None:
    db.execute(
        "INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
        (_state_key(run_id), canonical_bytes(state).decode("utf-8")),
    )


def _normalize_route_or_unknown(value: Any, label: str, *, allow_unknown: bool) -> dict[str, Any] | str:
    if allow_unknown and value == "unknown":
        return "unknown"
    if type(value) is not dict:
        _refuse("stage_artifact_invalid", f"{label} must be a JSON object" + (" or 'unknown'." if allow_unknown else "."), exit_code=2)
    _reject_floats_and_non_json(value)
    _reject_forbidden_history(value, label=label)
    screen_sensitive(value)
    return copy.deepcopy(value)


def _normalize_usage_cost(value: Any) -> dict[str, Any] | str:
    if value == "unknown":
        return "unknown"
    if type(value) is not dict:
        _refuse("stage_artifact_invalid", "usage_cost must be a JSON object or 'unknown'.", exit_code=2)
    _reject_floats_and_non_json(value)
    return copy.deepcopy(value)


def _normalize_sanitizer_meta(value: Any) -> dict[str, Any]:
    if value is None:
        return {"applied": False, "id": "none", "version": "none"}
    if type(value) is dict:
        _reject_floats_and_non_json(value)
        return copy.deepcopy(value)
    if type(value) is str and value.strip():
        return {"applied": True, "id": value, "version": "1.0"}
    _refuse("stage_artifact_invalid", "sanitizer metadata must be an object, string, or null.", exit_code=2)


def _make_receipt(
    *,
    stage: str,
    schema: str,
    artifact_id: str,
    operation_key: str,
    attempt_id: str,
    requested_route: Any,
    observed_route: Any,
    method_version: str,
    prompt_version: str,
    qualified_skills: list[dict[str, str]],
    input_digest: str,
    output_digest: str,
    predecessor_digests: list[str],
    sanitizer_meta: dict[str, Any],
    calls: int,
    usage_cost: Any,
    limitations: list[str],
    prompt_source: str | None = None,
    prompt_sha256: str | None = None,
) -> dict[str, Any]:
    if type(calls) is not int or calls < 0:
        _refuse("stage_artifact_invalid", "calls must be a non-negative integer.", exit_code=2)
    receipt: dict[str, Any] = {
        "stage": stage,
        "schema": schema,
        "artifact_id": artifact_id,
        "operation_id": operation_key,
        "attempt_id": _nonempty_str(attempt_id, "attempt_id", code="stage_artifact_invalid"),
        "requested_route": _normalize_route_or_unknown(requested_route, "requested_route", allow_unknown=True),
        "observed_route": _normalize_route_or_unknown(observed_route, "observed_route", allow_unknown=True),
        "method_version": _nonempty_str(method_version, "method_version", code="stage_artifact_invalid"),
        "prompt_version": _nonempty_str(prompt_version, "prompt_version", code="stage_artifact_invalid"),
        "qualified_skills": qualified_skills,
        "input_digest": _hex(input_digest, _HEX64, "input_digest", code="stage_artifact_invalid"),
        "output_digest": _hex(output_digest, _HEX64, "output_digest", code="stage_artifact_invalid"),
        "predecessor_digests": [_hex(d, _HEX64, "predecessor_digests[]", code="stage_artifact_invalid") for d in predecessor_digests],
        "sanitizer": sanitizer_meta,
        "calls": calls,
        "usage_cost": _normalize_usage_cost(usage_cost),
        "status": "valid",
        "limitations": list(dict.fromkeys(limitations)),
        "chat_history_included": False,
        "invalidation": None,
        "recorded_at": _now(),
    }
    if prompt_source is not None:
        receipt["prompt_source"] = _nonempty_str(prompt_source, "prompt_source", code="stage_artifact_invalid")
    if prompt_sha256 is not None:
        receipt["prompt_sha256"] = _hex(prompt_sha256, _HEX64, "prompt_sha256", code="stage_artifact_invalid")
    return receipt


def _validate_predecessor_receipts(
    state: dict[str, Any],
    *,
    run_id: str,
    stage: str,
    predecessor_digests: list[str],
    expected_digests: tuple[str, ...] = (),
    is_advisory: bool = False,
    expected_depends_on: tuple[str, ...] | None = None,
) -> None:
    """Bind ``predecessor_digests`` to currently valid active upstream receipt(s)."""
    if is_advisory:
        if not expected_depends_on:
            _refuse(
                "stage_artifact_invalid",
                f"Advisory stage {stage!r} must declare non-empty depends_on stages.",
                exit_code=2,
            )
        allowed_digests: set[str] = set()
        missing_deps: list[str] = []
        for name in expected_depends_on:
            entries = state["stages"].get(name, [])
            active = entries[-1] if entries else None
            if active is None or active.get("status") != "valid":
                _refuse(
                    "stage_subject_mismatch",
                    f"Declared advisory dependency {name!r} for {stage!r} has no valid active receipt on run {run_id!r}.",
                )
            active_digest = active["output_digest"]
            allowed_digests.add(active_digest)
            if active_digest not in predecessor_digests:
                missing_deps.append(name)
        for exp in expected_digests:
            if exp not in predecessor_digests:
                _refuse(
                    "stage_subject_mismatch",
                    f"Advisory stage {stage!r} predecessor_digests missing expected upstream digest {exp!r}.",
                )
        if missing_deps:
            _refuse(
                "stage_subject_mismatch",
                f"Advisory stage {stage!r} predecessor_digests missing active digest for declared depends_on {missing_deps}.",
            )
        unexpected = [d for d in predecessor_digests if d not in allowed_digests]
        if unexpected:
            _refuse(
                "stage_subject_mismatch",
                f"Advisory stage {stage!r} predecessor_digests contains stale or undeclared digest(s) {unexpected}.",
            )
        return

    required_stages = _REQUIRED_UPSTREAMS[stage]
    optional_stages = _OPTIONAL_UPSTREAMS[stage]
    if not required_stages and not optional_stages:
        if predecessor_digests:
            _refuse(
                "stage_subject_mismatch",
                f"Stage {stage!r} cannot declare predecessor_digests.",
            )
        return

    for exp in expected_digests:
        if exp not in predecessor_digests:
            _refuse(
                "stage_subject_mismatch",
                f"Stage {stage!r} predecessor_digests must include referenced upstream digest {exp!r}.",
            )

    allowed_digests = set()
    missing_or_stale: list[str] = []
    for req_stage in required_stages:
        up_entries = state["stages"].get(req_stage, [])
        active = up_entries[-1] if up_entries else None
        if active is None or active.get("status") != "valid":
            _refuse(
                "stage_subject_mismatch",
                f"Required upstream stage {req_stage!r} has no currently valid active receipt on run {run_id!r}.",
            )
        active_digest = active["output_digest"]
        allowed_digests.add(active_digest)
        if active_digest not in predecessor_digests:
            missing_or_stale.append(req_stage)

    for opt_stage in optional_stages:
        up_entries = state["stages"].get(opt_stage, [])
        active = up_entries[-1] if up_entries else None
        if active is not None and active.get("status") == "valid":
            allowed_digests.add(active["output_digest"])

    # Allow valid recorded advisory stage outputs ONLY when targeted at this stage's advice port.
    expected_advice_port = f"{stage}.advice"
    for sname, s_entries in state["stages"].items():
        if sname in ALL_STAGE_NAMES:
            continue
        s_active = s_entries[-1] if s_entries else None
        if (
            s_active is not None
            and s_active.get("status") == "valid"
            and s_active.get("deliver_to") == expected_advice_port
        ):
            allowed_digests.add(s_active["output_digest"])

    if missing_or_stale:
        _refuse(
            "stage_subject_mismatch",
            f"Stage {stage!r} predecessor_digests missing currently valid active digest for {missing_or_stale}.",
        )
    unexpected = [d for d in predecessor_digests if d not in allowed_digests]
    if unexpected:
        _refuse(
            "stage_subject_mismatch",
            f"Stage {stage!r} predecessor_digests contains stale or mismatched digest(s) {unexpected}.",
        )


def _prepare_invalidation_blobs(
    store: Any,
    state: dict[str, Any],
    *,
    stages: tuple[str, ...],
    revised_stage: str,
    reason: str,
    revised_artifact_id: str | None = None,
    revised_output_digest: str | None = None,
) -> tuple[dict[tuple[str, int], tuple[str, str]], list[str]]:
    """Pre-write invalidated receipt blobs via ``store.put_blob`` before a SQLite write tx."""
    replacements: dict[tuple[str, int], tuple[str, str]] = {}
    invalidated: list[str] = []
    ts = _now()
    for dep in stages:
        entries = state["stages"].get(dep, [])
        changed = False
        for idx, entry in enumerate(entries):
            if entry.get("status") == "valid":
                old_sha = entry["receipt_blob_sha"]
                prior_receipt = loads(store.get_blob(old_sha))
                updated_receipt = {
                    **prior_receipt,
                    "status": "invalidated",
                    "invalidation": {
                        "revised_stage": revised_stage,
                        "revised_artifact_id": revised_artifact_id,
                        "revised_output_digest": revised_output_digest,
                        "reason": reason,
                        "invalidated_at": ts,
                    },
                }
                new_sha = store.put_blob(canonical_bytes(updated_receipt), media_type="application/json")["sha256"]
                replacements[(dep, idx)] = (old_sha, new_sha)
                changed = True
        if changed:
            invalidated.append(dep)
    return replacements, invalidated


def _apply_invalidation_blobs(
    state: dict[str, Any],
    replacements: dict[tuple[str, int], tuple[str, str]],
) -> None:
    """Apply pre-written invalidation receipt blobs with optimistic concurrency checks."""
    for (dep, idx), (old_sha, new_sha) in replacements.items():
        entries = state["stages"].get(dep, [])
        if idx >= len(entries) or entries[idx].get("status") != "valid" or entries[idx].get("receipt_blob_sha") != old_sha:
            _refuse(
                "operation_key_conflict",
                f"Stage {dep!r} changed concurrently during invalidation; retry after inspecting status.",
                exit_code=4,
            )
    for (dep, idx), (_, new_sha) in replacements.items():
        entry = state["stages"][dep][idx]
        entry["receipt_blob_sha"] = new_sha
        entry["status"] = "invalidated"


def _receipt_identity(receipt: dict[str, Any]) -> str:
    """Digest the full semantic receipt identity used for reaffirmation vs revision checks."""
    return digest({
        "output_digest": receipt["output_digest"],
        "artifact_id": receipt["artifact_id"],
        "requested_route": receipt["requested_route"],
        "observed_route": receipt["observed_route"],
        "qualified_skills": receipt["qualified_skills"],
        "method_version": receipt["method_version"],
        "prompt_version": receipt["prompt_version"],
    }, exclude_digest=False)


def _needs_dependent_invalidation(
    store: Any,
    prior_active: dict[str, Any] | None,
    receipt: dict[str, Any],
) -> bool:
    """Return True if a new record revises the active artifact or its receipt identity."""
    if prior_active is None:
        return False
    if (
        prior_active.get("output_digest") != receipt["output_digest"]
        or prior_active.get("artifact_id") != receipt["artifact_id"]
    ):
        return True
    prior_receipt = loads(store.get_blob(prior_active["receipt_blob_sha"]))
    return _receipt_identity(prior_receipt) != _receipt_identity(receipt)


def _advisory_dependents_for(state: dict[str, Any], revised_stage: str) -> tuple[str, ...]:
    """Find all downstream built-in and recorded advisory stages affected by ``revised_stage``."""
    base_deps = list(_DEPENDENTS.get(revised_stage, ()))
    adv_deps: list[str] = []
    for name, entries in state["stages"].items():
        if name in ALL_STAGE_NAMES or not entries:
            continue
        meta = entries[-1]
        depends_on = meta.get("depends_on") or []
        deliver_to = meta.get("deliver_to")
        if revised_stage in depends_on:
            adv_deps.append(name)
            if type(deliver_to) is str and "." in deliver_to:
                consumer = deliver_to.split(".", 1)[0]
                if consumer in _DEPENDENTS and consumer not in base_deps:
                    base_deps.append(consumer)
                    for transitive in _DEPENDENTS[consumer]:
                        if transitive not in base_deps:
                            base_deps.append(transitive)
    if revised_stage not in ALL_STAGE_NAMES:
        entries = state["stages"].get(revised_stage, [])
        if entries:
            deliver_to = entries[-1].get("deliver_to")
            if type(deliver_to) is str and "." in deliver_to:
                consumer = deliver_to.split(".", 1)[0]
                if consumer in _DEPENDENTS and consumer not in base_deps:
                    base_deps.append(consumer)
                    for transitive in _DEPENDENTS[consumer]:
                        if transitive not in base_deps:
                            base_deps.append(transitive)
    return tuple(dict.fromkeys([*adv_deps, *base_deps]))


def _persist_stage_record(
    store: Any,
    *,
    run_id: str,
    stage: str,
    operation_key: str,
    request_digest: str,
    artifact: dict[str, Any],
    receipt: dict[str, Any],
    expected_predecessors: tuple[str, ...] = (),
    is_advisory: bool = False,
    advisory_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _nonempty_str(operation_key, "operation_key", code="stage_artifact_invalid")
    op_setting = _op_key(run_id, stage, operation_key)

    # Fast replay/conflict check and predecessor validation before writing any new blobs.
    prior_snap = store.db.execute("SELECT document FROM settings WHERE name=?", (op_setting,)).fetchone()
    if prior_snap is not None:
        meta = loads(prior_snap[0])
        if meta.get("request_digest") != request_digest:
            _refuse(
                "operation_key_conflict",
                f"Operation key {operation_key!r} for stage {stage!r} on run {run_id!r} was already bound to different inputs.",
                exit_code=4,
            )
        return {
            "artifact": loads(store.get_blob(meta["artifact_blob_sha"])),
            "receipt": loads(store.get_blob(meta["receipt_blob_sha"])),
            "replayed": True,
            "invocations_performed": 0,
        }

    state_snap = _load_state(store.db, run_id)
    expected_deps = (
        tuple(advisory_meta.get("depends_on", ()))
        if is_advisory and advisory_meta is not None
        else None
    )
    _validate_predecessor_receipts(
        state_snap,
        run_id=run_id,
        stage=stage,
        predecessor_digests=receipt["predecessor_digests"],
        expected_digests=expected_predecessors,
        is_advisory=is_advisory,
        expected_depends_on=expected_deps,
    )
    snap_entries = list(state_snap["stages"].get(stage, []))
    snap_active = snap_entries[-1] if snap_entries else None
    needs_invalidation = _needs_dependent_invalidation(store, snap_active, receipt)
    dependents = _advisory_dependents_for(state_snap, stage)
    replacements: dict[tuple[str, int], tuple[str, str]] = {}
    if needs_invalidation and dependents:
        replacements, _ = _prepare_invalidation_blobs(
            store,
            state_snap,
            stages=dependents,
            revised_stage=stage,
            revised_artifact_id=artifact["artifact_id"],
            revised_output_digest=receipt["output_digest"],
            reason=f"Upstream stage {stage} revised to artifact {artifact['artifact_id']}.",
        )

    # Write immutable content-addressed blobs outside the SQLite write transaction.
    artifact_blob_sha = store.put_blob(canonical_bytes(artifact), media_type="application/json")["sha256"]
    receipt_blob_sha = store.put_blob(canonical_bytes(receipt), media_type="application/json")["sha256"]

    with store.transaction() as db:
        prior = db.execute("SELECT document FROM settings WHERE name=?", (op_setting,)).fetchone()
        if prior is not None:
            meta = loads(prior[0])
            if meta.get("request_digest") != request_digest:
                _refuse(
                    "operation_key_conflict",
                    f"Operation key {operation_key!r} for stage {stage!r} on run {run_id!r} was already bound to different inputs.",
                    exit_code=4,
                )
            retained_artifact = loads(store.get_blob(meta["artifact_blob_sha"]))
            retained_receipt = loads(store.get_blob(meta["receipt_blob_sha"]))
            return {
                "artifact": retained_artifact,
                "receipt": retained_receipt,
                "replayed": True,
                "invocations_performed": 0,
            }

        state = _load_state(db, run_id)
        _validate_predecessor_receipts(
            state,
            run_id=run_id,
            stage=stage,
            predecessor_digests=receipt["predecessor_digests"],
            expected_digests=expected_predecessors,
            is_advisory=is_advisory,
            expected_depends_on=expected_deps,
        )
        entries = list(state["stages"].get(stage, []))
        prior_active = entries[-1] if entries else None
        if _needs_dependent_invalidation(store, prior_active, receipt):
            if not needs_invalidation:
                _refuse(
                    "operation_key_conflict",
                    f"Stage {stage!r} changed concurrently; retry after inspecting status.",
                    exit_code=4,
                )
            _apply_invalidation_blobs(state, replacements)
            # Also guard against a dependent entry appended concurrently after our snapshot.
            for dep in _advisory_dependents_for(state, stage):
                dep_entries = state["stages"].get(dep, [])
                if any(entry.get("status") == "valid" for entry in dep_entries):
                    _refuse(
                        "operation_key_conflict",
                        f"Dependent stage {dep!r} changed concurrently during invalidation; retry after inspecting status.",
                        exit_code=4,
                    )

        record_entry: dict[str, Any] = {
            "operation_id": operation_key,
            "artifact_id": artifact["artifact_id"],
            "output_digest": receipt["output_digest"],
            "artifact_blob_sha": artifact_blob_sha,
            "receipt_blob_sha": receipt_blob_sha,
            "status": "valid",
        }
        if advisory_meta is not None:
            record_entry.update(advisory_meta)
        entries.append(record_entry)
        state["stages"][stage] = entries
        db.execute(
            "INSERT INTO settings VALUES (?,?)",
            (op_setting, canonical_bytes({
                "run_id": run_id,
                "stage": stage,
                "operation_key": operation_key,
                "request_digest": request_digest,
                "artifact_blob_sha": artifact_blob_sha,
                "receipt_blob_sha": receipt_blob_sha,
            }).decode("utf-8")),
        )
        _save_state(db, run_id, state)

    return {
        "artifact": artifact,
        "receipt": receipt,
        "replayed": False,
        "invocations_performed": receipt["calls"],
    }


def _seal_artifact(raw: dict[str, Any], *, prefix: str, schema: str) -> dict[str, Any]:
    doc = copy.deepcopy(raw)
    doc.setdefault("schema", schema)
    supplied_digest = doc.pop("digest", None)
    supplied_id = doc.pop("artifact_id", None)
    # Compute digest over normalized body; artifact_id is part of the digest once assigned.
    if supplied_id is None:
        base_sha = digest(doc, exclude_digest=False)
        doc["artifact_id"] = f"{prefix}:{base_sha[:12]}"
    else:
        doc["artifact_id"] = _nonempty_str(supplied_id, "artifact_id", code="stage_artifact_invalid")
    computed = digest(doc, exclude_digest=True)
    if supplied_digest is not None:
        if _hex(supplied_digest, _HEX64, "digest", code="stage_artifact_invalid") != computed:
            _refuse("digest_mismatch", f"{prefix} digest does not match canonical artifact content.", exit_code=2)
    doc["digest"] = computed
    return doc


def prepare_code_task(
    store: Any,
    *,
    task_input: dict[str, Any],
    operation_key: str,
) -> dict[str, Any]:
    """Normalize ``CodeTaskInput/v1`` into durable keyed ``PreparedTask/v1``."""
    _check_keys(task_input, _TASK_INPUT_REQUIRED, _TASK_INPUT_OPTIONAL, "CodeTaskInput/v1")
    _reject_floats_and_non_json(task_input)
    screen_sensitive(task_input)
    if "schema" in task_input and task_input["schema"] not in CODE_TASK_INPUT_SCHEMAS:
        _refuse("stage_projection_invalid", f"Unsupported CodeTaskInput schema {task_input['schema']!r}.", exit_code=2)

    run_id = _uuid_str(task_input["run_id"], "run_id")
    repo = _nonempty_str(task_input["repository"], "repository")
    base_commit = _hex(task_input["base_commit"], _HEX40, "base_commit")
    story_id = _nonempty_str(task_input["story_id"], "story_id")
    story_revision = task_input.get("story_revision", 1)
    if type(story_revision) is not int or story_revision < 1:
        _refuse("stage_projection_invalid", "story_revision must be an integer >= 1.", exit_code=2)
    goal = _nonempty_str(task_input["goal"], "goal")
    non_goals = _str_list(task_input.get("non_goals", []), "non_goals", allow_empty=True)
    acceptance_criteria = _nonempty_str_list(task_input["acceptance_criteria"], "acceptance_criteria")
    permitted_write_scope = sorted(set(_norm_rel(p, "permitted_write_scope", reject_root=True) for p in _nonempty_str_list(task_input["permitted_write_scope"], "permitted_write_scope")))
    read_scope = sorted(set(_norm_rel(p, "read_scope") for p in _nonempty_str_list(task_input.get("read_scope", []), "read_scope", allow_empty=True)))
    permitted_effects = sorted(set(_nonempty_str_list(task_input.get("permitted_effects", []), "permitted_effects", allow_empty=True)))
    data_restrictions = sorted(set(_nonempty_str_list(task_input.get("data_restrictions", []), "data_restrictions", allow_empty=True)))
    developer_checks = sorted(set(_nonempty_str_list(task_input.get("developer_checks", []), "developer_checks", allow_empty=True)))
    constraints = _nonempty_str_list(task_input.get("constraints", []), "constraints", allow_empty=True)
    skills = _normalize_skills(task_input.get("qualified_skills", []), "qualified_skills")
    method_version = _nonempty_str(task_input.get("method_version", "1.0"), "method_version")
    requested_route = task_input.get("requested_route", {"provider": "unknown", "model": "unknown"})
    observed_route = task_input.get("observed_route", "unknown")
    sanitizer_meta = _normalize_sanitizer_meta(task_input.get("sanitizer"))
    limitations = _nonempty_str_list(task_input.get("limitations", []), "limitations", allow_empty=True)
    limitations.append(_NO_LIVE_QUAL_LIMITATION)

    normalized_task_input = copy.deepcopy(task_input)
    if "qualified_skills" in normalized_task_input:
        normalized_task_input["qualified_skills"] = skills
    task_input_digest = digest(normalized_task_input, exclude_digest=False)
    body = {
        "schema": PREPARED_TASK_SCHEMA,
        "artifact_id": f"prepared-task:{run_id}:{task_input_digest[:12]}",
        "run_id": run_id,
        "subject": {"repo": repo, "base": base_commit, "head": None},
        "story_id": story_id,
        "story_revision": story_revision,
        "goal": goal,
        "non_goals": non_goals,
        "acceptance_criteria": acceptance_criteria,
        "permitted_write_scope": permitted_write_scope,
        "read_scope": read_scope,
        "permitted_effects": permitted_effects,
        "data_restrictions": data_restrictions,
        "developer_checks": developer_checks,
        "constraints": constraints,
        "task_input_digest": task_input_digest,
    }
    artifact = {**body, "digest": digest(body, exclude_digest=True)}
    _validate_schema("prepared-task-v1.schema.json", artifact)

    receipt = _make_receipt(
        stage="PreparedTask",
        schema=PREPARED_TASK_SCHEMA,
        artifact_id=artifact["artifact_id"],
        operation_key=operation_key,
        attempt_id=f"prepare:{operation_key}",
        requested_route=requested_route,
        observed_route=observed_route,
        method_version=method_version,
        prompt_version="1.0",
        qualified_skills=skills,
        input_digest=task_input_digest,
        output_digest=artifact["digest"],
        predecessor_digests=[],
        sanitizer_meta=sanitizer_meta,
        calls=0,
        usage_cost="unknown",
        limitations=limitations,
    )
    req_digest = digest({"stage": "PreparedTask", "task_input": normalized_task_input}, exclude_digest=False)
    return _persist_stage_record(
        store,
        run_id=run_id,
        stage="PreparedTask",
        operation_key=operation_key,
        request_digest=req_digest,
        artifact=artifact,
        receipt=receipt,
    )


def record_implementation_plan(
    store: Any,
    *,
    run_id: str,
    operation_key: str,
    prepared_task: dict[str, Any],
    plan: dict[str, Any],
    attempt_id: str,
    requested_route: dict[str, Any] | str,
    observed_route: dict[str, Any] | str = "unknown",
    method_version: str = "1.0",
    prompt_version: str = "1.0",
    qualified_skills: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    input_digest: str | None = None,
    sanitizer: dict[str, Any] | str | None = None,
    calls: int = 1,
    usage_cost: dict[str, Any] | str = "unknown",
    limitations: list[str] | tuple[str, ...] = (),
    prompt_source: str | None = None,
    prompt_sha256: str | None = None,
) -> dict[str, Any]:
    """Validate and durably record an ``ImplementationPlan/v1`` artifact and receipt."""
    run_id = _uuid_str(run_id, "run_id", code="stage_artifact_invalid")
    _, prep_digest, prep_subject = _verify_upstream_header(prepared_task, PREPARED_TASK_SCHEMA, "prepared_task")
    permitted = [_norm_rel(p, "prepared_task.permitted_write_scope", reject_root=True) for p in _nonempty_str_list(prepared_task.get("permitted_write_scope"), "prepared_task.permitted_write_scope")]

    if type(plan) is not dict:
        _refuse("stage_artifact_invalid", "plan must be a JSON object.", exit_code=2)
    _reject_floats_and_non_json(plan)
    _reject_forbidden_history(plan, label="ImplementationPlan/v1")
    screen_sensitive(plan)
    artifact = _seal_artifact(plan, prefix="plan", schema=IMPLEMENTATION_PLAN_SCHEMA)
    _validate_schema("implementation-plan-v1.schema.json", artifact)

    plan_subject = _extract_subject(artifact, "ImplementationPlan/v1")
    if plan_subject != {"repo": prep_subject["repo"], "base": prep_subject["base"], "head": None}:
        _refuse("stage_subject_mismatch", "ImplementationPlan/v1 subject does not match PreparedTask/v1 subject.")
    if artifact["prepared_task_digest"] != prep_digest:
        _refuse("stage_subject_mismatch", "ImplementationPlan/v1.prepared_task_digest does not match PreparedTask/v1.digest.")
    if artifact["base_commit"] != prep_subject["base"]:
        _refuse("stage_subject_mismatch", "ImplementationPlan/v1.base_commit does not match PreparedTask/v1.subject.base.")

    seen_step_ids: set[str] = set()
    prev_order = 0
    for step in artifact["steps"]:
        if step["step_id"] in seen_step_ids:
            _refuse("stage_artifact_invalid", f"Duplicate step_id {step['step_id']!r} in ImplementationPlan/v1.", exit_code=2)
        seen_step_ids.add(step["step_id"])
        if step["order"] <= prev_order:
            _refuse("stage_artifact_invalid", "ImplementationPlan/v1 steps must be strictly ordered by ascending integer 'order'.", exit_code=2)
        prev_order = step["order"]
        for tp in step["target_paths"]:
            rel = _norm_rel(tp, "step.target_paths", reject_root=True, code="stage_scope_violation")
            if not _path_allowed(rel, permitted):
                _refuse("stage_scope_violation", f"Plan step {step['step_id']!r} target_path {rel!r} expands outside permitted_write_scope.")
    for sp in artifact.get("scope_summary", []):
        rel = _norm_rel(sp, "scope_summary", reject_root=True, code="stage_scope_violation")
        if not _path_allowed(rel, permitted):
            _refuse("stage_scope_violation", f"Plan scope_summary path {rel!r} expands outside permitted_write_scope.")

    skills = _normalize_skills(qualified_skills, code="stage_artifact_invalid")
    caller_lims = _nonempty_str_list(list(limitations), "limitations", allow_empty=True, code="stage_artifact_invalid")
    lims = caller_lims + [_NO_LIVE_QUAL_LIMITATION]
    in_digest = input_digest if input_digest is not None else digest({"prepared_task_digest": prep_digest, "prompt_version": prompt_version, "qualified_skills": skills}, exclude_digest=False)
    receipt = _make_receipt(
        stage="ImplementationPlanner",
        schema=IMPLEMENTATION_PLAN_SCHEMA,
        artifact_id=artifact["artifact_id"],
        operation_key=operation_key,
        attempt_id=attempt_id,
        requested_route=requested_route,
        observed_route=observed_route,
        method_version=method_version,
        prompt_version=prompt_version,
        qualified_skills=skills,
        input_digest=in_digest,
        output_digest=artifact["digest"],
        predecessor_digests=[prep_digest],
        sanitizer_meta=_normalize_sanitizer_meta(sanitizer),
        calls=calls,
        usage_cost=usage_cost,
        limitations=lims,
        prompt_source=prompt_source,
        prompt_sha256=prompt_sha256,
    )
    req_digest = digest({
        "stage": "ImplementationPlanner",
        "prepared_task_digest": prep_digest,
        "artifact_digest": artifact["digest"],
        "attempt_id": attempt_id,
        "input_digest": in_digest,
    }, exclude_digest=False)
    return _persist_stage_record(
        store,
        run_id=run_id,
        stage="ImplementationPlanner",
        operation_key=operation_key,
        request_digest=req_digest,
        artifact=artifact,
        receipt=receipt,
        expected_predecessors=(prep_digest,),
    )


def record_coder_proposal(
    store: Any,
    *,
    run_id: str,
    operation_key: str,
    prepared_task: dict[str, Any],
    implementation_plan: dict[str, Any],
    proposal: dict[str, Any],
    attempt_id: str,
    requested_route: dict[str, Any] | str,
    observed_route: dict[str, Any] | str = "unknown",
    method_version: str = "1.0",
    prompt_version: str = "1.0",
    qualified_skills: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    input_digest: str | None = None,
    predecessor_digests: list[str] | tuple[str, ...] | None = None,
    sanitizer: dict[str, Any] | str | None = None,
    calls: int = 1,
    usage_cost: dict[str, Any] | str = "unknown",
    limitations: list[str] | tuple[str, ...] = (),
    prompt_source: str | None = None,
    prompt_sha256: str | None = None,
) -> dict[str, Any]:
    """Validate and durably record a ``WorkerProposal/v1`` artifact and receipt."""
    run_id = _uuid_str(run_id, "run_id", code="stage_artifact_invalid")
    _, prep_digest, prep_subject = _verify_upstream_header(prepared_task, PREPARED_TASK_SCHEMA, "prepared_task")
    _, plan_digest, plan_subject = _verify_upstream_header(implementation_plan, IMPLEMENTATION_PLAN_SCHEMA, "implementation_plan")
    if (plan_subject["repo"], plan_subject["base"]) != (prep_subject["repo"], prep_subject["base"]):
        _refuse("stage_subject_mismatch", "implementation_plan subject does not match prepared_task subject.")
    permitted = [_norm_rel(p, "prepared_task.permitted_write_scope", reject_root=True) for p in _nonempty_str_list(prepared_task.get("permitted_write_scope"), "prepared_task.permitted_write_scope")]
    plan_step_ids = {s["step_id"] for s in implementation_plan.get("steps", []) if type(s) is dict and "step_id" in s}

    if type(proposal) is not dict:
        _refuse("stage_artifact_invalid", "proposal must be a JSON object.", exit_code=2)
    _reject_floats_and_non_json(proposal)
    _reject_forbidden_history(proposal, label="WorkerProposal/v1")
    screen_sensitive(proposal)
    if proposal.get("claims_are_evidence") is not False:
        _refuse("stage_invariant_violation", "WorkerProposal/v1 must set claims_are_evidence=false.")
    artifact = _seal_artifact(proposal, prefix="proposal", schema=WORKER_PROPOSAL_SCHEMA)
    _validate_schema("worker-proposal-v1.schema.json", artifact)

    prop_subject = _extract_subject(artifact, "WorkerProposal/v1")
    if (prop_subject["repo"], prop_subject["base"]) != (prep_subject["repo"], prep_subject["base"]):
        _refuse("stage_subject_mismatch", "WorkerProposal/v1 subject does not match PreparedTask/v1 subject.")
    if artifact["plan_digest"] != plan_digest:
        _refuse("stage_subject_mismatch", "WorkerProposal/v1.plan_digest does not match ImplementationPlan/v1.digest.")
    if artifact["base_commit"] != prep_subject["base"]:
        _refuse("stage_subject_mismatch", "WorkerProposal/v1.base_commit does not match PreparedTask/v1.subject.base.")
    unknown_steps = sorted(set(artifact["selected_step_ids"]) - plan_step_ids)
    if unknown_steps:
        _refuse("stage_subject_mismatch", f"WorkerProposal/v1 references unknown plan step(s): {unknown_steps}.")
    for cp in artifact["changed_paths"]:
        rel = _norm_rel(cp, "changed_paths", reject_root=True, code="stage_scope_violation")
        if not _path_allowed(rel, permitted):
            _refuse("stage_scope_violation", f"WorkerProposal/v1 changed path {rel!r} is outside permitted_write_scope.")

    skills = _normalize_skills(qualified_skills, code="stage_artifact_invalid")
    preds = list(predecessor_digests) if predecessor_digests is not None else [prep_digest, plan_digest]
    caller_lims = _nonempty_str_list(list(limitations), "limitations", allow_empty=True, code="stage_artifact_invalid")
    lims = caller_lims + ["WorkerProposal claims are never treated as verification evidence.", _NO_LIVE_QUAL_LIMITATION]
    in_digest = input_digest if input_digest is not None else digest({"plan_digest": plan_digest, "selected_step_ids": artifact["selected_step_ids"], "attempt_id": attempt_id}, exclude_digest=False)
    receipt = _make_receipt(
        stage="Coder",
        schema=WORKER_PROPOSAL_SCHEMA,
        artifact_id=artifact["artifact_id"],
        operation_key=operation_key,
        attempt_id=attempt_id,
        requested_route=requested_route,
        observed_route=observed_route,
        method_version=method_version,
        prompt_version=prompt_version,
        qualified_skills=skills,
        input_digest=in_digest,
        output_digest=artifact["digest"],
        predecessor_digests=preds,
        sanitizer_meta=_normalize_sanitizer_meta(sanitizer),
        calls=calls,
        usage_cost=usage_cost,
        limitations=lims,
        prompt_source=prompt_source,
        prompt_sha256=prompt_sha256,
    )
    req_digest = digest({
        "stage": "Coder",
        "prepared_task_digest": prep_digest,
        "plan_digest": plan_digest,
        "artifact_digest": artifact["digest"],
        "attempt_id": attempt_id,
        "input_digest": in_digest,
    }, exclude_digest=False)
    return _persist_stage_record(
        store,
        run_id=run_id,
        stage="Coder",
        operation_key=operation_key,
        request_digest=req_digest,
        artifact=artifact,
        receipt=receipt,
        expected_predecessors=(prep_digest, plan_digest),
    )


def record_self_review_findings(
    store: Any,
    *,
    run_id: str,
    operation_key: str,
    prepared_task: dict[str, Any],
    findings: dict[str, Any],
    attempt_id: str,
    requested_route: dict[str, Any] | str,
    observed_route: dict[str, Any] | str = "unknown",
    method_version: str = "1.0",
    prompt_version: str = "1.0",
    qualified_skills: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    input_digest: str | None = None,
    predecessor_digests: list[str] | tuple[str, ...] | None = None,
    sanitizer: dict[str, Any] | str | None = None,
    calls: int = 1,
    usage_cost: dict[str, Any] | str = "unknown",
    limitations: list[str] | tuple[str, ...] = (),
    prompt_source: str | None = None,
    prompt_sha256: str | None = None,
) -> dict[str, Any]:
    """Validate and durably record a ``RepairFindings/v1`` artifact and receipt."""
    run_id = _uuid_str(run_id, "run_id", code="stage_artifact_invalid")
    _, prep_digest, prep_subject = _verify_upstream_header(prepared_task, PREPARED_TASK_SCHEMA, "prepared_task")

    if type(findings) is not dict:
        _refuse("stage_artifact_invalid", "findings must be a JSON object.", exit_code=2)
    _reject_floats_and_non_json(findings)
    _reject_forbidden_history(findings, label="RepairFindings/v1")
    screen_sensitive(findings)
    for key, expected in (
        ("self_review_only", True),
        ("substitutes_for_review", False),
        ("substitutes_for_qa", False),
        ("delivery_authorized", False),
        ("publication", None),
    ):
        if key not in findings or findings[key] is not expected:
            _refuse("stage_invariant_violation", f"RepairFindings/v1 must set {key}={expected!r}.")
    artifact = _seal_artifact(findings, prefix="self-review", schema=REPAIR_FINDINGS_SCHEMA)
    _validate_schema("repair-findings-v1.schema.json", artifact)

    rf_subject = _extract_subject(artifact, "RepairFindings/v1")
    if (rf_subject["repo"], rf_subject["base"]) != (prep_subject["repo"], prep_subject["base"]):
        _refuse("stage_subject_mismatch", "RepairFindings/v1 subject does not match PreparedTask/v1 subject.")
    if rf_subject["head"] != artifact["candidate_commit"]:
        _refuse("stage_subject_mismatch", "RepairFindings/v1 subject.head must equal candidate_commit.")
    if artifact["clean"] is True and any(item["blocking"] for item in artifact["findings"]):
        _refuse("stage_invariant_violation", "RepairFindings/v1 cannot be marked clean when blocking findings exist.")

    skills = _normalize_skills(qualified_skills, code="stage_artifact_invalid")
    preds = list(predecessor_digests) if predecessor_digests is not None else [prep_digest]
    caller_lims = _nonempty_str_list(list(limitations), "limitations", allow_empty=True, code="stage_artifact_invalid")
    lims = caller_lims + [_NON_SUBSTITUTION_LIMITATION, _NO_LIVE_QUAL_LIMITATION]
    in_digest = input_digest if input_digest is not None else digest({
        "prepared_task_digest": prep_digest,
        "actual_diff_sha256": artifact["actual_diff_sha256"],
        "candidate_commit": artifact["candidate_commit"],
    }, exclude_digest=False)
    receipt = _make_receipt(
        stage="SelfReviewer",
        schema=REPAIR_FINDINGS_SCHEMA,
        artifact_id=artifact["artifact_id"],
        operation_key=operation_key,
        attempt_id=attempt_id,
        requested_route=requested_route,
        observed_route=observed_route,
        method_version=method_version,
        prompt_version=prompt_version,
        qualified_skills=skills,
        input_digest=in_digest,
        output_digest=artifact["digest"],
        predecessor_digests=preds,
        sanitizer_meta=_normalize_sanitizer_meta(sanitizer),
        calls=calls,
        usage_cost=usage_cost,
        limitations=lims,
        prompt_source=prompt_source,
        prompt_sha256=prompt_sha256,
    )
    req_digest = digest({
        "stage": "SelfReviewer",
        "prepared_task_digest": prep_digest,
        "artifact_digest": artifact["digest"],
        "attempt_id": attempt_id,
        "input_digest": in_digest,
    }, exclude_digest=False)
    return _persist_stage_record(
        store,
        run_id=run_id,
        stage="SelfReviewer",
        operation_key=operation_key,
        request_digest=req_digest,
        artifact=artifact,
        receipt=receipt,
        expected_predecessors=(prep_digest,),
    )


def record_advisory_output(
    store: Any,
    *,
    run_id: str,
    operation_key: str,
    specialist_id: str,
    prepared_task: dict[str, Any],
    advisory: dict[str, Any],
    attempt_id: str,
    requested_route: dict[str, Any] | str,
    observed_route: dict[str, Any] | str = "unknown",
    method_version: str = "1.0",
    prompt_version: str = "1.0",
    prompt_source: str | None = None,
    prompt_sha256: str | None = None,
    qualified_skills: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    input_digest: str | None = None,
    predecessor_digests: list[str] | tuple[str, ...] | None = None,
    depends_on: list[str] | tuple[str, ...] = ("PreparedTask",),
    sanitizer: dict[str, Any] | str | None = None,
    calls: int = 1,
    usage_cost: dict[str, Any] | str = "unknown",
    limitations: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Validate and durably record a read-only ``sensei.code.advisory-output/1.0`` artifact."""
    run_id = _uuid_str(run_id, "run_id", code="stage_artifact_invalid")
    sid = _nonempty_str(specialist_id, "specialist_id", code="stage_artifact_invalid")
    _, prep_digest, prep_subject = _verify_upstream_header(prepared_task, PREPARED_TASK_SCHEMA, "prepared_task")

    if type(advisory) is not dict:
        _refuse("stage_artifact_invalid", "advisory must be a JSON object.", exit_code=2)
    _reject_floats_and_non_json(advisory)
    _reject_forbidden_history(advisory, label=f"AdvisoryOutput:{sid}")
    screen_sensitive(advisory)
    for key, expected in (
        ("advisory_only", True),
        ("workspace_mutated", False),
        ("scope_expanded", False),
    ):
        if key not in advisory or advisory[key] is not expected:
            _refuse("stage_invariant_violation", f"Advisory output must set {key}={expected!r}.")
    if advisory.get("specialist_id") != sid:
        _refuse("stage_artifact_invalid", "advisory.specialist_id does not match specialist_id.", exit_code=2)
    artifact = _seal_artifact(advisory, prefix=f"advisory:{sid}", schema=ADVISORY_OUTPUT_SCHEMA)
    _validate_schema("advisory-output-v1.schema.json", artifact)

    adv_subject = _extract_subject(artifact, f"AdvisoryOutput:{sid}")
    if (adv_subject["repo"], adv_subject["base"]) != (prep_subject["repo"], prep_subject["base"]):
        _refuse("stage_subject_mismatch", f"Advisory output for {sid!r} subject does not match PreparedTask/v1 subject.")

    skills = _normalize_skills(qualified_skills, code="stage_artifact_invalid")
    if type(depends_on) not in (list, tuple) or not depends_on:
        _refuse("stage_artifact_invalid", "advisory depends_on must be a non-empty list of stage names.", exit_code=2)
    dep_list: list[str] = []
    seen_deps: set[str] = set()
    for dep in depends_on:
        dep_name = _nonempty_str(dep, "depends_on[]", code="stage_artifact_invalid")
        if dep_name in seen_deps:
            _refuse("stage_artifact_invalid", f"Duplicate stage {dep_name!r} in advisory depends_on.", exit_code=2)
        seen_deps.add(dep_name)
        dep_list.append(dep_name)
    preds = list(predecessor_digests) if predecessor_digests is not None else [prep_digest]
    caller_lims = _nonempty_str_list(list(limitations), "limitations", allow_empty=True, code="stage_artifact_invalid")
    lims = caller_lims + ["Advisory specialist output is read-only and grants no write or verification authority."]
    in_digest = input_digest if input_digest is not None else digest({
        "specialist_id": sid,
        "prepared_task_digest": prep_digest,
        "prompt_version": prompt_version,
        "qualified_skills": skills,
    }, exclude_digest=False)
    receipt = _make_receipt(
        stage=sid,
        schema=ADVISORY_OUTPUT_SCHEMA,
        artifact_id=artifact["artifact_id"],
        operation_key=operation_key,
        attempt_id=attempt_id,
        requested_route=requested_route,
        observed_route=observed_route,
        method_version=method_version,
        prompt_version=prompt_version,
        qualified_skills=skills,
        input_digest=in_digest,
        output_digest=artifact["digest"],
        predecessor_digests=preds,
        sanitizer_meta=_normalize_sanitizer_meta(sanitizer),
        calls=calls,
        usage_cost=usage_cost,
        limitations=lims,
        prompt_source=prompt_source,
        prompt_sha256=prompt_sha256,
    )
    req_digest = digest({
        "stage": sid,
        "prepared_task_digest": prep_digest,
        "artifact_digest": artifact["digest"],
        "attempt_id": attempt_id,
        "input_digest": in_digest,
    }, exclude_digest=False)
    return _persist_stage_record(
        store,
        run_id=run_id,
        stage=sid,
        operation_key=operation_key,
        request_digest=req_digest,
        artifact=artifact,
        receipt=receipt,
        expected_predecessors=(prep_digest,),
        is_advisory=True,
        advisory_meta={
            "kind": "advisory/1",
            "deliver_to": artifact["deliver_to"],
            "depends_on": dep_list,
        },
    )


def invalidate_dependents(
    store: Any,
    *,
    run_id: str,
    revised_stage: str,
    reason: str,
) -> dict[str, Any]:
    """Invalidate only downstream dependent stage receipts, preserving unaffected upstream receipts."""
    run_id = _uuid_str(run_id, "run_id", code="stage_artifact_invalid")
    if type(revised_stage) is not str or not revised_stage.strip():
        _refuse("stage_route_invalid", f"Unknown revised_stage {revised_stage!r}.", exit_code=2)
    reason = _nonempty_str(reason, "reason", code="stage_artifact_invalid")
    state_snap = _load_state(store.db, run_id)
    if revised_stage not in ALL_STAGE_NAMES and revised_stage not in state_snap["stages"]:
        _refuse("stage_route_invalid", f"Unknown revised_stage {revised_stage!r}.", exit_code=2)
    dependents = _advisory_dependents_for(state_snap, revised_stage)
    revised_entries_snap = state_snap["stages"].get(revised_stage, [])
    revised_active_snap = revised_entries_snap[-1] if revised_entries_snap else None
    replacements, invalidated = _prepare_invalidation_blobs(
        store,
        state_snap,
        stages=dependents,
        revised_stage=revised_stage,
        revised_artifact_id=revised_active_snap.get("artifact_id") if revised_active_snap else None,
        revised_output_digest=revised_active_snap.get("output_digest") if revised_active_snap else None,
        reason=reason,
    )
    with store.transaction() as db:
        state = _load_state(db, run_id)
        _apply_invalidation_blobs(state, replacements)
        for dep in _advisory_dependents_for(state, revised_stage):
            dep_entries = state["stages"].get(dep, [])
            if any(entry.get("status") == "valid" for entry in dep_entries):
                _refuse(
                    "operation_key_conflict",
                    f"Dependent stage {dep!r} changed concurrently during invalidation; retry after inspecting status.",
                    exit_code=4,
                )
        _save_state(db, run_id, state)
        all_names = [*ALL_STAGE_NAMES, *(k for k in state["stages"] if k not in ALL_STAGE_NAMES)]
        preserved = [
            name for name in all_names
            if name not in invalidated and state["stages"].get(name) and state["stages"][name][-1].get("status") == "valid"
        ]
    return {
        "run_id": run_id,
        "revised_stage": revised_stage,
        "reason": reason,
        "invalidated_stages": invalidated,
        "preserved_valid_stages": preserved,
    }


def inspect_staged_workflow(store: Any, *, run_id: str) -> dict[str, Any]:
    """Return full per-stage status, active vs invalidated receipts, and core invariants."""
    run_id = _uuid_str(run_id, "run_id", code="stage_artifact_invalid")
    state = _load_state(store.db, run_id)
    stages_out: dict[str, Any] = {}
    valid_stages: list[str] = []
    invalidated_stages: list[str] = []
    stage_names = [*ALL_STAGE_NAMES, *(k for k in sorted(state["stages"]) if k not in ALL_STAGE_NAMES)]
    for name in stage_names:
        entries = state["stages"].get(name, [])
        receipts = [loads(store.get_blob(e["receipt_blob_sha"])) for e in entries]
        active = receipts[-1] if receipts else None
        status = active["status"] if active is not None else "missing"
        if status == "valid":
            valid_stages.append(name)
        elif status == "invalidated":
            invalidated_stages.append(name)
        stage_info: dict[str, Any] = {
            "status": status,
            "active_artifact_digest": active["output_digest"] if active is not None else None,
            "active_receipt": active,
            "valid_count": sum(1 for r in receipts if r["status"] == "valid"),
            "invalidated_count": sum(1 for r in receipts if r["status"] == "invalidated"),
            "receipts": receipts,
        }
        if name not in ALL_STAGE_NAMES and entries:
            stage_info["kind"] = entries[-1].get("kind", "advisory/1")
            if "deliver_to" in entries[-1]:
                stage_info["deliver_to"] = entries[-1]["deliver_to"]
            if "depends_on" in entries[-1]:
                stage_info["depends_on"] = list(entries[-1]["depends_on"])
        stages_out[name] = stage_info
    return {
        "schema": STATUS_SCHEMA,
        "run_id": run_id,
        "stages": stages_out,
        "valid_stages": valid_stages,
        "invalidated_stages": invalidated_stages,
        "invariants": {
            "chat_history_included": False,
            "claims_are_evidence": False,
            "self_review_only": True,
            "substitutes_for_review": False,
            "substitutes_for_qa": False,
            "delivery_authorized": False,
            "publication": None,
            "live_multi_agent_qualified": False,
        },
    }
