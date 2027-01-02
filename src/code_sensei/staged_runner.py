"""Live staged standalone implementation runner.

Extends ``staged_workflow.py`` (#137), ``sanitization.py`` (#140), and
``delivery_integrity.py`` (#138) to execute separately configured live
``ImplementationPlanner`` -> ``Coder`` (+ bounded repair loop) ->
``SelfReviewer`` stages inside an isolated Git worktree, followed by
deterministic `#138` reconciliation and frozen ``CandidateHandoff/v1`` emission.

Guarantees:
- Zero hidden fallback: unavailable or unqualified route overrides fail closed.
- Zero growing chat history: every stage and repair call receives only declared
  allowlisted projections with ``chat_history_included: false``.
- One task-scoped ``SanitizationSession`` covers every outbound model call.
- Worker proposals and claims are never verification evidence.
- ``SelfReviewer`` never substitutes for independent ``ReviewSensei`` or
  ``QASensei``.
- Frozen ``CandidateHandoff/v1`` records replay idempotently with zero new
  model calls and zero workspace or subprocess mutations.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import tempfile
import threading
import time
import uuid
from decimal import Decimal, InvalidOperation
from functools import partial, wraps
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Mapping

from jsonschema import Draft202012Validator

from . import context_checkpoint as context_receipts
from .build_receipt import record_build_receipt, validate_build_receipt, verify_build_receipt
from .delivery_integrity import (
    ADMITTED_METHODS,
    CONTRACT_SCHEMA,
    PERMITTED_EFFECTS,
    build_candidate_handoff,
    compute_git_diff_tree_inventory,
    inspect_candidate_handoff,
    reconcile_delivery_integrity,
    verify_delivery_integrity_receipt,
)
from .errors import CodeSenseiError
from .llm_routing import CodeRouteOverrides, provider_resolution_request
from .outbound_privacy import (
    bind_privacy_task, privacy_enabled, refuse_opaque_outbound, staged_run_privacy_key,
    staged_run_requires_privacy, verify_packet,
)
from .persona_workflow import (
    ADVISORY_KIND,
    ADVISORY_OUTPUT_WIRE_SCHEMA,
    BUILTIN_STAGE_PROMPTS,
    DEFAULT_RECIPE_ID,
    legacy_workflow_digest,
    project_advisory_reads,
    resolve_effective_workflow_runtime,
)
from .process import ProcessBoundaryError, minimal_environment, run_bounded
from .provider_contracts import (
    integration_enabled, ledger_key, preflight_workflow, proven_no_dispatch, reconcile_original,
    refuse_unintegrated_provider, stage_attempt,
)
from .sanitization import SANITIZATION_MODES, SanitizationSession, validate_sanitization_report
from .context_preflight import StagePacket
from .context_repair import FailureSubject, PeerReference, peer_failure
from .staged_context import SelectedContext, SelectedExecution
from .staged_context_repair import (
    freeze_repair_required_paths,
    prepare_selected_repair,
    repair_diagnostic,
    validate_repair_selection,
)
from .staged_api import API_ROUTES, StageApiNotSent, dispatch_stage_api, preflight_api_route
from .staged_api import _encode as _encode_api_request
from .staged_api import _request as _build_api_request
from .staged_cli import dispatch_stage_cli, preflight_cli_route
from .staged_cli_contract import CLI_PROFILES
from .staged_evidence import (
    COMPACT_SOURCE_COVERAGE, DEFAULT_CLAUDE_TURNS, DEFAULT_STAGE_TIMEOUT, StageInputBudget, capacity_error, projected_utf8_pages,
    project_source_batches, read_pinned_sources as _read_pinned_source_snippets, source_inventory, wire_digest,
)
from .staged_workflow import (
    ASSERTION_JSON_EVIDENCE_SCHEMA,
    STAGES,
    build_advisory_input,
    build_coder_input,
    build_planner_input,
    build_self_reviewer_input,
    inspect_staged_workflow,
    preflight_source_input,
    prepare_code_task,
    record_advisory_output,
    record_coder_proposal,
    record_implementation_plan,
    record_self_review_findings,
    validate_stage_config,
)
from .store import key_check
from .validation import (
    MAX_DOCUMENT_BYTES, MAX_STAGE_WIRE_BYTES, canonical_bytes, digest, loads, loads_stage_wire,
    screen_sensitive, stage_projection_digest, stage_wire_bytes, stage_wire_size,
)
from .workspace import git

LIVE_RUN_SCHEMA = "sensei.code.staged-workflow-run/1.0"
_LIVE_RUN_SETTING_PREFIX = "staged-workflow-live-run:"
_LIVE_OP_SETTING_PREFIX = "staged-workflow-live-op:"
_LIVE_CACHE_SETTING_PREFIX = "staged-live-stage-cache:"
_CHECKPOINT_SETTING_PREFIX = "staged-workflow-checkpoint:"
_ALLOWED_OBSERVED_ROUTE_KEYS = frozenset({
    "provider",
    "model",
    "harness",
    "profile_id",
    "route_id",
    "tools",
    "session_id",
})
_ALLOWED_USAGE_COST_KEYS = frozenset({
    "provider",
    "usage",
    "total_cost_usd",
    "thread_id",
})
_MAX_PROVIDER_OUTPUT_BYTES = MAX_STAGE_WIRE_BYTES
_MAX_CHECK_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_DIAGNOSTIC_EXCERPT_CHARS = 400
_MAX_BUILD_RECIPE_BYTES = 1024 * 1024
_MAX_BUILD_ARTIFACT_BYTES = 64 * 1024 * 1024
_BUILD_SCOPES = frozenset({"story", "integrated_feature", "release"})
_BUILD_STAGES = frozenset({"baseline", "pre_merge", "landed"})
_BUILD_EVIDENCE_MODES = frozenset({"actual", "fixture"})
_BUILD_REQUIRED_OPTIONAL_KEYS = frozenset({
    "mode",
    "command",
    "output_path",
    "output_kind",
    "scope",
    "stage",
    "builder_id",
    "builder_profile",
    "platform",
    "digest_algorithm",
    "digest_scope",
    "evidence_mode",
    "recipe_paths",
    "materials_paths",
    "attestation",
    "expected_output_sha256",
    "receipt",
    "timeout_seconds",
})
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PLACEHOLDER_TOKEN_RE = re.compile(r"<<CS_[A-Z0-9_]+_[1-9]\d*>>")
_CHECK_PLACEHOLDER_RE = re.compile(r"<<CK_[A-Z0-9_]+_[1-9]\d*>>")
_DEFAULT_CHECK_TIMEOUT_SECONDS = 120
# Preserve the historical 300-second staged check window independently of
# the selected model runner. Standalone check and build defaults are separate.
_DEFAULT_WORKFLOW_CHECK_TIMEOUT_SECONDS = 300
_TRUSTED_OBSERVER = "code-sensei-runner"
_ALLOWED_CLAUDE_INIT_TOOLS = frozenset({"StructuredOutput"})
_PSTACK_METHODS = frozenset({"prove-it-works", "test-behavior", "test-behavior-not-implementation", "tdd"})

_STAGE_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "ImplementationPlanner": ("plan",),
    "Coder": ("edit",),
    "SelfReviewer": ("review",),
}

_TASK_RUNNER_KEYS = frozenset({
    "schema",
    "repository",
    "story_id",
    "story_revision",
    "goal",
    "non_goals",
    "acceptance_criteria",
    "permitted_write_scope",
    "read_scope",
    "permitted_effects",
    "permitted_runner_outputs",
    "data_restrictions",
    "developer_checks",
    "checks",
    "constraints",
    "method_version",
    "limitations",
    "qualified_skills",
    "intended_outcome_ids",
    "writable_outputs",
    "required_operations",
    "admitted_methods",
    "delivery_contract",
    "run_base_checks",
    "check_timeout_seconds",
    "build",
})

_PREPARED_TASK_KEYS = frozenset({
    "schema",
    "story_id",
    "story_revision",
    "goal",
    "non_goals",
    "acceptance_criteria",
    "permitted_write_scope",
    "read_scope",
    "permitted_effects",
    "data_restrictions",
    "developer_checks",
    "constraints",
    "method_version",
    "limitations",
    "qualified_skills",
})

# Strict OpenAI/Claude-compatible structured-output schemas (every object closes
# additionalProperties and lists all properties in required).
PLANNER_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["summary", "steps", "scope_summary", "risks"],
    "properties": {
        "summary": {"type": "string", "minLength": 1},
        "steps": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["step_id", "order", "description", "target_paths", "verification_checks"],
                "properties": {
                    "step_id": {"type": "string", "minLength": 1},
                    "order": {"type": "integer", "minimum": 1},
                    "description": {"type": "string", "minLength": 1},
                    "target_paths": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                    "verification_checks": {"type": "array", "items": {"type": "string", "minLength": 1}},
                },
            },
        },
        "scope_summary": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "risks": {"type": "array", "items": {"type": "string"}},
    },
}

CODER_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "summary",
        "changes",
        "claimed_steps",
        "claimed_outcomes",
        "claimed_effects",
        "claimed_checks",
        "unresolved_work",
    ],
    "properties": {
        "summary": {"type": "string", "minLength": 1},
        "changes": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path", "content"],
                "properties": {
                    "path": {"type": "string", "minLength": 1},
                    "content": {"type": ["string", "null"]},
                },
            },
        },
        "claimed_steps": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "claimed_outcomes": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "claimed_effects": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "claimed_checks": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "unresolved_work": {"type": "array", "items": {"type": "string"}},
    },
}

SELF_REVIEWER_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["clean", "summary", "findings"],
    "properties": {
        "clean": {"type": "boolean"},
        "summary": {"type": "string", "minLength": 1},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["finding_id", "severity", "path", "line", "message", "step_id", "blocking"],
                "properties": {
                    "finding_id": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                    "path": {"type": "string", "minLength": 1},
                    "line": {"type": ["integer", "null"], "minimum": 1},
                    "message": {"type": "string", "minLength": 1},
                    "step_id": {"type": ["string", "null"]},
                    "blocking": {"type": "boolean"},
                },
            },
        },
    },
}

STAGE_OUTPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    "ImplementationPlanner": PLANNER_OUTPUT_SCHEMA,
    "Coder": CODER_OUTPUT_SCHEMA,
    "SelfReviewer": SELF_REVIEWER_OUTPUT_SCHEMA,
}

# Single source of truth: packaged built-in prompts live in persona_workflow.py.
_STAGE_SYSTEM_INSTRUCTIONS: dict[str, str] = BUILTIN_STAGE_PROMPTS


def _refuse(code: str, message: str, *, exit_code: int = 3, effect_outcome: str = "not_sent") -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code, effect_outcome=effect_outcome)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _live_run_key(run_id: str) -> str:
    return f"{_LIVE_RUN_SETTING_PREFIX}{run_id}"


def _live_op_key(operation_key: str) -> str:
    return f"{_LIVE_OP_SETTING_PREFIX}{operation_key}"


def _live_cache_key(run_id: str) -> str:
    return f"{_LIVE_CACHE_SETTING_PREFIX}{run_id}"


def _ckpt_key(run_id: str) -> str:
    return f"{_CHECKPOINT_SETTING_PREFIX}{run_id}"


def _ckpt_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _validate_saved_checks_doc(raw_doc: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if type(raw_doc) is not dict:
        _refuse("staged_checks_corrupt", "Saved candidate checks blob must be a JSON object.", exit_code=70)
    cand_checks = raw_doc.get("candidate_checks")
    cand_meta = raw_doc.get("candidate_check_meta")
    if type(cand_checks) is not list or type(cand_meta) is not dict:
        _refuse("staged_checks_corrupt", "Saved candidate checks blob is missing required collections.", exit_code=70)
    for item in cand_checks:
        if type(item) is not dict or type(item.get("check_id")) is not str or item["check_id"] not in cand_meta:
            _refuse("staged_checks_corrupt", "Saved candidate checks blob has invalid or unmatched check entries.", exit_code=70)
    return cand_checks, cand_meta


def _validate_saved_build_doc(raw_doc: Any) -> dict[str, Any]:
    if type(raw_doc) is not dict:
        _refuse("staged_build_corrupt", "Saved build receipt blob must be a JSON object.", exit_code=70)
    required = {"resolved_build_receipt", "build_status", "build_reason", "expected_build_sha"}
    if not required.issubset(raw_doc.keys()):
        _refuse("staged_build_corrupt", "Saved build receipt blob is missing required keys.", exit_code=70)
    if type(raw_doc["build_status"]) is not str or type(raw_doc["build_reason"]) is not str:
        _refuse("staged_build_corrupt", "Saved build receipt blob has invalid status/reason types.", exit_code=70)
    return raw_doc


def _probe_stage_name(stage_key: str) -> str | None:
    if stage_key == "plan":
        return "ImplementationPlanner"
    if stage_key.startswith("attempt:") and stage_key.split(":", 1)[1].isdigit():
        return "Coder"
    if stage_key.startswith("self-review:") and stage_key.split(":", 1)[1].isdigit():
        return "SelfReviewer"
    return None


def _advisory_stage_key(specialist_id: str, attempt: int) -> str:
    return f"advisory:{specialist_id}:{attempt}"


def _advisory_checkpoint_spec(
    stage_key: str,
    entry: dict[str, Any],
    specs: dict[str, dict[str, Any]],
    operation_key: str,
    max_repairs: int,
) -> dict[str, Any] | None:
    parts = stage_key.split(":")
    if len(parts) != 3 or parts[0] != "advisory":
        return None
    _, sid, attempt_text = parts
    spec = specs.get(sid)
    binding = entry.get("advisory_binding")
    if not spec or type(binding) is not dict:
        return None
    attempt = binding.get("attempt")
    ack = entry.get("acknowledgment_state")
    if type(ack) is not str:
        return None
    if ack in {"intent_committed", "not_sent"} and (
        entry.get("next_safe_action") != "resume"
        or entry.get("execution_state") != "not_started"
        or entry.get("effect_certainty") != "not_sent"
        or entry.get("dispatched") is not False
    ):
        # A workspace summary/settlement isn't a native safe-to-send disposition.
        return None
    if ack in {"receipt_staged", "acknowledged"}:
        dispatched = entry.get("dispatched")
        calls = entry.get("calls")
        status = entry.get("advisory_status")
        wire = entry.get("wire_blob_sha")
        if (
            entry.get("execution_state") != "completed"
            or entry.get("next_safe_action") != ("reconcile" if ack == "receipt_staged" else "replay")
            or type(dispatched) is not bool
            or entry.get("effect_certainty") != ("confirmed" if dispatched else "not_sent")
            or type(calls) is not int or calls < 0 or (not dispatched and calls != 0)
            or type(status) is not str or status not in {"completed", "absent_optional"}
            or (status == "absent_optional" and (dispatched or not spec["optional"]))
            or type(wire) is not str or not _HEX64.fullmatch(wire)
        ):
            return None
    if (
        type(attempt) is not int
        or not 0 <= attempt <= max_repairs
        or (spec["before"] != "SelfReviewer" and attempt != 0)
        or attempt_text != str(attempt)
        or binding.get("stage_id") != sid
        or binding.get("before") != spec["before"]
        or binding.get("deliver_to") != spec["deliver_to"]
        or entry.get("workspace_stage_id") != "code:advisory"
        or entry.get("native_operation_id") != f"{operation_key}:{stage_key}"
    ):
        return None
    return spec


def _checkpoint_context_mode(journal: dict[str, Any]) -> str | None:
    # Before an explicit mode was stored, only selected runs used compact coverage.
    if journal.get("source_coverage_encoding") == COMPACT_SOURCE_COVERAGE:
        return "selected" if journal.get("context_mode", "selected") == "selected" else None
    if journal.get("context_mode") == "full":
        return "full"
    # Older context-bound claims without a mode cannot authorize continuation.
    return None if "context_authority" in journal else "full"


def _ckpt_init(
    db: Any,
    *,
    existing: dict[str, Any] | None,
    run_id: str,
    operation_key: str,
    repo: str,
    base_commit: str,
    config_digest: str,
    task_digest: str,
    effective_workflow_digest: str,
    overlay_sha256: str | None,
    authority_digest: str | None,
    max_repairs: int,
    context_mode: str,
    context_authority: dict | None = None,
    compact_coverage: bool = False,
) -> dict[str, Any]:
    coverage_encoding = COMPACT_SOURCE_COVERAGE if compact_coverage else None
    if isinstance(existing, dict):
        context_receipts.require_authority(existing, context_authority)
        if (
            existing.get("operation_key") != operation_key
            or existing.get("repo") != repo
            or existing.get("base_commit") != base_commit
            or existing.get("config_digest") != config_digest
            or existing.get("task_digest") != task_digest
            or existing.get("effective_workflow_digest") != effective_workflow_digest
            or existing.get("overlay_sha256") != overlay_sha256
            or existing.get("authority_digest") != authority_digest
            or existing.get("max_repairs") != max_repairs
            or _checkpoint_context_mode(existing) != context_mode
            or existing.get("source_coverage_encoding") != coverage_encoding
        ):
            _refuse(
                "stage_replay_conflict",
                f"Existing checkpoint journal for run {run_id!r} does not match subject, config, overlay, or authority.",
                exit_code=4,
            )
        return existing
    journal = {
        "schema": "sensei.code.staged-checkpoint-journal/1.0",
        "advisory_dispatch_journal": 1,
        "completion_bindings": 1,
        "run_id": run_id,
        "operation_key": operation_key,
        "repo": repo,
        "base_commit": base_commit,
        "config_digest": config_digest,
        "task_digest": task_digest,
        "effective_workflow_digest": effective_workflow_digest,
        "overlay_sha256": overlay_sha256,
        "authority_digest": authority_digest,
        "max_repairs": max_repairs,
        "sequence": 0,
        "stages": {},
        "counters": {
            "model_calls": 0,
            "check_runs": 0,
            "candidate_commits": 0,
            "builds": 0,
            "handoffs": 0,
        },
    }
    if coverage_encoding is not None:
        journal["source_coverage_encoding"] = coverage_encoding
    if context_authority is not None:
        journal["context_authority"] = context_authority
        journal["context_mode"] = context_mode
    db.execute("INSERT INTO settings VALUES (?,?)", (_ckpt_key(run_id), canonical_bytes(journal).decode()))
    return journal


def _ckpt_record(
    store: Any,
    journal: dict[str, Any],
    stage_key: str,
    *,
    workspace_stage_id: str,
    acknowledgment_state: str,
    execution_state: str,
    effect_certainty: str,
    next_safe_action: str,
    native_operation_id: str | None = None,
    dispatched: bool = False,
    hook: Callable[[str, dict[str, Any]], None] | None = None,
    hook_event: str | None = None,
    extra: dict[str, Any] | None = None,
    counter_inc: dict[str, int] | None = None,
    drop_keys: tuple[str, ...] = (),
) -> dict[str, Any]:
    if acknowledgment_state == "dispatched_unacknowledged":
        context_receipts.require_dispatch_intent(store, journal, stage_key)
    journal["sequence"] = int(journal.get("sequence", 0)) + 1
    if counter_inc:
        counters = journal.setdefault("counters", {})
        for ck, delta in counter_inc.items():
            counters[ck] = int(counters.get(ck, 0)) + int(delta)
    prev = dict((journal.get("stages") or {}).get(stage_key) or {})
    for dk in drop_keys:
        prev.pop(dk, None)
    entry = {
        **prev,
        "workspace_stage_id": workspace_stage_id,
        "sequence": journal["sequence"],
        "acknowledgment_state": acknowledgment_state,
        "execution_state": execution_state,
        "effect_certainty": effect_certainty,
        "next_safe_action": next_safe_action,
        "native_operation_id": native_operation_id if native_operation_id is not None else prev.get("native_operation_id"),
        "dispatched": bool(dispatched),
        "at": _ckpt_now(),
    }
    if extra:
        entry.update(extra)
    context_receipts.record_stage_ref(journal, stage_key, entry)
    journal.setdefault("stages", {})[stage_key] = entry
    store.set_setting(_ckpt_key(journal["run_id"]), journal)
    if hook is not None and hook_event is not None:
        hook(hook_event, copy.deepcopy(entry))
    return entry


_CODEX_TERMINALS = ("turn.completed", "completed", "stop")
_CLAUDE_TERMINALS = ("success", "end_turn", "stop_sequence", "stop", "completed")
_STAGE_TERMINALS = _CODEX_TERMINALS + _CLAUDE_TERMINALS
_CLAUDE_STRUCTURED_TERMINAL = "structured_output.tool_use"
_RECORDED_TERMINALS = (*_STAGE_TERMINALS, _CLAUDE_STRUCTURED_TERMINAL)


def _finish_reason(
    result: dict[str, Any], default: str, *, allowed: tuple[str, ...] = _STAGE_TERMINALS,
) -> str:
    """A valid JSON body cannot repair a truncated or contradictory terminal."""
    reasons = [result[key] for key in ("finish_reason", "stop_reason") if result.get(key) is not None]
    if (result.get("truncated") or result.get("incomplete_details") is not None
            or result.get("terminal_reason") not in (None, "completed", "success")
            or result.get("status") not in (None, "complete", "completed", "success", "succeeded")
            or any(r not in allowed or r != reasons[0] for r in reasons)):
        _refuse("stage_output_incomplete", "Stage did not report a complete result. Preserve the original operation.",
                effect_outcome="unknown")
    return reasons[0] if reasons else default


def _completion(fingerprint: str, sha: str, reason: str) -> dict[str, str]:
    fields = {"input_fingerprint": fingerprint, "finish_reason": reason}
    return {**fields, "completion_digest": digest({**fields, "wire_sha256": sha})}


def _legacy_completion_stage(journal: dict[str, Any]) -> str | None:
    """Older journals recorded output bytes without the terminal or its binding."""
    if "completion_bindings" in journal or type(journal.get("stages")) is not dict:
        return None
    for key, entry in journal["stages"].items():
        if (type(entry) is dict and entry.get("acknowledgment_state") in ("receipt_staged", "acknowledged")
                and type(entry.get("wire_blob_sha")) is str and _HEX64.fullmatch(entry["wire_blob_sha"])
                and "finish_reason" not in entry and "completion_digest" not in entry):
            return key
    return None


def _legacy_prelaunch(
    journal: dict[str, Any], run_id: str, effective: dict[str, Any], *, base_checks: bool,
) -> bool:
    """Recognize exact prefixes of the legacy journal before any possible send."""
    sequence = journal.get("sequence")
    counters = journal.get("counters")
    if ("completion_bindings" in journal or "legacy_effective_workflow_digest" in journal
            or journal.get("schema") != "sensei.code.staged-checkpoint-journal/1.0"
            or journal.get("run_id") != run_id or journal.get("advisory_dispatch_journal") != 1
            or type(sequence) is not int or sequence not in range(4)
            or type(counters) is not dict or set(counters) != {"model_calls", "check_runs", "candidate_commits", "builds", "handoffs"}
            or any(type(count) is not int or count != 0 for count in counters.values())
            or journal.get("effective_workflow_digest") != legacy_workflow_digest(effective)):
        return False
    stages = journal.get("stages")
    if sequence == 0:
        return stages == {}
    if type(stages) is not dict or set(stages) != ({"prepare", "plan"} if sequence == 3 else {"prepare"}):
        return False
    prepare = stages["prepare"]
    if type(prepare) is not dict or prepare.get("dispatched") is not False:
        return False
    op = journal.get("operation_key")

    def intent(stage, index, suffix):
        return {
            "workspace_stage_id": f"code:{stage}", "sequence": index, "at": stages[stage].get("at"),
            "acknowledgment_state": "intent_committed", "execution_state": "not_started",
            "effect_certainty": "not_sent", "next_safe_action": "resume", "dispatched": False,
            "native_operation_id": f"{op}:{suffix}",
        }

    if sequence == 1:
        return prepare == intent("prepare", 1, "prepare")
    # Base checks ran outside this old journal after preparation. No counter
    # establishes whether they ran, so never repeat them on this path.
    if base_checks:
        return False
    prep_digest = prepare.get("prepared_task_digest")
    if type(prep_digest) is not str or not _HEX64.fullmatch(prep_digest) or prepare != {
        "workspace_stage_id": "code:prepare", "sequence": 2, "at": prepare.get("at"),
        "acknowledgment_state": "acknowledged", "execution_state": "completed",
        "effect_certainty": "confirmed", "next_safe_action": "replay", "dispatched": False,
        "native_operation_id": f"{op}:prepare", "prepared_task_digest": prep_digest,
    }:
        return False
    if sequence == 2:
        return True
    plan = stages["plan"]
    return type(plan) is dict and plan.get("dispatched") is False and plan == intent("plan", 3, "plan:0")


def _read_completed_wire(
    store: Any, entry: dict[str, Any], fp: str, *, cached: bool = False,
) -> tuple[dict[str, Any], str]:
    key = "output_wire_blob_sha" if cached else "wire_blob_sha"
    sha, reason = entry.get(key), entry.get("finish_reason")
    if (type(sha) is not str or not _HEX64.fullmatch(sha) or not reason
            or any(entry.get(k) != v for k, v in _completion(fp, sha, reason).items())):
        _refuse("staged_workflow_corrupt", "Saved result does not match its input and terminal.", exit_code=70)
    if reason != "absent_optional" or entry.get("advisory_status") != "absent_optional":
        _finish_reason(entry, "completed", allowed=_RECORDED_TERMINALS)
    return loads_stage_wire(store.get_blob(sha)), reason


def _stage_completions(journal: dict[str, Any]) -> dict[str, Any]:
    return {
        key: {k: entry[k] for k in ("input_fingerprint", "finish_reason", "wire_blob_sha", "completion_digest")}
        for key, entry in journal["stages"].items() if "completion_digest" in entry
    }


def _stage_input_fingerprint(
    *,
    stage_id: str,
    prompt_sha256: str,
    prompt_version: str,
    resolved_route: dict[str, Any],
    qualified_skills: list[dict[str, str]],
    envelope: dict[str, Any],
) -> str:
    """Compute a cross-run reusable fingerprint over semantic stage inputs.

    Excludes ephemeral per-run identifiers (``run_id``-derived ``PreparedTask``
    artifact IDs, ``attempt_id``, and ephemeral ``candidate_commit`` SHAs) while
    binding ``subject`` ``(repo, base)``, ``prompt_sha256``, ``prompt_version``,
    resolved route, pinned skills, and full semantic payload (including
    ``actual_diff_sha256`` and ``advice`` when present).
    """
    req_route = resolved_route.get("requested_route", {}) if type(resolved_route.get("requested_route")) is dict else {}
    payload = envelope["payload"]
    if stage_id == "Coder":
        semantic_payload = {k: v for k, v in payload.items() if k != "attempt_id"}
    elif stage_id == "SelfReviewer":
        semantic_payload = {k: v for k, v in payload.items() if k != "candidate_commit"}
    else:
        semantic_payload = payload
    return digest({
        "stage_id": stage_id,
        "input_schema": envelope["schema"],
        "recipe": DEFAULT_RECIPE_ID,
        "subject_repo": envelope["subject"]["repo"],
        "subject_base": envelope["subject"]["base"],
        "prompt_sha256": prompt_sha256,
        "prompt_version": prompt_version,
        "resolved_route": {
            "provider": resolved_route["provider"],
            "model": resolved_route["model"],
            "route_id": resolved_route["route_id"],
            "harness": req_route.get("harness"),
            "profile_id": req_route.get("profile_id"),
            **{k: req_route[k] for k in ("reasoning", "native_reasoning_effort", "api_profile", "api_upstream", "cli_profile", "cli_live_admission")
               if k in req_route},
        },
        "qualified_skills": qualified_skills,
        "budget": resolved_route.get("budget"),
        "semantic_payload_digest": wire_digest(semantic_payload),
    }, exclude_digest=False)


def _load_stage_cache(store: Any, run_id: str) -> tuple[dict[str, dict[str, Any]], bool]:
    raw = store.setting(_live_cache_key(run_id))
    if raw is None:
        return {}, False
    if type(raw) is not dict or raw.get("run_id") != run_id or type(raw.get("stages")) is not dict:
        _refuse("staged_workflow_corrupt", f"Stage cache for base_run_id {run_id!r} is malformed.", exit_code=70)
    if raw.get("recipe") != DEFAULT_RECIPE_ID:
        _refuse("staged_workflow_corrupt", f"Stage cache for base_run_id {run_id!r} has an unsupported recipe.", exit_code=70)
    verified = raw.get("base_verified_pass", False)
    if type(verified) is not bool:
        _refuse("staged_workflow_corrupt", f"Stage cache for base_run_id {run_id!r} has an invalid base_verified_pass flag.", exit_code=70)
    return copy.deepcopy(raw["stages"]), verified


def _save_stage_cache(
    store: Any,
    run_id: str,
    cache_stages: dict[str, dict[str, Any]],
    *,
    repo: str,
    base_commit: str,
    base_verified_pass: bool = False,
) -> None:
    if privacy_enabled():
        return
    doc = {
        "run_id": run_id,
        "recipe": DEFAULT_RECIPE_ID,
        "repo": repo,
        "base_commit": base_commit,
        "base_verified_pass": bool(base_verified_pass),
        "stages": cache_stages,
    }
    with store.transaction() as db:
        db.execute(
            "INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
            (_live_cache_key(run_id), canonical_bytes(doc).decode("utf-8")),
        )


def _advice_entry_from_artifact(artifact: dict[str, Any]) -> dict[str, Any]:
    """Project strictly allowlisted, type-checked fields from an advisory artifact."""
    if type(artifact) is not dict:
        _refuse("stage_artifact_invalid", "Advisory artifact must be a JSON object.", exit_code=2)
    specialist_id = artifact.get("specialist_id")
    if type(specialist_id) is not str or not specialist_id.strip():
        _refuse("stage_artifact_invalid", "Advisory artifact specialist_id must be a non-empty string.", exit_code=2)
    status = artifact.get("status")
    if status not in ("completed", "absent_optional"):
        _refuse("stage_artifact_invalid", "Advisory artifact status must be 'completed' or 'absent_optional'.", exit_code=2)
    artifact_id = artifact.get("artifact_id")
    artifact_digest = artifact.get("digest")
    if status == "completed":
        if type(artifact_id) is not str or not artifact_id.strip():
            _refuse("stage_artifact_invalid", "Completed advisory artifact requires a non-empty artifact_id.", exit_code=2)
        if type(artifact_digest) is not str or not _HEX64.fullmatch(artifact_digest):
            _refuse("stage_artifact_invalid", "Completed advisory artifact requires a 64-hex digest.", exit_code=2)
    else:
        if artifact_id is not None and (type(artifact_id) is not str or not artifact_id.strip()):
            _refuse("stage_artifact_invalid", "Absent advisory artifact_id must be a non-empty string or null.", exit_code=2)
        if artifact_digest is not None and (type(artifact_digest) is not str or not _HEX64.fullmatch(artifact_digest)):
            _refuse("stage_artifact_invalid", "Absent advisory artifact digest must be a 64-hex string or null.", exit_code=2)
    summary = artifact.get("summary")
    if type(summary) is not str:
        _refuse("stage_artifact_invalid", "Advisory artifact summary must be a string.", exit_code=2)
    entry: dict[str, Any] = {
        "specialist_id": specialist_id,
        "status": status,
        "artifact_id": artifact_id,
        "artifact_digest": artifact_digest,
        "summary": summary,
    }
    for field in ("notes", "risks", "constraints", "questions", "limitations"):
        raw_list = artifact.get(field)
        if type(raw_list) is not list or any(type(v) is not str for v in raw_list):
            _refuse("stage_artifact_invalid", f"Advisory artifact {field} must be a list of strings.", exit_code=2)
        entry[field] = list(raw_list)
    return entry


def _validate_observed_route(value: Any, stage: str) -> dict[str, Any] | str:
    if value == "unknown":
        return "unknown"
    if type(value) is not dict:
        _refuse("stage_artifact_invalid", f"{stage} observed_route must be a closed object or 'unknown'.", exit_code=2)
    extra = set(value) - _ALLOWED_OBSERVED_ROUTE_KEYS
    if extra:
        _refuse("stage_artifact_invalid", f"{stage} observed_route contains unexpected keys {sorted(extra)}.", exit_code=2)
    if "provider" not in value or "model" not in value:
        _refuse("stage_artifact_invalid", f"{stage} observed_route requires 'provider' and 'model'.", exit_code=2)
    normalized: dict[str, Any] = {}
    for key in ("provider", "model", "harness", "profile_id", "route_id", "session_id"):
        if key in value:
            item = value[key]
            if type(item) is not str or not item.strip():
                _refuse("stage_artifact_invalid", f"{stage} observed_route.{key} must be a non-empty string.", exit_code=2)
            normalized[key] = item
    if "tools" in value:
        tools = value["tools"]
        if type(tools) is not list or any(type(t) is not str for t in tools):
            _refuse("stage_artifact_invalid", f"{stage} observed_route.tools must be a list of strings.", exit_code=2)
        normalized["tools"] = list(tools)
    canonical_bytes(normalized)
    screen_sensitive(normalized)
    return normalized


def _validate_usage_cost(value: Any, stage: str) -> dict[str, Any] | str:
    if value == "unknown":
        return "unknown"
    if type(value) is not dict:
        _refuse("stage_artifact_invalid", f"{stage} usage_cost must be a closed object or 'unknown'.", exit_code=2)
    extra = set(value) - _ALLOWED_USAGE_COST_KEYS
    if extra:
        _refuse("stage_artifact_invalid", f"{stage} usage_cost contains unexpected keys {sorted(extra)}.", exit_code=2)
    normalized: dict[str, Any] = {}
    if "provider" in value:
        prov = value["provider"]
        if type(prov) is not str or not prov.strip():
            _refuse("stage_artifact_invalid", f"{stage} usage_cost.provider must be a non-empty string.", exit_code=2)
        normalized["provider"] = prov
    if "thread_id" in value:
        tid = value["thread_id"]
        if type(tid) is not str or not tid.strip():
            _refuse("stage_artifact_invalid", f"{stage} usage_cost.thread_id must be a non-empty string.", exit_code=2)
        normalized["thread_id"] = tid
    if "total_cost_usd" in value:
        cost = value["total_cost_usd"]
        if cost != "unknown":
            if type(cost) is not str or not cost.strip():
                _refuse("stage_artifact_invalid", f"{stage} usage_cost.total_cost_usd must be a decimal string or 'unknown'.", exit_code=2)
            try:
                dec = Decimal(cost)
            except InvalidOperation:
                _refuse("stage_artifact_invalid", f"{stage} usage_cost.total_cost_usd must be a finite decimal string.", exit_code=2)
            if not dec.is_finite() or dec < 0:
                _refuse("stage_artifact_invalid", f"{stage} usage_cost.total_cost_usd must be non-negative and finite.", exit_code=2)
        normalized["total_cost_usd"] = cost
    if "usage" in value:
        raw_usage = value["usage"]
        if type(raw_usage) is not dict:
            _refuse("stage_artifact_invalid", f"{stage} usage_cost.usage must be an object of non-negative integers.", exit_code=2)
        clean_usage: dict[str, int] = {}
        for k, v in sorted(raw_usage.items()):
            if type(k) is not str or type(v) is not int or isinstance(v, bool) or v < 0:
                _refuse("stage_artifact_invalid", f"{stage} usage_cost.usage values must be non-negative integers.", exit_code=2)
            clean_usage[k] = v
        normalized["usage"] = clean_usage
    canonical_bytes(normalized)
    screen_sensitive(normalized)
    return normalized


def _uuid_str(value: Any, field: str) -> str:
    if type(value) is not str or not value.strip():
        _refuse("stage_artifact_invalid", f"{field} must be a canonical UUID string.", exit_code=2)
    try:
        parsed = str(uuid.UUID(value))
    except ValueError:
        _refuse("stage_artifact_invalid", f"{field} must be a canonical UUID string.", exit_code=2)
    if parsed != value:
        _refuse("stage_artifact_invalid", f"{field} must be a canonical UUID string.", exit_code=2)
    return value


def _validate_rel_path(raw: Any, field: str, *, reject_root: bool = True) -> str:
    if type(raw) is not str or not raw.strip():
        _refuse("stage_scope_violation", f"{field} must be a non-empty relative path.", exit_code=2)
    if raw.startswith(("/", "~", "-")) or any(ch in raw for ch in ("\\", "\x00", "\n", "\r")):
        _refuse("stage_scope_violation", f"Unsafe path in {field}: {raw!r}.", exit_code=2)
    posix = PurePosixPath(raw)
    if posix.is_absolute() or any(part in ("", ".", "..") for part in raw.rstrip("/").split("/")):
        _refuse("stage_scope_violation", f"Path escapes repository root in {field}: {raw!r}.", exit_code=2)
    if any(part.casefold() == ".git" for part in posix.parts):
        _refuse("stage_scope_violation", f"Access to .git is forbidden in {field}: {raw!r}.", exit_code=2)
    normalized = posix.as_posix().rstrip("/")
    if not normalized or (reject_root and normalized == "."):
        _refuse("stage_scope_violation", f"Empty or root path forbidden in {field}: {raw!r}.", exit_code=2)
    return normalized


def _checkpoint_scopes(paths: list[str], field: str) -> tuple[str, ...]:
    """Keep the explicit recursion marker when normalizing native grants."""
    return tuple(_validate_rel_path(path, field) + ("/" if path.endswith("/") else "")
                 for path in paths)


def _path_in_scope(rel_path: str, scope: list[str]) -> bool:
    for raw_prefix in scope:
        prefix = raw_prefix.rstrip("/")
        if rel_path == prefix or rel_path.startswith(prefix + "/"):
            return True
    return False


def _validate_output_schema(stage: str, payload: Any, *, output_schema: dict[str, Any] | None = None) -> dict[str, Any]:
    if type(payload) is not dict:
        _refuse("stage_artifact_invalid", f"{stage} output must be a JSON object.", exit_code=2)
    stage_wire_bytes(payload)
    schema = output_schema if output_schema is not None else STAGE_OUTPUT_SCHEMAS[stage]
    validator = Draft202012Validator(schema)
    error = next(validator.iter_errors(payload), None)
    if error is not None:
        loc = ".".join(str(p) for p in error.absolute_path) or "<root>"
        _refuse("stage_artifact_invalid", f"{stage} output violated schema at {loc}: {error.message}", exit_code=2)
    return payload


def _parse_json_no_floats_to_str(raw: str | bytes) -> Any:
    """Parse JSON preserving decimal strings for floats while rejecting NaN/Infinity."""
    def _reject_const(token: str) -> Any:
        raise ValueError(f"Non-finite JSON constant {token!r}")

    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _decimal_str(token: str) -> str:
        try:
            value = Decimal(token)
        except InvalidOperation as exc:
            raise ValueError("Invalid decimal number") from exc
        if not value.is_finite():
            raise ValueError("Non-finite decimal number")
        return token

    return json.loads(
        raw,
        parse_float=_decimal_str,
        parse_constant=_reject_const,
        object_pairs_hook=_reject_dups,
    )


def _sanitize_usage_dict(raw_usage: Any) -> dict[str, int]:
    if type(raw_usage) is not dict:
        return {}
    out: dict[str, int] = {}
    for key in sorted(raw_usage):
        val = raw_usage[key]
        if type(val) is int and not isinstance(val, bool) and val >= 0:
            out[str(key)] = val
    return out


def _select_stage_method_refs(resolved_route: dict[str, Any], admitted_methods: list[str]) -> list[str]:
    refs: list[str] = []
    for skill in resolved_route.get("qualified_skills", []):
        sid = skill.get("skill_id")
        if type(sid) is str and sid in _PSTACK_METHODS and sid not in refs:
            refs.append(sid)
    for method in admitted_methods:
        if method in _PSTACK_METHODS and method not in refs:
            refs.append(method)
    return refs


_ASSERTION_REPORT = "sensei.code.assertion-failure/1.0"
_ASSERTION_REPAIR_REASONS = frozenset({"assertion_report", "unittest_assertion_failure"})


def _normalize_checks(raw_checks: Any) -> list[dict[str, Any]]:
    if raw_checks is None:
        return []
    if type(raw_checks) is not list:
        _refuse("stage_projection_invalid", "task.checks must be a list.", exit_code=2)
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_checks):
        if type(item) is not dict:
            _refuse("stage_projection_invalid", f"task.checks[{idx}] must be an object.", exit_code=2)
        allowed = {"check_id", "command", "kind", "outcome_ids", "mandatory", "phase", "repair_evidence"}
        extra = set(item) - allowed
        if extra or "check_id" not in item or "command" not in item:
            _refuse("stage_projection_invalid", f"Invalid task.checks[{idx}] keys (unexpected={sorted(extra)}).", exit_code=2)
        cid = item["check_id"]
        if type(cid) is not str or not cid.strip():
            _refuse("stage_projection_invalid", f"task.checks[{idx}].check_id must be a non-empty string.", exit_code=2)
        if cid in seen:
            _refuse("stage_projection_invalid", f"Duplicate check_id {cid!r} in task.checks.", exit_code=2)
        seen.add(cid)
        cmd = item["command"]
        if type(cmd) is not list or not cmd or any(type(part) is not str or not part for part in cmd):
            _refuse("stage_projection_invalid", f"task.checks[{idx}].command must be a non-empty list of strings.", exit_code=2)
        kind = item.get("kind", "behavioral")
        if kind is not None and (type(kind) is not str or not kind.strip()):
            _refuse("stage_projection_invalid", f"task.checks[{idx}].kind must be a non-empty string or null.", exit_code=2)
        mandatory = item.get("mandatory", True)
        if type(mandatory) is not bool:
            _refuse("stage_projection_invalid", f"task.checks[{idx}].mandatory must be boolean.", exit_code=2)
        phase = item.get("phase", "candidate")
        if phase not in ("base", "candidate"):
            _refuse("stage_projection_invalid", f"task.checks[{idx}].phase must be 'base' or 'candidate'.", exit_code=2)
        outcome_ids = item.get("outcome_ids", [])
        if type(outcome_ids) is not list or any(type(o) is not str or not o.strip() for o in outcome_ids):
            _refuse("stage_projection_invalid", f"task.checks[{idx}].outcome_ids must be a list of strings.", exit_code=2)
        if "repair_evidence" in item and item["repair_evidence"] != _ASSERTION_REPORT:
            _refuse(
                "stage_projection_invalid",
                f"task.checks[{idx}].repair_evidence must be {_ASSERTION_REPORT!r}.",
                exit_code=2,
            )
        out.append({
            "check_id": cid,
            "command": list(cmd),
            "kind": kind,
            "mandatory": mandatory,
            "phase": phase,
            "outcome_ids": sorted(set(outcome_ids)),
            **({"repair_evidence": _ASSERTION_REPORT} if "repair_evidence" in item else {}),
        })
    return out


def _normalize_task(
    task: Any,
    *,
    repository: str,
    run_id: str,
    base_commit: str,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any], list[str], bool]:
    if type(task) is not dict:
        _refuse("stage_projection_invalid", "task must be a JSON object.", exit_code=2)
    canonical_bytes(task)
    extra = set(task) - _TASK_RUNNER_KEYS
    if extra:
        _refuse("stage_projection_invalid", f"Unexpected task field(s): {sorted(extra)}.", exit_code=2)

    for req in ("story_id", "goal", "acceptance_criteria", "permitted_write_scope"):
        if req not in task:
            _refuse("stage_projection_invalid", f"task is missing required field {req!r}.", exit_code=2)

    repo_label = task.get("repository") or Path(repository).name or repository
    if type(repo_label) is not str or not repo_label.strip():
        _refuse("stage_projection_invalid", "task.repository must be a non-empty string.", exit_code=2)

    write_scope = sorted(set(
        _validate_rel_path(p, "task.permitted_write_scope", reject_root=True)
        for p in task["permitted_write_scope"]
    ))
    if not write_scope:
        _refuse("stage_projection_invalid", "task.permitted_write_scope must not be empty.", exit_code=2)

    raw_outputs = task.get("writable_outputs", write_scope)
    if type(raw_outputs) is not list or not raw_outputs:
        _refuse("stage_projection_invalid", "task.writable_outputs must be a non-empty list.", exit_code=2)
    writable_outputs = sorted(set(_validate_rel_path(p, "task.writable_outputs", reject_root=True) for p in raw_outputs))
    for wp in writable_outputs:
        if not _path_in_scope(wp, write_scope):
            _refuse("stage_scope_violation", f"writable_outputs path {wp!r} is outside permitted_write_scope.", exit_code=2)

    checks = _normalize_checks(task.get("checks", []))
    dev_checks = list(task.get("developer_checks", []))
    if not dev_checks and checks:
        dev_checks = [c["check_id"] for c in checks]

    admitted_methods = list(task.get("admitted_methods", []))
    for m in admitted_methods:
        if type(m) is not str or m not in ADMITTED_METHODS:
            _refuse("stage_projection_invalid", f"Unsupported admitted method {m!r}.", exit_code=2)
    admitted_methods = sorted(set(admitted_methods))

    permitted_effects = list(task.get("permitted_effects", ["create", "modify"]))
    for eff in permitted_effects:
        if type(eff) is not str or eff not in PERMITTED_EFFECTS:
            _refuse("stage_projection_invalid", f"Unsupported permitted effect {eff!r}.", exit_code=2)
    permitted_effects = sorted(set(permitted_effects))

    outcome_ids = task.get("intended_outcome_ids")
    if outcome_ids is None:
        outcome_ids = [f"ac-{idx + 1}" for idx in range(len(task["acceptance_criteria"]))]
    if type(outcome_ids) is not list or not outcome_ids or any(type(o) is not str or not o.strip() for o in outcome_ids):
        _refuse("stage_projection_invalid", "task.intended_outcome_ids must be a non-empty list of strings.", exit_code=2)
    outcome_ids = sorted(set(outcome_ids))

    runner_outputs = list(task.get("permitted_runner_outputs", []))
    required_ops = list(task.get("required_operations", []))

    task_input: dict[str, Any] = {
        "schema": "CodeTaskInput/v1",
        "run_id": run_id,
        "repository": repo_label,
        "base_commit": base_commit,
    }
    for key in _PREPARED_TASK_KEYS:
        if key in task and key not in {"schema"}:
            task_input[key] = copy.deepcopy(task[key])
    task_input["permitted_write_scope"] = write_scope
    task_input["permitted_effects"] = permitted_effects
    task_input["developer_checks"] = sorted(set(dev_checks))

    if "delivery_contract" in task and task["delivery_contract"] is not None:
        contract = copy.deepcopy(task["delivery_contract"])
    else:
        req_checks: list[dict[str, Any]] = []
        for idx, chk in enumerate(checks):
            chk_outcomes = list(chk["outcome_ids"])
            if not chk_outcomes and idx == 0:
                chk_outcomes = list(outcome_ids)
            req_checks.append({
                "check_id": chk["check_id"],
                "kind": chk["kind"],
                "mandatory": chk["mandatory"],
                "phase": chk["phase"],
                "outcome_ids": chk_outcomes,
            })
        if "tdd" in admitted_methods:
            for chk in checks:
                if chk["phase"] == "candidate" and chk["mandatory"]:
                    req_checks.append({
                        "check_id": chk["check_id"],
                        "kind": chk["kind"],
                        "mandatory": True,
                        "phase": "base",
                        "outcome_ids": [],
                    })
        contract = {
            "schema": CONTRACT_SCHEMA,
            "contract_id": f"staged-{run_id[:8]}",
            "role": "code",
            "permitted_write_scope": write_scope,
            "permitted_effects": permitted_effects,
            "permitted_runner_outputs": runner_outputs,
            "intended_outcome_ids": outcome_ids,
            "required_checks": req_checks,
            "required_operations": required_ops,
            "admitted_methods": admitted_methods,
        }

    run_base_checks = bool(task.get("run_base_checks", "tdd" in admitted_methods))
    check_timeout = task.get("check_timeout_seconds", _DEFAULT_WORKFLOW_CHECK_TIMEOUT_SECONDS)
    if type(check_timeout) is not int or not 1 <= check_timeout <= threading.TIMEOUT_MAX:
        _refuse("stage_projection_invalid", "task.check_timeout_seconds must fit the platform timer range.", exit_code=2)
    build_spec = _normalize_build_spec(task.get("build"))
    raw_build = task.get("build")
    explicit_platform = type(raw_build) is dict and raw_build.get("platform") is not None
    build_digest_spec = {
        k: v
        for k, v in build_spec.items()
        if k != "receipt" and (k != "platform" or explicit_platform)
    }
    if "receipt" in build_spec and build_spec["receipt"] is not None:
        build_digest_spec["receipt_digest"] = digest(build_spec["receipt"], exclude_digest=False)
    task_digest_payload = {
        "task_input": task_input,
        "checks": checks,
        "contract": contract,
        "writable_outputs": writable_outputs,
        "run_base_checks": run_base_checks,
        **({"check_timeout_seconds": check_timeout} if "check_timeout_seconds" in task else {}),
        "build": build_digest_spec,
    }
    return task_input, contract, checks, task_digest_payload, writable_outputs, run_base_checks, build_spec


def _reobserve_git_repo(repository: str | Path, base_commit: str) -> tuple[Path, str, str]:
    repo_path = Path(repository)
    if not repo_path.is_absolute() or not repo_path.is_dir():
        _refuse("git_source_invalid", "repository must be an existing absolute directory.", exit_code=3)
    if not _HEX40.fullmatch(base_commit):
        _refuse("git_source_invalid", "base_commit must be a 40-character lowercase SHA-1 hex string.", exit_code=2)
    resolved_base = git(repo_path, "rev-parse", f"{base_commit}^{{commit}}", failure_code="git_source_mismatch")
    if resolved_base != base_commit:
        _refuse("stage_subject_mismatch", "base_commit did not resolve identically in repository.", exit_code=3)
    base_tree = git(repo_path, "rev-parse", f"{base_commit}^{{tree}}", failure_code="git_source_mismatch")
    if not _HEX40.fullmatch(base_tree):
        _refuse("git_source_mismatch", "Invalid base_tree digest.", exit_code=3)
    status_raw = git(
        repo_path,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        binary=True,
        failure_code="git_source_mismatch",
    )
    if status_raw:
        _refuse("git_dirty_workspace", "Source repository working tree must be clean before starting staged run.", exit_code=3)
    return repo_path.resolve(strict=True), base_commit, base_tree


def _format_stage_prompt(stage: str, envelope: dict[str, Any], *, system_instruction: str | None = None) -> str:
    instruction = system_instruction if system_instruction is not None else _STAGE_SYSTEM_INSTRUCTIONS[stage]
    envelope_json = stage_wire_bytes(envelope).decode("utf-8")
    return (
        f"{instruction}\n\n"
        f"STAGE_INPUT_ENVELOPE_JSON:\n{envelope_json}\n"
    )


def _render_context_wire(stage, route, envelope, instruction, output_schema=None):
    prompt = _format_stage_prompt(stage, envelope, system_instruction=instruction)
    provider = route["provider"]
    schema = output_schema if output_schema is not None else STAGE_OUTPUT_SCHEMAS[stage]
    if provider in API_ROUTES:
        return _encode_api_request(_build_api_request(
            provider, route["model"], prompt, schema,
            output_limit=route["budget"].get("max_output_tokens", {}).get("effective"),
            effort=route.get("native_reasoning_effort"), upstream=route.get("api_upstream"),
        ))
    elif provider in {"codex", "claude-code"}:
        return prompt.encode("utf-8")
    else:
        _refuse("context_wire_unsupported", "The selected route has no checkpoint wire renderer.")


def _bound_context_input(
    store, journal, checkpoint, repo_path, base_tree, read_scopes, write_scopes, *, stage_key, operation_id,
    stage, attempt, route, envelope, fingerprint, instruction, output_schema=None,
):
    if checkpoint is None:
        return {}, None
    wire = _render_context_wire(stage, route, envelope, instruction, output_schema)
    schema = output_schema if output_schema is not None else STAGE_OUTPUT_SCHEMAS[stage]
    inputs = context_receipts.StageContextInput(
        stage, attempt + 1, journal["task_digest"], base_tree, route["route_id"],
        digest(schema, exclude_digest=False), read_scopes, write_scopes, copy.deepcopy(envelope), wire,
    )
    extra = context_receipts.bind_stage(
        store, journal, checkpoint, checkout=repo_path, stage_key=stage_key,
        operation_id=operation_id, fingerprint=fingerprint, stage_input=inputs,
    )
    return extra, hashlib.sha256(wire).hexdigest()


def _packet_budget(
    stage: str, route: dict[str, Any], runtime: dict[str, Any], *, lower_bound: bool = False,
    compact_coverage: bool = False,
) -> StageInputBudget:
    """Count native instructions and separators using the actual launch renderer."""
    empty = _format_stage_prompt(stage, {}, system_instruction=runtime["prompt_text"])
    return StageInputBudget(route["budget"]["max_input_bytes"]["effective"],
                            len(empty.encode("utf-8")) - len(b"{}"), lower_bound, compact_coverage)


def _selected_stage_input(
    selection, store, stage, attempt, *, route, runtime, builder, source_field, source_snippets,
    sanitizer, advisory=False, repair_priority_paths=(), compact_coverage=False,
):
    """Build the same native envelope for the default path or the admitted stage view."""
    budget = _packet_budget(stage, route, runtime, compact_coverage=compact_coverage)
    if selection is None:
        return builder(**{source_field: source_snippets}, sanitizer=sanitizer, _packet_budget=budget), None

    def project(rows, _new_targets, session, effective_budget):
        return builder(**{source_field: rows}, sanitizer=session, _packet_budget=effective_budget)

    def render(envelope):
        return _render_context_wire(
            stage, route, envelope, runtime["prompt_text"],
            ADVISORY_OUTPUT_WIRE_SCHEMA if advisory else None,
        )

    packet = StagePacket(route["route_id"], budget, project, render, advisory=advisory,
                         wire_provider=route["provider"])
    final = selection.project(
        store, stage, attempt, packet=packet, sanitizer=sanitizer,
        repair_priority_paths=repair_priority_paths,
    )
    return final.envelope, hashlib.sha256(final.wire).hexdigest()


def _provider_environment() -> dict[str, str]:
    """Start from minimal_environment and add only OS identity/temp vars needed for Keychain auth."""
    env = minimal_environment(runtime_parent=True)
    for key in ("USER", "LOGNAME", "TMPDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _check_executable(pin: tuple[str, str] | None, *, dispatched: bool = False) -> None:
    if pin is None:
        return
    path, expected = pin
    if Path(path).is_absolute():
        with Path(path).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() == expected:
                return
    _refuse("stage_route_unavailable", "Stage executable differs from its approved identity.",
            exit_code=3, effect_outcome="unknown" if dispatched else "not_sent")


def _dispatch_claude_code(
    *,
    executable_pin: tuple[str, str] | None = None,
    stage: str,
    model: str,
    envelope: dict[str, Any],
    timeout_seconds: int,
    output_schema: dict[str, Any] | None = None,
    system_instruction: str | None = None,
    reasoning_effort: str | None = None,
    max_input_bytes: int = MAX_DOCUMENT_BYTES,
    max_turns: int = DEFAULT_CLAUDE_TURNS,
) -> dict[str, Any]:
    refuse_opaque_outbound()
    refuse_unintegrated_provider()
    claude_bin = executable_pin[0] if executable_pin is not None else shutil.which("claude")
    if not claude_bin:
        _refuse("stage_route_unavailable", f"claude CLI not found on PATH for stage {stage!r} (no hidden fallback).")
    wire_schema = output_schema if output_schema is not None else STAGE_OUTPUT_SCHEMAS[stage]
    schema_json = json.dumps(wire_schema, separators=(",", ":"), sort_keys=True)
    mcp_cfg = json.dumps({"mcpServers": {}}, separators=(",", ":"))
    cmd = [
        claude_bin,
        "--print",
        "--input-format", "text",
        "--output-format", "stream-json",
        "--verbose",
        "--json-schema", schema_json,
        "--model", model,
        "--permission-mode", "dontAsk",
        "--tools", "",
        "--max-turns", str(max_turns),
        "--no-session-persistence",
        "--no-chrome",
        "--strict-mcp-config",
        "--mcp-config", mcp_cfg,
    ]
    if reasoning_effort is not None:
        cmd += ["--effort", reasoning_effort]
    prompt = _format_stage_prompt(stage, envelope, system_instruction=system_instruction)
    stdin_bytes = prompt.encode("utf-8")
    if len(stdin_bytes) > max_input_bytes:
        _refuse("stage_provider_failed", f"Prompt for stage {stage!r} exceeds bounded stdin limit.", exit_code=3)
    with tempfile.TemporaryDirectory(prefix="cs-claude-stage-") as cwd_dir:
        try:
            _check_executable(executable_pin)
            proc = run_bounded(
                cmd,
                cwd=cwd_dir,
                stdin=stdin_bytes,
                max_stdin_bytes=max_input_bytes,
                timeout_seconds=timeout_seconds,
                max_output_bytes=_MAX_PROVIDER_OUTPUT_BYTES,
                env=_provider_environment(),
            )
            _check_executable(executable_pin, dispatched=True)
        except ProcessBoundaryError as exc:
            _refuse(
                "stage_provider_failed",
                f"claude-code invocation failed for stage {stage!r}: {exc.code}.",
                exit_code=3,
                effect_outcome="unknown",
            )
        except OSError as exc:
            _refuse(
                "stage_provider_failed",
                f"claude-code invocation failed for stage {stage!r}: {type(exc).__name__}.",
                exit_code=3,
                effect_outcome="unknown",
            )

    if proc.timed_out:
        _refuse("stage_provider_failed", f"claude-code timed out for stage {stage!r}.", exit_code=3, effect_outcome="unknown")
    if proc.cancelled:
        _refuse("stage_provider_failed", f"claude-code was cancelled for stage {stage!r}.", exit_code=3, effect_outcome="unknown")
    if proc.output_limited:
        _refuse("stage_provider_failed", f"claude-code exceeded output limit for stage {stage!r}.", exit_code=3, effect_outcome="unknown")
    if proc.exit_code != 0:
        _refuse("stage_provider_failed", f"claude-code exited {proc.exit_code} for stage {stage!r}.", exit_code=3, effect_outcome="unknown")

    try:
        stdout_text = proc.stdout.decode("utf-8")
    except UnicodeDecodeError:
        _refuse("stage_output_incomplete", "Claude emitted invalid UTF-8.", effect_outcome="unknown")
    observed_model: str | None = None
    session_id: str | None = None
    init_tools: list[str] = []
    final_assistant: dict[str, Any] | None = None
    result_event: dict[str, Any] | None = None

    for line in stdout_text.splitlines():
        text = line.strip()
        if not text:
            continue
        if result_event is not None:
            _refuse("stage_output_incomplete", "Claude emitted a record after its terminal result.",
                    effect_outcome="unknown")
        try:
            event = _parse_json_no_floats_to_str(text)
        except ValueError:
            _refuse("stage_provider_failed", f"claude-code emitted malformed JSONL for stage {stage!r}.", effect_outcome="unknown")
        if type(event) is not dict:
            continue
        etype = event.get("type")
        subtype = event.get("subtype")
        if etype == "system" and subtype == "init":
            raw_model = event.get("model")
            if type(raw_model) is str and raw_model.strip():
                observed_model = raw_model
            raw_sid = event.get("session_id")
            if type(raw_sid) is str and raw_sid.strip():
                session_id = raw_sid
            raw_tools = event.get("tools")
            if type(raw_tools) is list:
                init_tools = [t for t in raw_tools if type(t) is str]
                unexpected = sorted(set(init_tools) - _ALLOWED_CLAUDE_INIT_TOOLS)
                if unexpected:
                    _refuse("stage_provider_failed", f"claude-code exposed unexpected tools {unexpected} for stage {stage!r}.", effect_outcome="unknown")
        elif etype == "assistant":
            # An intermediate tool turn need not be the stage's terminal turn.
            final_assistant = event
        elif etype == "result":
            result_event = event

    if result_event is None:
        _refuse("stage_provider_failed", f"claude-code returned no result event for stage {stage!r}.", effect_outcome="unknown")
    if result_event.get("is_error") is True or result_event.get("subtype") != "success":
        _refuse("stage_provider_failed", f"claude-code reported an error result for stage {stage!r}.", effect_outcome="unknown")

    structured = result_event.get("structured_output")
    allowed = _CLAUDE_TERMINALS
    if (init_tools == ["StructuredOutput"] and result_event.get("is_error") is False
            and result_event.get("subtype") == "success"
            and result_event.get("terminal_reason") in (None, "completed", "success")
            and type(structured) is dict):
        allowed = (*allowed, "tool_use")
    finish_reason = _finish_reason(result_event, "", allowed=allowed)
    if final_assistant is not None:
        message = final_assistant.get("message")
        if type(message) is not dict:
            _refuse("stage_output_incomplete", "Claude returned an invalid final assistant message.",
                    effect_outcome="unknown")
        assistant_reason = _finish_reason(message, "", allowed=allowed)
        if assistant_reason and finish_reason and assistant_reason != finish_reason:
            _refuse("stage_output_incomplete", "Claude assistant and result stop reasons disagree.",
                    effect_outcome="unknown")
        finish_reason = finish_reason or assistant_reason
    finish_reason = finish_reason or "success"
    if type(structured) is not dict:
        _refuse("stage_artifact_invalid", f"claude-code returned missing or invalid structured_output for stage {stage!r}.", exit_code=2)
    # Re-parse numeric strings if any? Structured output conforms to strict JSON schema without floats.
    output = _validate_output_schema(stage, structured, output_schema=wire_schema)
    if finish_reason == "tool_use":
        # A bare tool request must never replay as a completed stage.
        finish_reason = _CLAUDE_STRUCTURED_TERMINAL

    usage = _sanitize_usage_dict(result_event.get("usage"))
    cost_raw = result_event.get("total_cost_usd")
    cost_str = cost_raw if type(cost_raw) is str else (str(cost_raw) if type(cost_raw) is int else "unknown")
    usage_cost: dict[str, Any] | str = (
        {"provider": "claude-code", "usage": usage, "total_cost_usd": cost_str}
        if (usage or cost_str != "unknown")
        else "unknown"
    )
    observed_route: dict[str, Any] | str = (
        {
            "provider": "claude-code",
            "model": observed_model,
            "harness": "claude-cli",
            "tools": init_tools,
            **({"session_id": session_id} if session_id else {}),
        }
        if observed_model
        else "unknown"
    )
    return {
        "output": output,
        "observed_route": observed_route,
        "usage_cost": usage_cost,
        "finish_reason": finish_reason,
        "calls": 1,
    }


def _dispatch_codex(
    *,
    executable_pin: tuple[str, str] | None = None,
    stage: str,
    model: str,
    envelope: dict[str, Any],
    timeout_seconds: int,
    output_schema: dict[str, Any] | None = None,
    system_instruction: str | None = None,
    reasoning_effort: str | None = None,
    max_input_bytes: int = MAX_DOCUMENT_BYTES,
) -> dict[str, Any]:
    refuse_opaque_outbound()
    refuse_unintegrated_provider()
    codex_bin = executable_pin[0] if executable_pin is not None else shutil.which("codex")
    if not codex_bin:
        _refuse("stage_route_unavailable", f"codex CLI not found on PATH for stage {stage!r} (no hidden fallback).")
    wire_schema = output_schema if output_schema is not None else STAGE_OUTPUT_SCHEMAS[stage]
    prompt = _format_stage_prompt(stage, envelope, system_instruction=system_instruction)
    with tempfile.TemporaryDirectory(prefix="cs-codex-stage-") as tmp_dir:
        tmp = Path(tmp_dir)
        schema_file = tmp / "output.schema.json"
        out_file = tmp / "last-message.json"
        schema_file.write_bytes(canonical_bytes(wire_schema))
        cmd = [
            codex_bin,
            "exec",
            "--json",
            "--sandbox", "read-only",
            "--skip-git-repo-check",
            "--model", model,
            "--output-schema", str(schema_file),
            "--output-last-message", str(out_file),
            "-",
        ]
        if reasoning_effort is not None:
            cmd[2:2] = ["-c", "model_reasoning_effort=" + json.dumps(reasoning_effort)]
        stdin_bytes = prompt.encode("utf-8")
        if len(stdin_bytes) > max_input_bytes:
            _refuse("stage_provider_failed", f"Prompt for stage {stage!r} exceeds bounded stdin limit.", exit_code=3)
        try:
            _check_executable(executable_pin)
            proc = run_bounded(
                cmd,
                cwd=tmp_dir,
                stdin=stdin_bytes,
                max_stdin_bytes=max_input_bytes,
                timeout_seconds=timeout_seconds,
                max_output_bytes=_MAX_PROVIDER_OUTPUT_BYTES,
                env=_provider_environment(),
            )
            _check_executable(executable_pin, dispatched=True)
        except ProcessBoundaryError as exc:
            _refuse(
                "stage_provider_failed",
                f"codex invocation failed for stage {stage!r}: {exc.code}.",
                exit_code=3,
                effect_outcome="unknown",
            )
        except OSError as exc:
            _refuse(
                "stage_provider_failed",
                f"codex invocation failed for stage {stage!r}: {type(exc).__name__}.",
                exit_code=3,
                effect_outcome="unknown",
            )

        if proc.timed_out:
            _refuse("stage_provider_failed", f"codex timed out for stage {stage!r}.", exit_code=3, effect_outcome="unknown")
        if proc.cancelled:
            _refuse("stage_provider_failed", f"codex was cancelled for stage {stage!r}.", exit_code=3, effect_outcome="unknown")
        if proc.output_limited:
            _refuse("stage_provider_failed", f"codex exceeded output limit for stage {stage!r}.", exit_code=3, effect_outcome="unknown")
        if proc.exit_code != 0:
            _refuse("stage_provider_failed", f"codex exited {proc.exit_code} for stage {stage!r}.", exit_code=3, effect_outcome="unknown")

        try:
            stdout_text = proc.stdout.decode("utf-8")
        except UnicodeError:
            _refuse("stage_output_incomplete", "Codex emitted invalid UTF-8.", effect_outcome="unknown")
        thread_id: str | None = None
        turn_started = False
        turn_completed = False
        usage: dict[str, int] = {}
        for line in stdout_text.splitlines():
            text = line.strip()
            if not text:
                continue
            if turn_completed:
                _refuse("stage_output_incomplete", "Codex emitted a record after turn.completed.",
                        effect_outcome="unknown")
            try:
                event = _parse_json_no_floats_to_str(text)
            except ValueError:
                _refuse("stage_provider_failed", f"codex emitted malformed JSONL for stage {stage!r}.", effect_outcome="unknown")
            if type(event) is not dict or type(event.get("type")) is not str or not event["type"].strip():
                _refuse("stage_output_incomplete", "Codex emitted an invalid event.", effect_outcome="unknown")
            etype = event.get("type")
            if etype == "thread.started":
                raw_tid = event.get("thread_id")
                if thread_id is not None or turn_started or type(raw_tid) is not str or not raw_tid.strip():
                    _refuse("stage_output_incomplete", "Codex emitted a conflicting thread start.",
                            effect_outcome="unknown")
                thread_id = raw_tid
            elif etype == "turn.started":
                if turn_started:
                    _refuse("stage_output_incomplete", "Codex started a second turn before completing the first.",
                            effect_outcome="unknown")
                turn_started = True
            elif etype in ("error", "turn.failed"):
                _refuse("stage_provider_failed", f"codex reported {etype!r} for stage {stage!r}.", effect_outcome="unknown")
            elif etype == "turn.completed":
                if not turn_started:
                    _refuse("stage_output_incomplete", "Codex completed a turn without a matching start.",
                            effect_outcome="unknown")
                finish_reason = _finish_reason(event, "turn.completed", allowed=_CODEX_TERMINALS)
                turn_completed = True
                usage = _sanitize_usage_dict(event.get("usage"))

        if not turn_completed:
            _refuse("stage_provider_failed", f"codex did not emit turn.completed for stage {stage!r}.", effect_outcome="unknown")
        if not out_file.is_file():
            _refuse("stage_artifact_invalid", f"codex did not write output message file for stage {stage!r}.", exit_code=2)
        try:
            with out_file.open("rb") as stream:
                structured = loads_stage_wire(stream.read(_MAX_PROVIDER_OUTPUT_BYTES + 1))
        except CodeSenseiError:
            _refuse("stage_artifact_invalid", f"codex output was not valid strict JSON for stage {stage!r}.", exit_code=2)

    output = _validate_output_schema(stage, structured, output_schema=wire_schema)
    usage_cost: dict[str, Any] | str = (
        {"provider": "codex", "usage": usage, "total_cost_usd": "unknown", **({"thread_id": thread_id} if thread_id else {})}
        if (usage or thread_id)
        else "unknown"
    )
    # Codex JSONL does not report the observed model name; always stay honest with "unknown".
    return {
        "output": output,
        "observed_route": "unknown",
        "usage_cost": usage_cost,
        "finish_reason": finish_reason,
        "calls": 1,
    }


def _provider_resolution(route: dict[str, Any]) -> dict:
    provider, model = route["provider"], route["model"]
    effort = route.get("native_reasoning_effort")
    if provider in API_ROUTES:
        native = API_ROUTES[provider]
        return provider_resolution_request(
            route, transport="api", endpoint_profile=native.profile, origin="https://" + native.host,
            target=native.path.format(model=model), options={"reasoning_effort": effort,
                "upstream": route.get("api_upstream"),
                "max_output_tokens": route["budget"].get("max_output_tokens", {}).get("effective")},
        )
    if provider == "gemini-cli":
        return provider_resolution_request(
            route, transport="cli", endpoint_profile=CLI_PROFILES[provider], origin="native",
            target="owned-executable", options={"reasoning_effort": effort},
        )
    refuse_unintegrated_provider()
    raise AssertionError("unreachable")


# Exact wire locations for prose. Paths, check references, and retained
# diagnostics are verified on the assembled wire alongside these fields.
_STAGE_TASK_TEXT = (
    ("goal",), ("non_goals", "*"), ("constraints", "*"), ("data_restrictions", "*"),
)
_STAGE_ACCEPTANCE_TEXT = (("acceptance_criteria", "*"),)
_STAGE_API_TEXT = (
    *_STAGE_TASK_TEXT, *_STAGE_ACCEPTANCE_TEXT,
    ("selected_steps", "*", "description"),
    ("repair_findings", "findings", "*", "message"),
    ("claimed_outcomes", "*", "claim"),
    ("advice", "*", "summary"),
    *(("advice", "*", field, "*") for field in ("notes", "risks", "constraints", "questions", "limitations")),
    *(("projected_reads", "prepared.task", *path) for path in _STAGE_TASK_TEXT),
    *(("projected_reads", "prepared.acceptance", *path) for path in _STAGE_ACCEPTANCE_TEXT),
    ("projected_reads", "plan.steps", "*", "description"),
    ("projected_reads", "plan.interface_steps", "*", "description"),
    ("projected_reads", "plan.checks", "risks", "*"),
    ("projected_reads", "plan.questions", "risks", "*"),
    ("projected_reads", "plan.questions", "questions", "*"),
    ("projected_reads", "coder.proposal", "summary"),
    ("projected_reads", "coder.claims", "claimed_outcomes", "*", "claim"),
    ("projected_reads", "coder.claims", "claimed_checks", "*", "claim"),
)


def _stage_text_slots(value, path):
    key, *rest = path
    if key == "*" and type(value) is list:
        items = enumerate(value)
    elif type(value) is dict and key in value:
        items = ((key, value[key]),)
    else:
        return
    for index, child in items:
        if rest:
            yield from _stage_text_slots(child, rest)
        elif type(child) is str:
            yield value, index


def _stage_api_privacy_input(stage, envelope, instruction, max_input_bytes):
    outbound = copy.deepcopy(envelope)
    payload = outbound["payload"]
    slots = [slot for path in _STAGE_API_TEXT for slot in _stage_text_slots(payload, path)]
    text = [parent[key] for parent, key in slots]
    reads = payload.get("projected_reads", payload)
    port = "source.snippets" if reads is not payload else (
        "source_snippets" if stage == "ImplementationPlanner" else "read_context"
    )
    rows = reads.get(port, [])
    coverage = payload.get("source_coverage")
    source_rows = rows
    if coverage is not None:
        # A receiver can concatenate pages. Give privacy the same complete
        # files, while keeping the source identities from the stage envelope.
        source_rows = []
        cursor = 0
        paths = set()
        try:
            for entry in coverage["entries"]:
                stop = entry["stop"]
                if entry["start"] != cursor or type(stop) is not int or not cursor < stop <= len(rows):
                    raise ValueError
                pages = rows[cursor:stop]
                path = pages[0]["path"]
                if path in paths or any(page["path"] != path for page in pages):
                    raise ValueError
                source_rows.append({
                    "path": path, "sha256": entry["source_sha256"],
                    "content": "".join(page["content"] for page in pages),
                })
                cursor = stop
                paths.add(path)
            if cursor != len(rows):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise StageApiNotSent(
                "context_projection_mismatch", "The staged API source coverage cannot assemble complete files.",
            ) from None
    source = [row["content"] for row in source_rows]

    def render(parts):
        for (parent, key), value in zip(slots, parts["text"], strict=True):
            parent[key] = value
        if parts["source"] != source:
            if coverage is None:
                reads[port] = [
                    {**row, "content": content, "sha256": _sha256_text(content)}
                    for row, content in zip(rows, parts["source"], strict=True)
                ]
            else:
                # Repack from the pinned inventory. Paths and original source
                # hashes are provenance. Page hashes and coverage describe the wire.
                projected_rows = [
                    {**row, "content": content}
                    for row, content in zip(source_rows, parts["source"], strict=True)
                ]
                reads[port], payload["source_coverage"] = project_source_batches(
                    projected_rows, stage=stage, max_input_bytes=max_input_bytes,
                    compact_coverage=coverage.get("encoding") == COMPACT_SOURCE_COVERAGE,
                )
        if parts["text"] != text or parts["source"] != source:
            # The checkpoint and upstream references still identify native
            # input. The request digest binds this final outbound envelope.
            outbound["request_digest"] = stage_projection_digest(
                {key: value for key, value in outbound.items() if key != "request_digest"}
            )
        return _format_stage_prompt(stage, outbound, system_instruction=parts["instruction"])

    return {"instruction": instruction, "text": text, "source": source}, render


def _dispatch_api(
    *, provider: str, stage: str, model: str, envelope: dict[str, Any], timeout_seconds: int,
    output_schema: dict[str, Any] | None = None, system_instruction: str | None = None,
    reasoning_effort: str | None = None, max_input_bytes: int = MAX_DOCUMENT_BYTES,
    output_limit: int | None = None, upstream: str | None = None,
    executable_pin: tuple[str, str] | None = None,
    allow_privacy_projection: bool = True,
    provider_contract: dict | None = None,
    expected_wire_sha256: str | None = None,
) -> dict[str, Any]:
    if executable_pin is not None:
        _refuse("stage_route_unavailable", "An approved CLI executable cannot dispatch a direct API route.")
    wire_schema = output_schema if output_schema is not None else STAGE_OUTPUT_SCHEMAS[stage]
    prompt = _format_stage_prompt(stage, envelope, system_instruction=system_instruction)
    privacy_options = {}
    if privacy_enabled():
        instruction = system_instruction if system_instruction is not None else _STAGE_SYSTEM_INSTRUCTIONS[stage]
        privacy_input, render_input = _stage_api_privacy_input(stage, envelope, instruction, max_input_bytes)
        privacy_options = {
            "privacy_input": privacy_input,
            "render_input": render_input,
            "allow_privacy_projection": allow_privacy_projection,
        }
    if provider_contract is not None:
        privacy_options["provider_contract"] = provider_contract
    if expected_wire_sha256 is not None:
        privacy_options["expected_wire_sha256"] = expected_wire_sha256
    try:
        result = dispatch_stage_api(provider, model, prompt, wire_schema, timeout_seconds=timeout_seconds,
                                    max_input_bytes=max_input_bytes, output_limit=output_limit,
                                    effort=reasoning_effort, upstream=upstream, **privacy_options)
    except CodeSenseiError as exc:
        # For a bound selected packet, retain the owned API's affirmative
        # size, staging or closed-gate proof even without optional integrations.
        if (expected_wire_sha256 is not None and exc.effect_outcome == "not_sent"
                and exc.code in {"stage_input_capacity", "stage_provider_staging_failed",
                                 "stage_provider_cleanup_failed"}):
            raise StageApiNotSent(exc.code, exc.message, exit_code=exc.exit_code) from None
        raise
    result["output"] = _validate_output_schema(stage, result["output"], output_schema=wire_schema)
    result["observed_route"] = _validate_observed_route(result["observed_route"], stage)
    result["usage_cost"] = _validate_usage_cost(result["usage_cost"], stage)
    return result


def _dispatch_cli(
    *, provider: str, stage: str, model: str, envelope: dict[str, Any], timeout_seconds: int,
    output_schema: dict[str, Any] | None = None, system_instruction: str | None = None,
    reasoning_effort: str | None = None, max_input_bytes: int = MAX_DOCUMENT_BYTES,
    executable_pin: tuple[str, str] | None = None,
    provider_contract: dict | None = None,
) -> dict[str, Any]:
    if executable_pin is not None:
        _refuse("stage_route_unavailable", "A distinct native CLI requires its own staged admission.")
    wire_schema = output_schema if output_schema is not None else STAGE_OUTPUT_SCHEMAS[stage]
    prompt = _format_stage_prompt(stage, envelope, system_instruction=system_instruction)
    options = {} if provider_contract is None else {"provider_contract": provider_contract}
    result = dispatch_stage_cli(provider, model, prompt, wire_schema, timeout_seconds=timeout_seconds,
                                max_input_bytes=max_input_bytes, effort=reasoning_effort, **options)
    result["output"] = _validate_output_schema(stage, result["output"], output_schema=wire_schema)
    result["usage_cost"] = _validate_usage_cost(result["usage_cost"], stage)
    return result


def _stage_dispatcher(provider: str) -> Callable[..., dict[str, Any]]:
    """Look up an implementation without choosing a provider or running it."""
    if provider == "claude-code":
        return _dispatch_claude_code
    if provider == "codex":
        return _dispatch_codex
    if provider in API_ROUTES:
        return partial(_dispatch_api, provider=provider)
    if provider in CLI_PROFILES:
        return partial(_dispatch_cli, provider=provider)
    _refuse("stage_route_unavailable", "The selected provider has no built-in staged dispatcher.")
    raise AssertionError("unreachable")


class _StageSanitizationRejected(CodeSenseiError):
    """The runner stopped the stage before entering a dispatcher."""


def _invoke_stage(
    *,
    executable_pin: tuple[str, str] | None = None,
    stage: str,
    resolved_route: dict[str, Any],
    envelope: dict[str, Any],
    stage_executor: Callable[..., dict[str, Any]] | None,
    sanitizer: SanitizationSession,
    sanitization_mode: str,
    attempt_id: str,
    timeout_seconds: int,
    output_schema: dict[str, Any] | None = None,
    system_instruction: str | None = None,
    expected_wire_sha256: str | None = None,
    bound_wire_sha256: str | None = None,
) -> dict[str, Any]:
    # Enforce sanitize-mode=reject fail-closed before ANY outbound dispatch.
    if sanitization_mode == "reject":
        report = sanitizer.report()
        if report["redaction_count"] > 0 or report["whole_field_replacements"] > 0:
            raise _StageSanitizationRejected(
                "sanitization_rejected",
                f"Outbound payload for stage {stage!r} contained sensitive data under reject mode.",
                exit_code=3,
            )

    wire_schema = output_schema if output_schema is not None else STAGE_OUTPUT_SCHEMAS[stage]
    if (expected_wire_sha256 is not None and bound_wire_sha256 is not None
            and expected_wire_sha256 != bound_wire_sha256):
        raise StageApiNotSent("context_projection_mismatch", "The final API wire differs from the approved stage context.")
    checked_wire_sha256 = expected_wire_sha256 if expected_wire_sha256 is not None else bound_wire_sha256
    if checked_wire_sha256 is not None:
        wire = _render_context_wire(stage, resolved_route, envelope, system_instruction, wire_schema)
        if hashlib.sha256(wire).hexdigest() != checked_wire_sha256:
            raise StageApiNotSent("context_projection_mismatch", "The final API wire differs from the approved stage context.")
    if stage_executor is not None:
        refuse_opaque_outbound()
        # Internal/test seam only (never exposed via CLI). All returned fields
        # are strictly validated and screened before entering receipts or disk.
        try:
            raw_result = stage_executor(
                stage=stage,
                route=copy.deepcopy(resolved_route),
                envelope=copy.deepcopy(envelope),
                attempt_id=attempt_id,
                output_schema=copy.deepcopy(wire_schema),
            )
            if type(raw_result) is not dict:
                _refuse("stage_artifact_invalid", f"stage_executor for {stage!r} must return a dict.", exit_code=2)
            if "output" in raw_result:
                finish_reason = _finish_reason(raw_result, "completed")
                output_raw = raw_result["output"]
                observed_route = _validate_observed_route(raw_result.get("observed_route", "unknown"), stage)
                usage_cost = _validate_usage_cost(raw_result.get("usage_cost", "unknown"), stage)
                calls = raw_result.get("calls", 1)
                if type(calls) is not int or isinstance(calls, bool) or calls < 0:
                    _refuse("stage_artifact_invalid", f"stage_executor calls for {stage!r} must be a non-negative integer.", exit_code=2)
            else:
                output_raw = raw_result
                finish_reason = "completed"
                observed_route = "unknown"
                usage_cost = "unknown"
                calls = 1
            output = _normalize_and_validate_stage_output(stage, output_raw, output_schema=wire_schema)
            screen_sensitive(output)
            return {
                "output": output,
                "observed_route": observed_route,
                "usage_cost": usage_cost,
                "finish_reason": finish_reason,
                "calls": calls,
            }
        except CodeSenseiError as exc:
            if exc.effect_outcome == "unknown":
                raise
            # The invocation and any output validation follow the dispatch
            # checkpoint. Only the owned transport can prove non-dispatch.
            raise CodeSenseiError(
                exc.code, exc.message, exit_code=exc.exit_code, effect_outcome="unknown",
            ) from None

    provider = resolved_route["provider"]
    model = resolved_route["model"]
    extra_kwargs: dict[str, Any] = {}
    if "native_reasoning_effort" in resolved_route:
        extra_kwargs["reasoning_effort"] = resolved_route["native_reasoning_effort"]
    if executable_pin is not None:
        extra_kwargs["executable_pin"] = executable_pin
    if stage not in STAGE_OUTPUT_SCHEMAS or wire_schema != STAGE_OUTPUT_SCHEMAS[stage]:
        extra_kwargs["output_schema"] = wire_schema
    if system_instruction is not None and (
        stage not in _STAGE_SYSTEM_INSTRUCTIONS or system_instruction != _STAGE_SYSTEM_INSTRUCTIONS[stage]
    ):
        extra_kwargs["system_instruction"] = system_instruction
    dispatch = _stage_dispatcher(provider)
    if "budget" in resolved_route:
        limits = resolved_route["budget"]
        timeout_seconds = limits["timeout_seconds"]["effective"]
        if "max_turns" in limits and limits["max_turns"]["effective"] != DEFAULT_CLAUDE_TURNS:
            extra_kwargs["max_turns"] = limits["max_turns"]["effective"]
        if limits["max_input_bytes"]["effective"] != MAX_DOCUMENT_BYTES:
            extra_kwargs["max_input_bytes"] = limits["max_input_bytes"]["effective"]
    if provider in API_ROUTES:
        allow_projection = sanitization_mode != "reject" and expected_wire_sha256 is None
        if privacy_enabled():
            extra_kwargs["allow_privacy_projection"] = allow_projection
        if expected_wire_sha256 is not None or (
            bound_wire_sha256 is not None and not (privacy_enabled() and allow_projection)
        ):
            extra_kwargs["expected_wire_sha256"] = expected_wire_sha256 or bound_wire_sha256
        extra_kwargs["upstream"] = resolved_route.get("api_upstream")
        extra_kwargs["output_limit"] = resolved_route.get("budget", {}).get("max_output_tokens", {}).get("effective")
    if integration_enabled():
        extra_kwargs["provider_contract"] = _provider_resolution(resolved_route)
        with stage_attempt(stage, attempt_id):
            result = dispatch(stage=stage, model=model, envelope=envelope, timeout_seconds=timeout_seconds, **extra_kwargs)
    else:
        result = dispatch(stage=stage, model=model, envelope=envelope, timeout_seconds=timeout_seconds, **extra_kwargs)
    result["finish_reason"] = _finish_reason(result, "completed", allowed=_RECORDED_TERMINALS)
    return result


def _proven_stage_not_sent(
    store: Any, run_id: str, attempt_id: str, exc: CodeSenseiError, *,
    native_dispatch: bool, standalone_codes: tuple[str, ...] = (),
) -> bool:
    runner_rejected = isinstance(exc, _StageSanitizationRejected)
    if exc.effect_outcome != "not_sent" or (not native_dispatch and not runner_rejected):
        return False
    if integration_enabled():
        return proven_no_dispatch(store, run_id, attempt_id)
    if runner_rejected or isinstance(exc, StageApiNotSent):
        return True
    # The native API reports these failures as not_sent only before
    # dispatch or when the process owner proves the gate stayed closed.
    if privacy_enabled() and exc.code in {
        "outbound_privacy_capacity", "outbound_privacy_changed", "outbound_privacy_grant_changed",
        "outbound_privacy_rejected", "outbound_privacy_unavailable", "sanitization_rejected",
        "stage_input_capacity", "stage_provider_staging_failed",
        "stage_provider_cleanup_failed",
    }:
        return True
    return exc.code in standalone_codes


def _invoke_committed_stage(store: Any, journal: dict, checkpoint: str, **kwargs: Any) -> dict:
    try:
        return _invoke_stage(**kwargs)
    except CodeSenseiError as exc:
        if _proven_stage_not_sent(store, journal["run_id"], kwargs["attempt_id"], exc,
                                  native_dispatch=kwargs["stage_executor"] is None):
            current = journal["stages"][checkpoint]
            _ckpt_record(store, journal, checkpoint, workspace_stage_id=current["workspace_stage_id"],
                         acknowledgment_state="not_sent", execution_state="not_started", effect_certainty="not_sent",
                         next_safe_action="hold", dispatched=False, extra={"reason": exc.code})
        elif exc.effect_outcome == "not_sent":
            raise CodeSenseiError(exc.code, exc.message, exit_code=exc.exit_code, effect_outcome="unknown") from None
        raise


def _normalize_and_validate_stage_output(
    stage: str,
    raw: Any,
    *,
    output_schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if stage == "Coder" and type(raw) is dict and type(raw.get("changes")) is dict:
        converted = copy.deepcopy(raw)
        changes_list = []
        for path, content in sorted(raw["changes"].items()):
            changes_list.append({"path": path, "content": content})
        converted["changes"] = changes_list
        raw = converted
    return _validate_output_schema(stage, raw, output_schema=output_schema)


def _check_worktree_path_safe(worktree: Path, rel_path: str) -> Path:
    parts = PurePosixPath(rel_path).parts
    cursor = worktree
    for part in parts:
        cursor = cursor / part
        if cursor.is_symlink():
            _refuse("stage_scope_violation", f"Refusing to traverse or overwrite symlink path {rel_path!r}.", exit_code=2)
    resolved_wt = worktree.resolve(strict=True)
    try:
        cursor.resolve(strict=False).relative_to(resolved_wt)
    except ValueError:
        _refuse("stage_scope_violation", f"Path {rel_path!r} escapes isolated worktree.", exit_code=2)
    return cursor


def _require_exact_modification(changes: list[dict[str, Any]], path: str) -> None:
    # Exact string equality is intentional. Normalizing or case-folding the
    # proposed path would admit a different spelling than the approved one.
    if (len(changes) != 1 or set(changes[0]) != {"path", "content"}
            or changes[0]["path"] != path or type(changes[0]["content"]) is not str):
        _refuse("stage_scope_violation", "An exact single-file modification is required.")


def _apply_coder_changes(
    worktree: Path,
    changes: list[dict[str, Any]],
    *,
    permitted_write_scope: list[str],
    writable_outputs: list[str],
    sanitizer: SanitizationSession,
    blocked_labels: set[str] | frozenset[str] = frozenset(),
) -> tuple[list[str], list[dict[str, str]], int]:
    seen: set[str] = set()
    changed_paths: list[str] = []
    patch_refs: list[dict[str, str]] = []
    rehydrated_count = 0
    # Check evidence has its own session and no write-back mapping. Reject
    # the entire change set before even an earlier deletion, also on replay.
    if blocked_labels and any(
        match.group() in blocked_labels
        for entry in changes if type(entry["content"]) is str
        for pattern in (_CHECK_PLACEHOLDER_RE, _PLACEHOLDER_TOKEN_RE)
        for match in pattern.finditer(entry["content"])
    ):
        _refuse(
            "stage_sanitization_rehydration_failed",
            "Check evidence placeholders cannot be restored in candidate files.",
            exit_code=3,
        )
    for entry in changes:
        rel_path = _validate_rel_path(entry["path"], "coder.changes.path", reject_root=True)
        if rel_path in seen:
            _refuse("stage_artifact_invalid", f"Duplicate change entry for {rel_path!r}.", exit_code=2)
        seen.add(rel_path)
        if not _path_in_scope(rel_path, permitted_write_scope) or not _path_in_scope(rel_path, writable_outputs):
            _refuse("stage_scope_violation", f"Coder attempted to modify unauthorized path {rel_path!r}.", exit_code=2)
        target = _check_worktree_path_safe(worktree, rel_path)
        content = entry["content"]
        if content is None:
            if target.exists():
                if target.is_dir():
                    _refuse("stage_scope_violation", f"Refusing to delete directory {rel_path!r}.", exit_code=2)
                target.unlink()
                changed_paths.append(rel_path)
                patch_refs.append({"ref_id": f"delete:{rel_path}", "sha256": _sha256_text(""), "path": rel_path})
        else:
            if type(content) is not str:
                _refuse("stage_artifact_invalid", f"Coder change content for {rel_path!r} must be string or null.", exit_code=2)
            # Rehydrate task-scoped sanitization placeholders in memory before
            # writing to disk; fail closed if any placeholder is unmapped or ambiguous.
            token_count = len(_PLACEHOLDER_TOKEN_RE.findall(content)) if "<<CS_" in content else 0
            try:
                restored_content = sanitizer.rehydrate_text(content)
            except CodeSenseiError as exc:
                _refuse(
                    "stage_sanitization_rehydration_failed",
                    f"Cannot safely rehydrate sanitization placeholders for {rel_path!r}: {exc.code}.",
                    exit_code=3,
                )
            rehydrated_count += token_count
            target.parent.mkdir(parents=True, exist_ok=True)
            # Re-verify no symlink was introduced along the created parent chain.
            _check_worktree_path_safe(worktree, rel_path)
            data = restored_content.encode("utf-8")
            target.write_bytes(data)
            changed_paths.append(rel_path)
            patch_refs.append({"ref_id": f"write:{rel_path}", "sha256": _sha256_bytes(data), "path": rel_path})
    return sorted(changed_paths), patch_refs, rehydrated_count


def _commit_candidate(worktree: Path, changed_paths: list[str], *, attempt: int) -> tuple[str, str]:
    if not changed_paths:
        _refuse("stage_empty_candidate", "Coder produced no file changes; empty candidate diffs are refused.", exit_code=2)
    git(worktree, "add", "-A", "--", *changed_paths, failure_code="git_operation_failed")
    staged = git(worktree, "diff", "--cached", "--name-only", failure_code="git_operation_failed")
    if not staged:
        _refuse("stage_empty_candidate", "Coder changes resulted in an empty diff; empty candidate commits are refused.", exit_code=2)
    commit_args = [
        "-c", "user.name=Code Sensei Runner",
        "-c", "user.email=code-sensei@local.invalid",
        "commit",
        "--no-gpg-sign",
        "-m", f"code-sensei staged candidate attempt {attempt}",
    ]
    git(worktree, *commit_args, failure_code="git_operation_failed")
    candidate_commit = git(worktree, "rev-parse", "HEAD", failure_code="git_operation_failed")
    candidate_tree = git(worktree, "rev-parse", "HEAD^{tree}", failure_code="git_operation_failed")
    if not (_HEX40.fullmatch(candidate_commit) and _HEX40.fullmatch(candidate_tree)):
        _refuse("git_source_mismatch", "Failed to read candidate commit/tree digests.", exit_code=3)
    return candidate_commit, candidate_tree


def _normalize_build_spec(raw_build: Any) -> dict[str, Any]:
    """Validate optional task.build policy into a closed descriptor."""
    if raw_build is None:
        return {"mode": "not_applicable", "reason": "standalone_non_build_task"}
    if type(raw_build) is not dict:
        _refuse("stage_projection_invalid", "task.build must be a JSON object.", exit_code=2)
    mode = raw_build.get("mode")
    if mode == "not_applicable":
        extra = set(raw_build) - {"mode", "reason"}
        reason = raw_build.get("reason")
        if extra or type(reason) is not str or not reason.strip():
            _refuse(
                "stage_projection_invalid",
                f"task.build (not_applicable) requires non-empty reason and no extra keys (unexpected={sorted(extra)}).",
                exit_code=2,
            )
        return {"mode": "not_applicable", "reason": reason.strip()}
    if mode != "required":
        _refuse("stage_projection_invalid", f"Unsupported task.build.mode {mode!r}.", exit_code=2)
    extra = set(raw_build) - _BUILD_REQUIRED_OPTIONAL_KEYS
    if extra:
        _refuse("stage_projection_invalid", f"Unexpected task.build key(s): {sorted(extra)}.", exit_code=2)

    spec: dict[str, Any] = {"mode": "required"}
    cmd = raw_build.get("command")
    output_path = raw_build.get("output_path")
    if cmd is not None:
        if type(cmd) is not list or not cmd or any(type(part) is not str or not part for part in cmd):
            _refuse("stage_projection_invalid", "task.build.command must be a non-empty list of strings.", exit_code=2)
        if output_path is None:
            _refuse("stage_projection_invalid", "task.build.output_path is required when task.build.command is set.", exit_code=2)
        spec["command"] = list(cmd)
    if output_path is not None:
        spec["output_path"] = _validate_rel_path(output_path, "task.build.output_path", reject_root=True)

    scope = raw_build.get("scope", "story")
    stage = raw_build.get("stage", "pre_merge")
    ev_mode = raw_build.get("evidence_mode", "actual")
    if scope not in _BUILD_SCOPES:
        _refuse("stage_projection_invalid", f"Unsupported task.build.scope {scope!r}.", exit_code=2)
    if stage not in _BUILD_STAGES:
        _refuse("stage_projection_invalid", f"Unsupported task.build.stage {stage!r}.", exit_code=2)
    if ev_mode not in _BUILD_EVIDENCE_MODES:
        _refuse("stage_projection_invalid", f"Unsupported task.build.evidence_mode {ev_mode!r}.", exit_code=2)
    spec["scope"] = scope
    spec["stage"] = stage
    spec["evidence_mode"] = ev_mode

    for field, default in (
        ("output_kind", "archive"),
        ("builder_id", "code-sensei-local-builder"),
        ("builder_profile", "staged-candidate-build/1"),
        ("platform", f"{platform.system().lower()}-{platform.machine()}"),
        ("digest_algorithm", "sha256"),
        ("digest_scope", "artifact_bytes"),
    ):
        val = raw_build.get(field, default)
        if type(val) is not str or not val.strip():
            _refuse("stage_projection_invalid", f"task.build.{field} must be a non-empty string.", exit_code=2)
        spec[field] = val.strip()

    for list_field in ("recipe_paths", "materials_paths"):
        raw_list = raw_build.get(list_field, [])
        if type(raw_list) is not list:
            _refuse("stage_projection_invalid", f"task.build.{list_field} must be a list of relative paths.", exit_code=2)
        spec[list_field] = sorted({_validate_rel_path(p, f"task.build.{list_field}", reject_root=True) for p in raw_list})

    if raw_build.get("expected_output_sha256") is not None:
        exp_sha = raw_build["expected_output_sha256"]
        if type(exp_sha) is not str or not _HEX64.fullmatch(exp_sha):
            _refuse("stage_projection_invalid", "task.build.expected_output_sha256 must be a 64-hex SHA-256.", exit_code=2)
        spec["expected_output_sha256"] = exp_sha

    if raw_build.get("attestation") is not None:
        if type(raw_build["attestation"]) is not dict:
            _refuse("stage_projection_invalid", "task.build.attestation must be a JSON object.", exit_code=2)
        spec["attestation"] = copy.deepcopy(raw_build["attestation"])

    if raw_build.get("receipt") is not None:
        if type(raw_build["receipt"]) is not dict:
            _refuse("stage_projection_invalid", "task.build.receipt must be a JSON object.", exit_code=2)
        spec["receipt"] = copy.deepcopy(raw_build["receipt"])

    t_sec = raw_build.get("timeout_seconds", _DEFAULT_CHECK_TIMEOUT_SECONDS)
    if type(t_sec) is not int or not 1 <= t_sec <= threading.TIMEOUT_MAX:
        _refuse("stage_projection_invalid", "task.build.timeout_seconds must fit the platform timer range.", exit_code=2)
    spec["timeout_seconds"] = t_sec
    return spec


def _bounded_diagnostic_excerpt(stderr_bytes: bytes, stdout_bytes: bytes) -> str:
    """Extract a bounded, control-stripped excerpt from stderr (preferred) or stdout."""
    raw = stderr_bytes if stderr_bytes.strip() else stdout_bytes
    if not raw:
        return ""
    text = raw.decode("utf-8", errors="replace").replace("\x00", "")
    cleaned = "".join(ch if (ch >= " " or ch in "\n\t") else " " for ch in text).strip()
    if len(cleaned) > _MAX_DIAGNOSTIC_EXCERPT_CHARS:
        return cleaned[-_MAX_DIAGNOSTIC_EXCERPT_CHARS:]
    return cleaned


def _hash_declared_build_inputs(worktree: Path, rel_paths: list[str], fallback: dict[str, Any]) -> str:
    if not rel_paths:
        return _sha256_bytes(canonical_bytes(fallback))
    h = hashlib.sha256()
    total = 0
    for rel in sorted(rel_paths):
        p = _check_worktree_path_safe(worktree, rel)
        if p.is_symlink() or not p.is_file():
            _refuse("build_input_missing", f"Declared build input path {rel!r} is missing or not a regular file.", exit_code=3)
        data = p.read_bytes()
        total += len(data)
        if total > _MAX_BUILD_RECIPE_BYTES:
            _refuse("build_input_limit", "Declared build inputs exceed bounded size limit.", exit_code=3)
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(str(len(data)).encode("ascii"))
        h.update(b"\x00")
        h.update(data)
    return h.hexdigest()


def _snapshot_build_git_admin(build_dir: Path) -> dict[str, str] | None:
    """Return SHA-256 digests of .git admin files inside an isolated build clone."""
    git_dir = build_dir / ".git"
    if git_dir.is_symlink() or not git_dir.is_dir():
        return None
    snap: dict[str, str] = {}
    for name in ("HEAD", "config"):
        entry = git_dir / name
        if entry.is_symlink() or not entry.is_file():
            return None
        snap[name] = _sha256_bytes(entry.read_bytes())
    return snap


def _stream_hash_regular_file(path: Path, *, max_bytes: int) -> tuple[str | None, str | None]:
    """Stream-hash a regular non-symlink file with a hard byte limit.

    Returns ``(sha256_hex, error_code)``.
    """
    try:
        st = path.lstat()
    except OSError:
        return None, "build_output_missing"
    if not stat.S_ISREG(st.st_mode):
        return None, "build_output_missing"
    if st.st_size == 0:
        return None, "build_output_empty"
    if st.st_size > max_bytes:
        return None, "build_output_too_large"
    h = hashlib.sha256()
    total = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None, "build_output_missing"
    try:
        with os.fdopen(fd, "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None, "build_output_too_large"
                h.update(chunk)
    except OSError:
        return None, "build_output_missing"
    if total == 0:
        return None, "build_output_empty"
    return h.hexdigest(), None


def _execute_and_record_candidate_build(
    store: Any,
    *,
    worktree: Path,
    base_commit: str,
    candidate_commit: str,
    candidate_tree: str,
    diff_sha256: str,
    plan_digest: str,
    task_revision: str,
    operation_key: str,
    build_spec: dict[str, Any],
    external_receipt: dict[str, Any] | None,
    permitted_runner_outputs: list[str] | None = None,
) -> tuple[dict[str, Any] | None, str, str, str | None]:
    """Resolve, execute, verify, and record native build receipt for exact candidate.

    Returns ``(build_receipt_or_none, build_status, build_reason, expected_output_sha256)``.
    Executes build commands in an isolated disposable clone so candidate worktree
    files and ``.git`` metadata cannot be mutated, and never fabricates a receipt
    from prose or a tree hash.
    """
    supplied = external_receipt if external_receipt is not None else build_spec.get("receipt")
    expected_sha = build_spec.get("expected_output_sha256")
    if supplied is not None:
        # Validate schema shape strictly; lineage mismatches (stale commit/tree/diff/output)
        # are passed into reconcile_delivery_integrity so they emit a durable rejected receipt.
        validated = validate_build_receipt(supplied)
        return validated, "supplied", "external_build_receipt_supplied", expected_sha

    if build_spec["mode"] == "not_applicable":
        return None, "not_applicable", build_spec["reason"], None

    if "command" not in build_spec:
        return None, "missing", "missing_required_build_receipt", expected_sha

    cmd = list(build_spec["command"])
    env = minimal_environment(runtime_parent=True)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["LC_ALL"] = "C"
    resolved_bin = cmd[0] if os.path.isabs(cmd[0]) else shutil.which(cmd[0], path=env.get("PATH"))
    if not resolved_bin:
        return None, "failed", "build_executable_not_found", expected_sha

    output_rel = build_spec["output_path"]
    if not (permitted_runner_outputs and _path_in_scope(output_rel, permitted_runner_outputs)):
        return None, "failed", "build_output_not_permitted", expected_sha
    try:
        _check_worktree_path_safe(worktree, output_rel)
    except CodeSenseiError as exc:
        return None, "failed", f"build_output_unsafe:{exc.code}", expected_sha

    # Hash declared recipe/material inputs from the untouched candidate worktree.
    try:
        recipe_sha = _hash_declared_build_inputs(
            worktree,
            build_spec["recipe_paths"],
            {"command": cmd, "output_path": output_rel},
        )
        materials_sha = _hash_declared_build_inputs(
            worktree,
            build_spec["materials_paths"],
            {"candidate_tree": candidate_tree, "diff_sha256": diff_sha256},
        )
    except CodeSenseiError as exc:
        return None, "failed", f"build_input_error:{exc.code}", expected_sha

    # Isolate build execution in a fresh disposable clone so build scripts cannot
    # mutate the candidate worktree or its .git directory.
    with tempfile.TemporaryDirectory(prefix="cs-build-") as build_tmp:
        build_dir = Path(build_tmp) / "repo"
        try:
            git(worktree, "clone", "--no-hardlinks", str(worktree), str(build_dir), failure_code="git_source_mismatch")
            git(build_dir, "checkout", "--detach", candidate_commit, failure_code="git_source_mismatch")
        except (CodeSenseiError, OSError, ProcessBoundaryError) as exc:
            err_tag = exc.code if isinstance(exc, (CodeSenseiError, ProcessBoundaryError)) else type(exc).__name__
            return None, "failed", f"build_isolation_error:{err_tag}", expected_sha

        pre_git_snap = _snapshot_build_git_admin(build_dir)
        if pre_git_snap is None:
            return None, "failed", "build_mutated_candidate_source", expected_sha

        try:
            proc = run_bounded(
                [resolved_bin, *cmd[1:]],
                cwd=build_dir,
                env=env,
                timeout_seconds=build_spec["timeout_seconds"],
                max_output_bytes=_MAX_CHECK_OUTPUT_BYTES,
            )
        except (OSError, ProcessBoundaryError) as exc:
            err_tag = exc.code if isinstance(exc, ProcessBoundaryError) else type(exc).__name__
            return None, "failed", f"build_execution_error:{err_tag}", expected_sha

        if proc.timed_out or proc.cancelled or proc.output_limited or proc.exit_code != 0:
            return None, "failed", f"build_command_failed:exit={proc.exit_code}", expected_sha

        # Verify .git admin metadata, HEAD, tree, tracked diff, and untracked files.
        post_git_snap = _snapshot_build_git_admin(build_dir)
        if post_git_snap != pre_git_snap:
            return None, "failed", "build_mutated_candidate_source", expected_sha
        post_head = git(build_dir, "-c", "core.fsmonitor=false", "rev-parse", "HEAD", failure_code="git_source_mismatch")
        post_tree = git(build_dir, "-c", "core.fsmonitor=false", "rev-parse", "HEAD^{tree}", failure_code="git_source_mismatch")
        dirty_tracked = git(build_dir, "-c", "core.fsmonitor=false", "diff", "--name-only", failure_code="git_source_mismatch")
        if post_head != candidate_commit or post_tree != candidate_tree or dirty_tracked:
            return None, "failed", "build_mutated_candidate_source", expected_sha
        porcelain_raw = git(
            build_dir,
            "-c",
            "core.fsmonitor=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            binary=True,
            failure_code="git_source_mismatch",
        )
        assert isinstance(porcelain_raw, bytes)
        for entry in porcelain_raw.split(b"\0"):
            if not entry:
                continue
            status_code = entry[:2].decode("ascii", errors="replace")
            rel_entry = entry[3:].decode("utf-8", errors="replace")
            allowed_untracked = rel_entry == output_rel or (
                permitted_runner_outputs and _path_in_scope(rel_entry, permitted_runner_outputs)
            )
            if status_code != "??" or not allowed_untracked:
                return None, "failed", "build_mutated_candidate_source", expected_sha

        try:
            artifact_path = _check_worktree_path_safe(build_dir, output_rel)
        except CodeSenseiError as exc:
            return None, "failed", f"build_output_unsafe:{exc.code}", expected_sha
        output_sha256, hash_err = _stream_hash_regular_file(artifact_path, max_bytes=_MAX_BUILD_ARTIFACT_BYTES)
        if hash_err is not None or output_sha256 is None:
            return None, "failed", hash_err or "build_output_missing", expected_sha

        # Copy only the verified artifact back into the candidate worktree when allowed by scope.
        if permitted_runner_outputs and _path_in_scope(output_rel, permitted_runner_outputs):
            try:
                dest_path = _check_worktree_path_safe(worktree, output_rel)
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(artifact_path, dest_path)
            except (CodeSenseiError, OSError) as exc:
                err_tag = exc.code if isinstance(exc, CodeSenseiError) else type(exc).__name__
                return None, "failed", f"build_output_copy_error:{err_tag}", expected_sha

    request: dict[str, Any] = {
        "operation_id": f"{operation_key}:build",
        "plan_sha256": plan_digest,
        "revision": task_revision,
        "scope": build_spec["scope"],
        "stage": build_spec["stage"],
        "repository": str(worktree),
        "base_commit": base_commit,
        "commit": candidate_commit,
        "recipe_sha256": recipe_sha,
        "materials_sha256": materials_sha,
        "builder_id": build_spec["builder_id"],
        "builder_profile": build_spec["builder_profile"],
        "platform": build_spec["platform"],
        "output_kind": build_spec["output_kind"],
        "digest_algorithm": build_spec["digest_algorithm"],
        "digest_scope": build_spec["digest_scope"],
        "output_sha256": output_sha256,
        "evidence_mode": build_spec["evidence_mode"],
    }
    if "attestation" in build_spec:
        request["attestation"] = build_spec["attestation"]

    recorded = record_build_receipt(store, request)
    receipt = recorded["receipt"]
    verification = verify_build_receipt(
        receipt,
        {
            "observed_artifact_sha256": output_sha256,
            "output_kind": build_spec["output_kind"],
            "digest_algorithm": build_spec["digest_algorithm"],
            "digest_scope": build_spec["digest_scope"],
        },
        expected={
            "base_commit": base_commit,
            "commit": candidate_commit,
            "tree": candidate_tree,
            "diff_sha256": diff_sha256,
            "output_sha256": output_sha256,
        },
        attestation=build_spec.get("attestation"),
    )
    if expected_sha is not None and expected_sha != output_sha256:
        return receipt, "mismatch", "build_output_sha256_mismatch", expected_sha
    if verification["lineage_status"] == "mismatch" or verification["artifact_match"] is False:
        return receipt, "mismatch", "build_receipt_verification_mismatch", expected_sha if expected_sha is not None else output_sha256
    return receipt, "verified", "native_build_receipt_verified", output_sha256


def _python_check_entry(argv: list[str]) -> tuple[str, str] | None:
    """Identify only supported Python script/module forms; do not guess past flags."""
    if not re.fullmatch(r"(?:python|pypy)(?:[0-9]+(?:\.[0-9]+)?)?(?:\.exe)?", Path(argv[0]).name, re.IGNORECASE):
        return None
    index = 1
    while index < len(argv):
        arg = argv[index]
        if re.fullmatch(r"-[bBdEIOPqSsuv]+", arg):
            index += 1
            continue
        if arg in {"-W", "-X", "--check-hash-based-pycs"}:
            index += 2
            continue
        if arg.startswith(("-W", "-X")):
            index += 1
            continue
        if arg == "-m" and index + 1 < len(argv):
            return "module", argv[index + 1]
        if arg.startswith("-m") and len(arg) > 2:
            return "module", arg[2:]
        if arg == "--" and index + 1 < len(argv) and argv[index + 1] != "-":
            return "script", argv[index + 1]
        if not arg.startswith("-"):
            return "script", arg
        return None
    return None


def _unittest_observed_tests(stderr: bytes) -> int | None:
    matches = re.findall(rb"^Ran ([0-9]{1,8}) tests? in [0-9.]+s\r?$", stderr, re.MULTILINE)
    return int(matches[0]) if len(matches) == 1 else None


def _assertion_failure_evidence(
    chk: dict[str, Any], *, entry: tuple[str, str] | None, exit_code: Any, stdout: bytes, stderr: bytes,
) -> tuple[str | None, dict[str, Any] | str | None]:
    if exit_code != 1:
        return None, None
    if chk.get("repair_evidence") == _ASSERTION_REPORT:
        try:
            # Opt-in on the frozen check, never on the candidate or model's claim.
            report = loads_stage_wire(stdout, max_bytes=_MAX_CHECK_OUTPUT_BYTES)
            if (
                type(report) is dict
                and set(report) == {"schema", "check_id", "outcome_ids", "expected", "observed"}
                and report["schema"] == _ASSERTION_REPORT
                and report["check_id"] == chk["check_id"]
                and report["outcome_ids"] == chk["outcome_ids"]
                and bool(report["outcome_ids"])
                and stage_wire_bytes(report["expected"]) != stage_wire_bytes(report["observed"])
            ):
                return "assertion_report", report
        except CodeSenseiError:
            pass
        return None, None
    if entry == ("module", "unittest") and (_unittest_observed_tests(stderr) or 0) > 0:
        summary = re.search(rb"^FAILED \(failures=([1-9][0-9]{0,7})(?:, skipped=[0-9]{1,8})?\)\s*\Z", stderr, re.MULTILINE)
        if summary and len(re.findall(rb"^FAIL: ", stderr, re.MULTILINE)) == int(summary.group(1)):
            start = re.search(rb"^FAIL: ", stderr, re.MULTILINE)
            assert start is not None
            try:
                return "unittest_assertion_failure", stderr[start.start():].decode("utf-8")
            except UnicodeDecodeError:
                return "assertion_evidence_invalid_utf8", None
    return None, None


def _is_assertion_failure(meta: dict[str, Any]) -> bool:
    return (
        meta["classification"] == "repairable_product_failure"
        and meta.get("reason") in _ASSERTION_REPAIR_REASONS
    )


def _diagnostic_text(raw: bytes) -> str | list[str]:
    """Page already sanitized UTF-8 text without changing any diagnostic bytes."""
    if len(raw) <= MAX_DOCUMENT_BYTES:
        return raw.decode("utf-8")
    return [chunk.decode("utf-8") for chunk in projected_utf8_pages(raw, MAX_DOCUMENT_BYTES)]


def _retain_check_diagnostics(store: Any, meta: dict[str, Any], *, task_scope: str) -> None:
    """Persist only the locally sanitized evidence for admitted assertion failures."""
    for check_id, info in meta.items():
        if not _is_assertion_failure(info):
            continue
        label = f"check:{check_id}"
        if not info["mandatory"]:
            # No full assertion was admitted for this optional check.
            info["excerpt"] = ""
            continue
        sanitizer = SanitizationSession.for_check_evidence(task_scope=f"{task_scope}:{check_id}")
        data = info.pop("assertion_data")
        if type(data) is dict:
            safe = sanitizer.sanitize_structure(data, path_label=label)
            raw = stage_wire_bytes(safe)
            media_type = "application/json"
        else:
            raw = sanitizer.sanitize_text(data, path_label=label).encode("utf-8")
            safe = _diagnostic_text(raw)
            media_type = "text/plain"
        screen_sensitive(safe)
        # Only truncate the fully sanitized diagnostic. A raw suffix can
        # split an address or another private value before it is recognized.
        stderr = info.pop("assertion_stderr", None)
        preview = raw
        if stderr is not None:
            # A structured report can have a separate human-readable summary.
            safe_summary = sanitizer.sanitize_text(stderr, path_label=f"{label}.preview")
            screen_sensitive(safe_summary)
            preview = safe_summary.encode("utf-8")
        info["excerpt"] = _bounded_diagnostic_excerpt(preview, b"")
        info["diagnostic_sha256"] = store.put_blob(raw, media_type=media_type)["sha256"]
        info["diagnostic_bytes"] = len(raw)
        info["check_label_counts"] = sanitizer.check_label_counts()
        info["check_label_digest"] = _check_label_digest(check_id, info)


def _check_label_digest(check_id: str, info: dict[str, Any]) -> str:
    return digest({"check_id": check_id, "diagnostic_sha256": info["diagnostic_sha256"],
                   "excerpt": info["excerpt"], "check_label_counts": info["check_label_counts"]})


def _diagnostic_write_guard(
    check_id: str, info: dict[str, Any], data: bytes, include_preview: bool,
) -> set[str]:
    """Rebuild the write guard only from the evidence supplied for repair."""
    counts = info.get("check_label_counts")
    if "check_label_digest" in info or "check_label_counts" in info:
        if (type(counts) is not dict
                or any(type(key) is not str or type(n) is not int or n <= 0 for key, n in counts.items())
                or info.get("check_label_digest") != _check_label_digest(check_id, info)):
            _refuse("staged_checks_corrupt", "Invalid check label record.", exit_code=70)
    elif b"<<CS_" in data or "<<CS_" in info["excerpt"]:
        _refuse("staged_checks_corrupt", "Unbound check redactions cannot be replayed.", exit_code=70)

    blocked: set[str] = set()
    for text in (data.decode("utf-8"), info["excerpt"] if include_preview else ""):
        # A check can quote a literal source token. Keep it intact in the
        # assertion, but never let a copied token select a source value.
        blocked.update(match.group() for match in _PLACEHOLDER_TOKEN_RE.finditer(text))
        for match in _CHECK_PLACEHOLDER_RE.finditer(text):
            token = match.group()
            category, number = token[5:-2].rsplit("_", 1)
            # Older check blobs cannot distinguish issued labels from examples.
            if counts is None or (len(number) <= 10 and int(number) <= counts.get(category, 0)):
                blocked.add(token)
    return blocked


def _retained_evidence_verifier(
    store: Any, meta: dict[str, dict[str, Any]],
) -> Callable[[dict[str, Any]], bool]:
    """Verify that a repair failure entry matches a retained mandatory check blob."""
    def _verify(entry: dict[str, Any]) -> bool:
        if type(entry) is not dict:
            return False
        check_id = entry.get("check_id")
        sha = entry.get("diagnostic_sha256")
        info = meta.get(check_id) if type(check_id) is str else None
        if (type(info) is not dict or not _is_assertion_failure(info)
                or not info.get("mandatory")
                or info.get("diagnostic_sha256") != sha
                or type(sha) is not str or not _HEX64.fullmatch(sha)):
            return False
        data = store.get_blob(sha)
        return len(data) == info.get("diagnostic_bytes") and _sha256_bytes(data) == sha
    return _verify


def _repair_diagnostic(
    store: Any, attempt: int, failures: list[dict[str, Any]], meta: dict[str, Any],
    *, blocked_labels: set[str] | None = None,
) -> dict[str, Any]:
    items = []
    # The failures array alone must fit, even before adding the task and
    # the rest of the envelope. Account for quotes, escaping and paging.
    used = 2

    def check_size(size: int) -> None:
        if size > MAX_STAGE_WIRE_BYTES:
            raise capacity_error("stage_wire_bytes", size, MAX_STAGE_WIRE_BYTES, stage="Coder", lower_bound=True)

    for check in failures:
        info = meta[check["check_id"]]
        sha = info.get("diagnostic_sha256")
        if type(sha) is not str or not _HEX64.fullmatch(sha):
            _refuse("staged_checks_corrupt", "Mandatory repair evidence is missing.", exit_code=70)
        size = info.get("diagnostic_bytes")
        if type(size) is not int or size < 1:
            _refuse("staged_checks_corrupt", "Mandatory repair evidence has an invalid size.", exit_code=70)
        used += int(bool(items))
        check_size(used + size)
        data = store.get_blob(sha)
        if len(data) != info.get("diagnostic_bytes") or _sha256_bytes(data) != sha:
            _refuse("staged_checks_corrupt", "Mandatory repair evidence does not match its reference.", exit_code=70)
        labels = _diagnostic_write_guard(check["check_id"], info, data, len(failures) == 1)
        if blocked_labels is not None:
            blocked_labels.update(labels)
        diagnostic = loads_stage_wire(data) if info["reason"] == "assertion_report" else _diagnostic_text(data)
        if type(diagnostic) is dict and any(type(diagnostic[k]) in (dict, list) for k in ("expected", "observed")):
            # Already screened and sanitized as a whole report. Preserve JSON
            # object keys as assertion data, never as workflow fields.
            diagnostic = {
                "schema": ASSERTION_JSON_EVIDENCE_SCHEMA,
                "report_json": [p.decode("utf-8") for p in projected_utf8_pages(data, MAX_DOCUMENT_BYTES)],
            }
        item = {
            "check_id": check["check_id"], "outcome_ids": check["outcome_ids"],
            "evidence_digest": check["evidence_digest"], "diagnostic_sha256": sha,
            "diagnostic": diagnostic,
        }
        used += stage_wire_size(item)
        check_size(used)
        items.append(item)
    result = {
        "diagnostic_id": f"check-fail:{attempt}",
        "summary": f"Independent mandatory checks failed ({len(items)}). Address every attached assertion.",
        "failures": items,
    }
    # Retain the legacy single-failure preview for older consumers. The full
    # failure list and evidence references are the authoritative projection.
    if len(items) == 1:
        check_id = items[0]["check_id"]
        result.update(check_id=check_id, excerpt=meta[check_id]["excerpt"])
    return result


def _run_independent_checks_with_diagnostics(
    worktree: Path,
    checks: list[dict[str, Any]],
    *,
    phase: str,
    commit: str,
    tree: str,
    timeout_seconds: int = _DEFAULT_CHECK_TIMEOUT_SECONDS,
    diagnostic_store: Any | None = None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    env = minimal_environment(runtime_parent=True)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["LC_ALL"] = "C"
    observations: list[dict[str, Any]] = []
    check_meta: dict[str, dict[str, Any]] = {}
    for chk in checks:
        if chk["phase"] != "candidate" and phase == "candidate":
            continue
        if phase == "base" and not chk["mandatory"]:
            continue
        cmd = list(chk["command"])
        resolved_bin = cmd[0] if os.path.isabs(cmd[0]) else shutil.which(cmd[0], path=env.get("PATH"))
        argv = [resolved_bin, *cmd[1:]] if resolved_bin else cmd
        entry = _python_check_entry(argv)
        unavailable_reason = (
            "executable_not_found" if not resolved_bin
            else "python_script_not_found"
            if entry is not None and entry[0] == "script" and not (worktree / entry[1]).exists()
            else None
        )
        if unavailable_reason:
            observations.append({
                "check_id": chk["check_id"],
                "status": "not_observable",
                "observed_by": _TRUSTED_OBSERVER,
                "commit": commit,
                "tree": tree,
                "phase": phase,
                "kind": chk["kind"],
                "outcome_ids": list(chk["outcome_ids"]),
                "exit_code": None,
                "command": " ".join(cmd),
                "evidence_digest": None,
                "detail": f"check_{unavailable_reason}",
            })
            check_meta[chk["check_id"]] = {
                "mandatory": bool(chk["mandatory"]),
                "classification": "nonrepairable_infra_failure",
                "reason": unavailable_reason,
                "excerpt": "",
            }
            continue
        try:
            proc = run_bounded(
                argv,
                cwd=worktree,
                env=env,
                timeout_seconds=timeout_seconds,
                max_output_bytes=_MAX_CHECK_OUTPUT_BYTES,
            )
            exit_code = proc.exit_code
            stdout_sha = _sha256_bytes(proc.stdout)
            stderr_sha = _sha256_bytes(proc.stderr)
            failed_boundary = proc.timed_out or proc.cancelled or proc.output_limited
            no_tests = entry == ("module", "unittest") and _unittest_observed_tests(proc.stderr) == 0
            passed = (not failed_boundary) and (exit_code == 0) and not no_tests
            status = "passed" if passed else "not_observable" if no_tests else "failed"
            assertion_reason, assertion_data = (None, None) if failed_boundary else _assertion_failure_evidence(
                chk, entry=entry, exit_code=exit_code, stdout=proc.stdout, stderr=proc.stderr,
            )
            reason = (
                "passed" if passed
                else "timed_out" if proc.timed_out
                else "cancelled" if proc.cancelled
                else "output_limited" if proc.output_limited
                else "no_tests_executed" if no_tests
                else assertion_reason if assertion_reason
                else "assertion_evidence_missing" if type(exit_code) is int and 1 <= exit_code <= 125
                else "signal_or_exec_exit"
            )
            evidence_digest = _sha256_bytes(canonical_bytes({
                "check_id": chk["check_id"],
                "phase": phase,
                "commit": commit,
                "tree": tree,
                "command": cmd,
                "exit_code": exit_code,
                "timed_out": proc.timed_out,
                "cancelled": proc.cancelled,
                "output_limited": proc.output_limited,
                "stdout_sha256": stdout_sha,
                "stderr_sha256": stderr_sha,
                "classification_reason": reason,
                "repair_evidence": chk.get("repair_evidence"),
            }))
            detail = (
                f"executed=true passed={str(passed).lower()} reason={reason} "
                f"timed_out={str(proc.timed_out).lower()} "
                f"cancelled={str(proc.cancelled).lower()} "
                f"output_limited={str(proc.output_limited).lower()} "
                f"stdout_sha256={stdout_sha} stderr_sha256={stderr_sha}"
            )
            obs: dict[str, Any] = {
                "check_id": chk["check_id"],
                "status": status,
                "observed_by": _TRUSTED_OBSERVER,
                "commit": commit,
                "tree": tree,
                "phase": phase,
                "kind": chk["kind"],
                "outcome_ids": list(chk["outcome_ids"]),
                "exit_code": exit_code,
                "command": " ".join(cmd),
                "evidence_digest": evidence_digest,
                "detail": detail,
            }
            observations.append(obs)
            check_meta[chk["check_id"]] = {
                "mandatory": bool(chk["mandatory"]),
                "classification": (
                    "passed" if passed
                    else "repairable_product_failure" if assertion_data is not None
                    else "nonrepairable_infra_failure"
                ),
                "reason": reason,
                "excerpt": "",
            }
        except (OSError, ProcessBoundaryError) as exc:
            err_tag = exc.code if isinstance(exc, ProcessBoundaryError) else type(exc).__name__
            observations.append({
                "check_id": chk["check_id"],
                "status": "not_observable",
                "observed_by": _TRUSTED_OBSERVER,
                "commit": commit,
                "tree": tree,
                "phase": phase,
                "kind": chk["kind"],
                "outcome_ids": list(chk["outcome_ids"]),
                "exit_code": None,
                "command": " ".join(cmd),
                "evidence_digest": None,
                "detail": f"check_execution_error={err_tag}",
            })
            check_meta[chk["check_id"]] = {
                "mandatory": bool(chk["mandatory"]),
                "classification": "nonrepairable_infra_failure",
                "reason": "execution_error",
                "excerpt": "",
            }
        else:
            if (assertion_data is not None and chk["mandatory"] and phase == "candidate"
                    and diagnostic_store is not None):
                check_id = chk["check_id"]
                info = check_meta[check_id]
                info["assertion_data"] = assertion_data
                if type(assertion_data) is dict and proc.stderr.strip():
                    info["assertion_stderr"] = proc.stderr.decode("utf-8", "replace")
                # Drop the sanitizer and its raw-value cache at this check
                # boundary. Persistence failures must abort checkpointing;
                # capacity expansion blocks repair without losing the receipt.
                try:
                    _retain_check_diagnostics(diagnostic_store, {check_id: info}, task_scope=f"check:{commit}")
                except CodeSenseiError as exc:
                    if exc.code not in ("document_too_large", "stage_input_capacity"):
                        raise
                    info.pop("assertion_data", None)
                    info.pop("assertion_stderr", None)
                    info["classification"] = "nonrepairable_product_failure"
                    info["reason"] = "assertion_evidence_capacity"
            del proc, assertion_data
    return observations, check_meta


def _run_independent_checks(
    worktree: Path,
    checks: list[dict[str, Any]],
    *,
    phase: str,
    commit: str,
    tree: str,
    timeout_seconds: int = _DEFAULT_CHECK_TIMEOUT_SECONDS,
) -> list[dict[str, Any]]:
    observations, _ = _run_independent_checks_with_diagnostics(
        worktree,
        checks,
        phase=phase,
        commit=commit,
        tree=tree,
        timeout_seconds=timeout_seconds,
    )
    return observations


def _add_worktree(repo_path: Path, wt_path: Path, commit: str) -> None:
    if wt_path.exists():
        shutil.rmtree(wt_path)
    git(repo_path, "worktree", "add", "--detach", str(wt_path), commit, failure_code="git_operation_failed")


def _remove_worktree(repo_path: Path, wt_path: Path | None) -> None:
    if wt_path is None:
        return
    try:
        git(repo_path, "worktree", "remove", "--force", str(wt_path), failure_code="git_worktree_cleanup_failed")
    except CodeSenseiError as exc:
        _refuse(
            "git_worktree_cleanup_failed",
            f"Failed to remove isolated worktree safely; preserve state for inspection ({exc.code}).",
            exit_code=3,
            effect_outcome="unknown",
        )
    try:
        git(repo_path, "worktree", "prune", failure_code="git_worktree_cleanup_failed")
    except CodeSenseiError as exc:
        _refuse(
            "git_worktree_cleanup_failed",
            f"Failed to prune isolated worktree metadata safely; preserve state for inspection ({exc.code}).",
            exit_code=3,
            effect_outcome="unknown",
        )


def _sanitizer_meta(store: Any, session: SanitizationSession) -> dict[str, Any]:
    report = session.report()
    screen_sensitive(report)
    if privacy_enabled():
        verify_packet(report, channel="report", destination="local-review", outcome="unknown")
    report_sha = store.put_blob(canonical_bytes(report), media_type="application/json")["sha256"]
    return {
        "applied": True,
        "id": report["backend"],
        "version": report["sanitizer_version"],
        "status": report["status"],
        "redaction_count": report["redaction_count"],
        "whole_field_replacements": report["whole_field_replacements"],
        "categories_detected": list(report["categories_detected"]),
        "covered_path_count": len(report["covered_paths"]),
        "report_sha256": report_sha,
    }


def _verify_stage_receipt_sanitizer_refs(store: Any, stages: Any) -> None:
    """Verify every digest-referenced stage sanitization report blob in Store."""
    if not isinstance(stages, dict):
        return
    for stage_info in stages.values():
        if not isinstance(stage_info, dict):
            continue
        receipts: list[Any] = []
        active = stage_info.get("active_receipt")
        if isinstance(active, dict):
            receipts.append(active)
        if isinstance(stage_info.get("receipts"), list):
            receipts.extend(stage_info["receipts"])
        for receipt in receipts:
            if not isinstance(receipt, dict):
                continue
            meta = receipt.get("sanitizer")
            if not isinstance(meta, dict) or "report_sha256" not in meta:
                continue
            report_sha = meta.get("report_sha256")
            if type(report_sha) is not str or not _HEX64.fullmatch(report_sha):
                _refuse("staged_workflow_corrupt", "Stage receipt has an invalid sanitizer report_sha256.", exit_code=70)
            try:
                raw = store.get_blob(report_sha)
                doc = loads(raw)
                validate_sanitization_report(doc)
                screen_sensitive(doc)
            except (CodeSenseiError, KeyError, OSError, ValueError):
                _refuse(
                    "staged_workflow_corrupt",
                    "Referenced stage sanitization report blob is missing, altered, or invalid.",
                    exit_code=70,
                )
            if (
                meta.get("id") != doc["backend"]
                or meta.get("version") != doc["sanitizer_version"]
                or meta.get("status") != doc["status"]
                or meta.get("redaction_count") != doc["redaction_count"]
                or meta.get("whole_field_replacements") != doc["whole_field_replacements"]
                or meta.get("categories_detected") != doc["categories_detected"]
                or meta.get("covered_path_count") != len(doc["covered_paths"])
            ):
                _refuse(
                    "staged_workflow_corrupt",
                    "Stage receipt sanitizer summary disagrees with referenced report blob.",
                    exit_code=70,
                )


def _load_frozen_run_blob(store: Any, record: Any, run_id: str) -> dict[str, Any]:
    if type(record) is not dict:
        _refuse("staged_workflow_corrupt", f"Frozen index record for run {run_id!r} is malformed.", exit_code=70)
    blob_sha = record.get("run_blob_sha256")
    if type(blob_sha) is not str or not _HEX64.fullmatch(blob_sha):
        _refuse("staged_workflow_corrupt", f"Frozen run {run_id!r} has an invalid run_blob_sha256.", exit_code=70)
    try:
        raw_blob = store.get_blob(blob_sha)
    except (CodeSenseiError, KeyError, OSError, ValueError):
        _refuse("staged_workflow_corrupt", f"Frozen run {run_id!r} blob is missing or unreadable.", exit_code=70)
    try:
        frozen = loads(raw_blob)
    except (CodeSenseiError, ValueError):
        _refuse("staged_workflow_corrupt", f"Frozen run {run_id!r} blob is invalid JSON.", exit_code=70)
    if type(frozen) is not dict:
        _refuse("staged_workflow_corrupt", f"Frozen run {run_id!r} blob must be a JSON object.", exit_code=70)
    if "source_coverage" in frozen:
        coverage = frozen["source_coverage"]
        inventory = loads(store.get_blob(coverage["manifest_sha256"]))
        entries = inventory["entries"]
        if (coverage.get("complete") is not True or coverage.get("files") != len(entries)
                or coverage.get("source_bytes") != sum(row["bytes"] for row in entries)
                or coverage.get("digest") != digest(entries)):
            _refuse("staged_workflow_corrupt", "Frozen source coverage is incomplete.", exit_code=70)
        for entry in frozen["stage_completions"].values():
            fp = entry["input_fingerprint"]
            sha = entry["wire_blob_sha"]
            if _completion(fp, sha, entry["finish_reason"])["completion_digest"] != entry["completion_digest"]:
                _refuse("staged_workflow_corrupt", "Frozen completion binding is inconsistent.", exit_code=70)
            store.get_blob(sha)
    journal = store.setting(_ckpt_key(run_id)) or {}
    context_receipts.verify_frozen(store, journal, frozen)
    _verify_stage_receipt_sanitizer_refs(store, frozen.get("stage_receipts"))
    return frozen


def _stage_config_digest(normalized: dict[str, Any]) -> str:
    """Keep the v1 receipt shape without inferring qualification at admission."""
    receipt = copy.deepcopy(normalized)
    for route in (receipt.get("default_route"), *receipt["stage_overrides"].values(),
                  *receipt.get("named_routes", {}).values()):
        if route is not None:
            route.setdefault("qualified", True)
    return digest(receipt, exclude_digest=False)


def _check_replay(
    store: Any,
    *,
    run_id: str,
    operation_key: str,
    repo_label: str,
    base_commit: str,
    config_digest: str,
    task_digest: str,
    max_repairs: int,
    overlay_sha256: str | None = None,
    effective_workflow_digest: str | None = None,
    authority_digest: str | None = None,
    context_authority: dict | None = None,
) -> dict[str, Any] | None:
    # Enforce operation_key uniqueness across run_ids.
    existing_op = store.setting(_live_op_key(operation_key))
    if existing_op is not None:
        if type(existing_op) is not dict or existing_op.get("run_id") != run_id:
            _refuse(
                "stage_replay_conflict",
                f"Operation key {operation_key!r} is already bound to a different run_id.",
                exit_code=4,
            )

        context_receipts.require_authority(existing_op, context_authority)

    journal = store.setting(_ckpt_key(run_id))
    if isinstance(journal, dict):
        context_receipts.require_authority(journal, context_authority)
    if isinstance(journal, dict) and journal.get("authority_digest") != authority_digest:
        _refuse(
            "stage_replay_conflict",
            f"Run {run_id!r} checkpoint journal is bound to a different authority_digest.",
            exit_code=4,
        )

    record = store.setting(_live_run_key(run_id))
    if record is None:
        # Refuse re-running a run_id that already has partial/failed stage receipts
        # instead of silently overwriting or redoing earlier stages.
        existing_state = inspect_staged_workflow(store, run_id=run_id)
        if existing_state["valid_stages"] or existing_state["invalidated_stages"]:
            _refuse(
                "stage_replay_conflict",
                f"Run {run_id!r} already has partial or failed stage receipts; use a new run_id and operation_key.",
                exit_code=4,
            )
        return None
    if record.get("repo") != repo_label or record.get("base_commit") != base_commit:
        _refuse(
            "stage_subject_mismatch",
            f"Run {run_id!r} is already frozen for a different repository or base_commit.",
            exit_code=4,
        )
    if (
        record.get("config_digest") != config_digest
        or record.get("task_digest") != task_digest
        or record.get("max_repairs") != max_repairs
    ):
        _refuse(
            "stage_replay_conflict",
            f"Run {run_id!r} is already frozen with different config, task, or max_repairs.",
            exit_code=4,
        )
    if "overlay_sha256" in record and record.get("overlay_sha256") != overlay_sha256:
        _refuse(
            "stage_replay_conflict",
            f"Run {run_id!r} is already frozen with a different persona overlay.",
            exit_code=4,
        )
    if "effective_workflow_digest" in record and record.get("effective_workflow_digest") != effective_workflow_digest:
        _refuse(
            "stage_replay_conflict",
            f"Run {run_id!r} is already frozen with a different effective workflow digest.",
            exit_code=4,
        )
    frozen = _load_frozen_run_blob(store, record, run_id)
    frozen["replayed"] = True
    frozen["new_model_calls"] = 0
    return frozen


def _confirm_staged_report(seal, report: dict[str, Any]) -> None:
    if seal is not None:
        try:
            seal.confirm(report)
        except CodeSenseiError as exc:
            # Withholding the report does not undo the recorded provider effects.
            raise CodeSenseiError(exc.code, exc.message, exit_code=exc.exit_code, effect_outcome="known") from None


def _release_staged_replay(store: Any, run_id: str, report: dict[str, Any]) -> dict[str, Any]:
    scoped = privacy_enabled()
    if staged_run_requires_privacy(store, run_id) and not scoped:
        _refuse("outbound_privacy_recovery_required", "Protected replay requires current report authorization.",
                effect_outcome="known")
    if scoped:
        bind_privacy_task("staged-run", run_id)
        seal = verify_packet(report, channel="report", destination="local-review", outcome="known")
        _confirm_staged_report(seal, report)
    return report


def replay_staged_workflow(store: Any, *, run_id: str) -> dict[str, Any]:
    """Return a frozen staged workflow run and CandidateHandoff/v1 with zero new calls."""
    run_id = _uuid_str(run_id, "run_id")
    record = store.setting(_live_run_key(run_id))
    if record is None:
        _refuse("staged_workflow_not_found", f"No frozen staged workflow run found for {run_id!r}.", exit_code=3)
    frozen = _load_frozen_run_blob(store, record, run_id)
    handoff = frozen.get("handoff")
    if type(handoff) is not dict or "digest" not in handoff:
        _refuse("staged_workflow_corrupt", f"Frozen run {run_id!r} is missing its CandidateHandoff/v1.", exit_code=70)
    verified_handoff = inspect_candidate_handoff(store, handoff_digest=handoff["digest"])
    frozen["handoff"] = verified_handoff
    frozen["stage_receipts"] = inspect_staged_workflow(store, run_id=run_id)["stages"]
    _verify_stage_receipt_sanitizer_refs(store, frozen["stage_receipts"])
    frozen["replayed"] = True
    frozen["new_model_calls"] = 0
    return _release_staged_replay(store, run_id, frozen)


def _execute_advisory_stage(
    store: Any,
    *,
    journal: dict[str, Any],
    checkpoint_hook: Callable[[str, dict[str, Any]], None] | None,
    check_mandatory_dispatchers: Callable[[], None],
    stage_spec: dict[str, Any],
    runtime_info: dict[str, Any],
    run_id: str,
    operation_key: str,
    attempt: int,
    prepared_task: dict[str, Any],
    source_snippets: list[dict[str, Any]],
    implementation_plan: dict[str, Any] | None,
    worker_proposal: dict[str, Any] | None,
    actual_diff: str | None,
    candidate_commit: str | None,
    claimed_outcomes: list[Any] | None,
    claimed_effects: list[Any] | None,
    claimed_checks: list[Any] | None,
    repo_label: str,
    resolved_base: str,
    prep_digest: str,
    sanitizer: SanitizationSession,
    sanitization_mode: str,
    stage_executor: Callable[..., dict[str, Any]] | None,
    timeout_seconds: int,
    base_cache: dict[str, dict[str, Any]],
    base_verified_pass: bool,
    upstream_invalidated: set[str],
    cache_stages: dict[str, dict[str, Any]],
    reused_stages: list[str],
    executed_stages: list[str],
    bind_context_stage: Callable[..., dict] | None = None,
    selected_execution: SelectedExecution | None = None,
) -> tuple[dict[str, Any], int]:
    """Execute or reuse one read-only ``advisory/1`` specialist stage."""
    sid = stage_spec["id"]
    adv_route = runtime_info["resolved_route"]
    projected_reads = project_advisory_reads(
        stage_spec["reads"],
        prepared_task=prepared_task,
        source_snippets=source_snippets,
        implementation_plan=implementation_plan,
        worker_proposal=worker_proposal,
        actual_diff=actual_diff,
        candidate_commit=candidate_commit,
        claimed_outcomes=claimed_outcomes,
        claimed_effects=claimed_effects,
        claimed_checks=claimed_checks,
    )
    upstream_refs: list[dict[str, str]] = []
    pred_digests: list[str] = [prep_digest]
    if "ImplementationPlanner" in stage_spec["depends_on"] and implementation_plan is not None:
        upstream_refs.append({
            "artifact_id": implementation_plan["artifact_id"],
            "artifact_digest": implementation_plan["digest"],
            "projection_digest": digest(
                {k: v for k, v in projected_reads.items() if k.startswith("plan.")},
                exclude_digest=False,
            ),
        })
        pred_digests.append(implementation_plan["digest"])
    if "Coder" in stage_spec["depends_on"] and worker_proposal is not None:
        upstream_refs.append({
            "artifact_id": worker_proposal["artifact_id"],
            "artifact_digest": worker_proposal["digest"],
            "projection_digest": digest(
                {k: v for k, v in projected_reads.items() if k.startswith("coder.")},
                exclude_digest=False,
            ),
        })
        pred_digests.append(worker_proposal["digest"])

    advisory_input = partial(
        build_advisory_input, input_version=2,
        specialist_id=sid,
        role=stage_spec["role"],
        before=stage_spec["before"],
        deliver_to=stage_spec["deliver_to"],
        reads=stage_spec["reads"],
        prepared_task=prepared_task,
        qualified_skills=adv_route["qualified_skills"],
        upstream_artifacts=upstream_refs,
        candidate_commit=candidate_commit if "Coder" in stage_spec["depends_on"] else None,
        prompt_version=runtime_info["prompt_version"],
    )

    def advisory_builder(*, source, sanitizer, _packet_budget):
        ports = {**projected_reads, "source.snippets": source} if "source.snippets" in projected_reads else projected_reads
        return advisory_input(projected_reads=ports, sanitizer=sanitizer, _packet_budget=_packet_budget)

    adv_envelope, adv_wire_sha = _selected_stage_input(
        selected_execution, store, sid, attempt, route=adv_route, runtime=runtime_info,
        builder=advisory_builder, source_field="source", source_snippets=source_snippets,
        sanitizer=sanitizer, advisory=True,
        compact_coverage=journal.get("source_coverage_encoding") == COMPACT_SOURCE_COVERAGE,
    )
    fp = _stage_input_fingerprint(
        stage_id=sid,
        prompt_sha256=runtime_info["prompt_sha256"],
        prompt_version=runtime_info["prompt_version"],
        resolved_route=adv_route,
        qualified_skills=adv_route["qualified_skills"],
        envelope=adv_envelope,
    )
    stage_key = _advisory_stage_key(sid, attempt)
    attempt_id = f"{operation_key}:{stage_key}"
    binding = {
        "stage_id": sid,
        "attempt": attempt,
        "before": stage_spec["before"],
        "deliver_to": stage_spec["deliver_to"],
        "input_fingerprint": fp,
        "request_digest": adv_envelope["request_digest"],
        "predecessor_digests": pred_digests,
    }
    context_extra, adv_bound_wire_sha = ({}, None) if bind_context_stage is None else bind_context_stage(
        stage_key=stage_key, operation_id=attempt_id, stage=sid, attempt=attempt,
        route=adv_route, envelope=adv_envelope, fingerprint=fp,
        instruction=runtime_info["prompt_text"], output_schema=ADVISORY_OUTPUT_WIRE_SCHEMA,
    )
    prior = journal["stages"].get(stage_key)
    if prior is not None and (
        prior.get("advisory_binding") != binding
        or prior.get("native_operation_id") != attempt_id
    ):
        _refuse("staged_advisory_conflict", "Stored advisory attempt does not match its pinned inputs.", exit_code=4)

    def checkpoint(
        ack: str, execution: str, effect: str, action: str, *,
        dispatched: bool, extra: dict[str, Any] | None = None,
        new_calls: int = 0, event: str | None = None,
    ) -> None:
        _ckpt_record(
            store, journal, stage_key,
            workspace_stage_id="code:advisory",
            acknowledgment_state=ack,
            execution_state=execution,
            effect_certainty=effect,
            next_safe_action=action,
            native_operation_id=attempt_id,
            dispatched=dispatched,
            extra={"advisory_binding": binding, "input_fingerprint": fp, **context_extra, **(extra or {})},
            counter_inc={"model_calls": new_calls} if new_calls else None,
            hook=checkpoint_hook,
            hook_event=f"{event}:{sid}" if event else None,
        )

    ack = prior.get("acknowledgment_state") if prior else None
    if ack not in {None, "intent_committed", "not_sent", "receipt_staged", "acknowledged"}:
        _refuse(
            "staged_advisory_effect_unknown",
            "Original advisory effect must be reconciled before another dispatch.",
            effect_outcome="unknown",
        )

    new_calls = 0
    restored = ack in {"receipt_staged", "acknowledged"}
    requires_verified_base = "Coder" in stage_spec["depends_on"]
    can_reuse = (
        not prior
        and attempt == 0
        and sid in base_cache
        and (not requires_verified_base or base_verified_pass)
        and not any(dep in upstream_invalidated for dep in stage_spec["depends_on"])
        and base_cache[sid].get("input_fingerprint") == fp
        and base_cache[sid].get("prompt_sha256") == runtime_info["prompt_sha256"]
    )
    if restored:
        assert prior is not None
        adv_wire, adv_finish = _read_completed_wire(store, prior, fp)
        _validate_output_schema(sid, adv_wire, output_schema=ADVISORY_OUTPUT_WIRE_SCHEMA)
        adv_status = prior["advisory_status"]
        adv_calls = prior["calls"]
        obs_route = _validate_observed_route(prior["observed_route"], sid)
        usage_cost = _validate_usage_cost(prior["usage_cost"], sid)
        extra_lims = prior["advisory_limitations"]
        was_dispatched = prior["dispatched"]
        if (
            adv_status not in {"completed", "absent_optional"}
            or (adv_status == "absent_optional" and (was_dispatched or not stage_spec["optional"]))
            or type(adv_calls) is not int or adv_calls < 0
            or (adv_calls and not was_dispatched)
        ):
            _refuse("staged_workflow_corrupt", "Saved advisory outcome has inconsistent status or accounting.", exit_code=70)
    elif can_reuse:
        cached = base_cache[sid]
        adv_wire, adv_finish = _read_completed_wire(store, cached, fp, cached=True)
        _validate_output_schema(sid, adv_wire, output_schema=ADVISORY_OUTPUT_WIRE_SCHEMA)
        expected_wire_sha = cached.get("output_wire_sha256")
        if expected_wire_sha is not None and wire_digest(adv_wire) != expected_wire_sha:
            _refuse("staged_workflow_corrupt", "Cached advisory wire payload failed integrity verification.", exit_code=70)
        adv_status = cached.get("advisory_status", "completed")
        adv_calls = 0
        obs_route = cached.get("observed_route", "unknown")
        usage_cost = cached.get("usage_cost", "unknown")
        extra_lims = [f"Reused from base_run_id (fingerprint={fp[:12]})."]
        was_dispatched = False
    else:
        check_mandatory_dispatchers()
        checkpoint("intent_committed", "not_started", "not_sent", "resume",
                   dispatched=False, event="before_launch")
        checkpoint("dispatched_unacknowledged", "running", "unknown", "reconcile",
                   dispatched=True, event="after_launch_intent")
        try:
            adv_res = _invoke_stage(
                stage=sid,
                resolved_route=adv_route,
                envelope=adv_envelope,
                stage_executor=stage_executor,
                sanitizer=sanitizer,
                sanitization_mode=sanitization_mode,
                attempt_id=attempt_id,
                timeout_seconds=timeout_seconds,
                output_schema=ADVISORY_OUTPUT_WIRE_SCHEMA,
                system_instruction=runtime_info["prompt_text"],
                expected_wire_sha256=adv_wire_sha,
                bound_wire_sha256=adv_bound_wire_sha,
            )
            adv_wire = adv_res["output"]
            adv_finish = adv_res["finish_reason"]
            adv_status = "completed"
            adv_calls = new_calls = adv_res["calls"]
            obs_route = adv_res["observed_route"]
            usage_cost = adv_res["usage_cost"]
            extra_lims = []
            was_dispatched = True
        except CodeSenseiError as exc:
            proven_not_sent = _proven_stage_not_sent(
                store, journal["run_id"], attempt_id, exc, native_dispatch=stage_executor is None,
                standalone_codes=("stage_route_unavailable", "sanitization_rejected"),
            )
            if proven_not_sent and stage_spec["optional"] and exc.code == "stage_route_unavailable":
                adv_wire = {
                    "summary": f"Optional advisory specialist {sid} was absent ({exc.code}).",
                    "notes": [],
                    "risks": [],
                    "constraints": [],
                    "questions": [],
                    "limitations": [f"Optional advisory invocation failed cleanly with code={exc.code}."],
                }
                adv_status = "absent_optional"
                adv_finish = "absent_optional"
                adv_calls = 0
                obs_route = "unknown"
                usage_cost = "unknown"
                extra_lims = [f"Optional advisory specialist absent ({exc.code})."]
                was_dispatched = False
            else:
                if proven_not_sent:
                    action = "hold" if integration_enabled() or privacy_enabled() else "resume"
                    checkpoint("not_sent", "not_started", "not_sent", action, dispatched=False)
                elif exc.effect_outcome == "not_sent":
                    raise CodeSenseiError(
                        exc.code, exc.message, exit_code=exc.exit_code, effect_outcome="unknown",
                    ) from exc
                raise

    adv_doc = {
        "subject": {
            "repo": repo_label,
            "base": resolved_base,
            "head": candidate_commit if "Coder" in stage_spec["depends_on"] else None,
        },
        "specialist_id": sid,
        "kind": ADVISORY_KIND,
        "status": adv_status,
        "deliver_to": stage_spec["deliver_to"],
        "reads": list(stage_spec["reads"]),
        "summary": adv_wire["summary"],
        "notes": list(adv_wire["notes"]),
        "risks": list(adv_wire["risks"]),
        "constraints": list(adv_wire["constraints"]),
        "questions": list(adv_wire["questions"]),
        "limitations": list(adv_wire["limitations"]),
        "advisory_only": True,
        "workspace_mutated": False,
        "scope_expanded": False,
    }
    if can_reuse:
        # Retain the original cached subject when verifying its immutable digest.
        verify_doc = copy.deepcopy(adv_doc)
        if "cached_head" in cached:
            verify_doc["subject"]["head"] = cached["cached_head"]
        verify_base = {"schema": "sensei.code.advisory-output/1.0", **verify_doc}
        verify_id = f"advisory:{sid}:{digest(verify_base, exclude_digest=False)[:12]}"
        verify_digest = digest({**verify_base, "artifact_id": verify_id}, exclude_digest=True)
        if verify_digest != cached.get("output_digest"):
            _refuse("staged_workflow_corrupt", "Cached advisory artifact failed integrity verification.", exit_code=70)

    wire_blob_sha = store.put_blob(stage_wire_bytes(adv_wire), media_type="application/json")["sha256"]
    if not restored:
        checkpoint(
            "receipt_staged", "completed", "confirmed" if was_dispatched else "not_sent", "reconcile",
            dispatched=was_dispatched,
            new_calls=new_calls,
            extra={
                "wire_blob_sha": wire_blob_sha,
                **_completion(fp, wire_blob_sha, adv_finish),
                "observed_route": obs_route,
                "usage_cost": usage_cost,
                "calls": adv_calls,
                "advisory_status": adv_status,
                "advisory_limitations": extra_lims,
            },
            event="after_result_before_receipt",
        )

    rec = record_advisory_output(
        store,
        run_id=run_id,
        operation_key=attempt_id,
        specialist_id=sid,
        prepared_task=prepared_task,
        advisory=adv_doc,
        attempt_id=attempt_id,
        requested_route=adv_route["requested_route"],
        observed_route=obs_route,
        method_version=adv_route["method_version"],
        prompt_version=runtime_info["prompt_version"],
        prompt_source=runtime_info["prompt_source"],
        prompt_sha256=runtime_info["prompt_sha256"],
        qualified_skills=adv_route["qualified_skills"],
        input_digest=adv_envelope["request_digest"],
        predecessor_digests=pred_digests,
        depends_on=stage_spec["depends_on"],
        sanitizer=_sanitizer_meta(store, sanitizer),
        calls=adv_calls,
        usage_cost=usage_cost,
        limitations=extra_lims,
    )
    if ack != "acknowledged":
        checkpoint(
            "acknowledged", "completed", "confirmed" if was_dispatched else "not_sent", "replay",
            dispatched=was_dispatched, extra={"advisory_artifact_digest": rec["artifact"]["digest"]},
        )
    if restored or can_reuse:
        if sid not in reused_stages:
            reused_stages.append(sid)
    else:
        if sid not in executed_stages:
            executed_stages.append(sid)
        upstream_invalidated.add(sid)
    cache_stages[sid] = {
        "stage_id": sid,
        "kind": ADVISORY_KIND,
        "advisory_status": adv_status,
        "cached_head": adv_doc["subject"]["head"],
        **_completion(fp, wire_blob_sha, adv_finish),
        "output_digest": rec["artifact"]["digest"],
        "output_wire_sha256": wire_digest(adv_wire),
        "output_wire_blob_sha": wire_blob_sha,
        "observed_route": obs_route,
        "usage_cost": usage_cost,
        "prompt_source": runtime_info["prompt_source"],
        "prompt_sha256": runtime_info["prompt_sha256"],
        "prompt_version": runtime_info["prompt_version"],
    }
    return rec["artifact"], new_calls


def _require_fresh_guarded_stages(
    *, reusing: bool, before_dispatch: Any, exact_modify_path: Any, executable_pin: Any,
) -> None:
    if reusing and any(guard is not None for guard in (before_dispatch, exact_modify_path, executable_pin)):
        _refuse("stage_reuse_unavailable", "Guarded stages require fresh execution.")


def _invocation_limits(invocation: dict[str, int] | None, timeout: int | None) -> dict[str, int]:
    if invocation is not None and type(invocation) is not dict:
        _refuse("stage_projection_invalid", "invocation must be a budget object.", exit_code=2)
    values = dict(invocation or {})
    if timeout is not None:
        if type(timeout) is not int or timeout < 1:
            _refuse("stage_projection_invalid", "timeout_seconds must be a positive integer.", exit_code=2)
        if "timeout_seconds" in values and values["timeout_seconds"] != timeout:
            _refuse("stage_projection_invalid", "Conflicting invocation timeouts.", exit_code=2)
        values["timeout_seconds"] = timeout
    return values


def _run_staged_workflow(
    store: Any,
    *,
    repository: str | Path,
    base_commit: str,
    config: dict[str, Any],
    task: dict[str, Any],
    run_id: str,
    operation_key: str,
    max_repairs: int = 1,
    worktree_output: str | Path | None = None,
    stage_executor: Callable[..., dict[str, Any]] | None = None,
    available_routes: Any = None,
    sanitization_mode: str = "sanitize-and-continue",
    timeout_seconds: int | None = None,
    invocation: dict[str, int] | None = None,
    overlay: dict[str, Any] | str | Path | None = None,
    overlay_dir: str | Path | None = None,
    base_run_id: str | None = None,
    build_receipt: dict[str, Any] | None = None,
    authority_digest: str | None = None,
    sensei_dir: str | Path | None = None,
    workspace_run_namespace: str | None = None,
    resume_interrupted: bool = False,
    _checkpoint_hook: Callable[[str, dict[str, Any]], None] | None = None,
    _reconcile_ctx: dict[str, Any] | None = None,
    before_dispatch: Callable[[], None] | None = None,
    exact_modify_path: str | None = None,
    executable_pin: tuple[str, str] | None = None,
    _resolved_workflow: tuple[dict[str, Any], dict[str, dict[str, Any]]] | None = None,
    context_checkpoint: context_receipts.ContextCheckpoint | None = None,
    selected_context: SelectedContext | None = None,
) -> dict[str, Any]:
    """Execute the full live staged workflow with optional overlay, stage reuse, bounded repair, and #138 reconciliation."""
    run_id = _uuid_str(run_id, "run_id")
    key_check(operation_key)
    _require_fresh_guarded_stages(
        reusing=base_run_id is not None or _reconcile_ctx is not None or resume_interrupted,
        before_dispatch=before_dispatch, exact_modify_path=exact_modify_path, executable_pin=executable_pin,
    )
    selected_execution = None
    if selected_context is not None:
        if type(selected_context) is not SelectedContext or context_checkpoint is not None:
            _refuse("selected_context_invalid", "Select one explicit native context admission.")

        def admit_selected(stage_input):
            return selected_execution.admit(stage_input)

        context_checkpoint = context_receipts.ContextCheckpoint(selected_context.authority, admit_selected)
    context_authority = context_receipts.authority_document(context_checkpoint)
    if context_checkpoint is not None:
        if base_run_id is not None:
            _refuse("context_reuse_unsupported", "A context checkpoint requires its own original stage intent.")
        if resume_interrupted and _reconcile_ctx is None:
            _refuse("context_reconcile_required", "Resume frozen context through native reconciliation.")
    if base_run_id is not None:
        base_run_id = _uuid_str(base_run_id, "base_run_id")
    if privacy_enabled() and (stage_executor is not None or base_run_id is not None or executable_pin is not None
                              or _reconcile_ctx is not None or resume_interrupted
                              or (context_checkpoint is not None and selected_context is None)
                              or sensei_dir is not None or workspace_run_namespace is not None):
        refuse_opaque_outbound()
    bind_privacy_task("staged-run", run_id)
    if before_dispatch is not None:
        before_dispatch()
    if type(max_repairs) is not int or isinstance(max_repairs, bool) or max_repairs < 0:
        _refuse("stage_projection_invalid", "max_repairs must be a non-negative integer.", exit_code=2)
    if sanitization_mode not in SANITIZATION_MODES:
        _refuse("stage_projection_invalid", f"Unsupported sanitization_mode {sanitization_mode!r}.", exit_code=2)
    invocation = _invocation_limits(invocation, timeout_seconds)
    timeout_seconds = invocation.get("timeout_seconds", DEFAULT_STAGE_TIMEOUT)

    protected_run = staged_run_requires_privacy(store, run_id)
    if protected_run and store.setting(_live_run_key(run_id)) is None:
        _refuse("outbound_privacy_recovery_required", "Protected run cannot redispatch without its original privacy session.")
    if privacy_enabled() and not protected_run and (
        store.setting(_ckpt_key(run_id)) is not None or store.setting(_live_op_key(operation_key)) is not None
    ):
        _refuse("outbound_privacy_recovery_required", "An admitted run cannot change its outbound privacy mode.")

    norm_config = validate_stage_config(config)
    config_digest = _stage_config_digest(norm_config)

    # Resolve effective workflow (default or overlaid) upfront BEFORE any Git
    # worktree or model call — zero hidden fallback guaranteed.
    # A guarded architecture plan already has an explicit approved route.
    effective_wf, runtime_map = _resolved_workflow or resolve_effective_workflow_runtime(
        norm_config,
        overlay=overlay,
        overlay_dir=overlay_dir,
        available_routes=available_routes,
        repository=repository,
        routing=CodeRouteOverrides.load(environ={}) if executable_pin is not None else None,
        invocation=invocation, max_repairs=max_repairs,
    )
    if os.name != "posix" and any(s["kind"] == ADVISORY_KIND for s in effective_wf["stages"]):
        _refuse("staged_dispatch_guard_unavailable", "Advisory dispatch requires the owned process guard.")
    overlay_applied = bool(effective_wf["overlay_applied"])
    overlay_sha256 = effective_wf["overlay_sha256"]
    effective_workflow_digest = effective_wf["effective_workflow_digest"]
    stage_order = [s["id"] for s in effective_wf["stages"]]
    stage_spec_by_id = {s["id"]: s for s in effective_wf["stages"]}
    resolved_routes: dict[str, dict[str, Any]] = {
        s["id"]: runtime_map[s["id"]]["resolved_route"] for s in effective_wf["stages"]
    }

    usage_record = store.setting(ledger_key(run_id))
    if usage_record is not None and store.setting(_live_run_key(run_id)) is None:
        _refuse("provider_contract_reconcile_original", "Original integrated provider effects require native reconciliation.",
                effect_outcome="unknown")
    if integration_enabled() and (stage_executor is not None or base_run_id is not None or resume_interrupted
                                  or _reconcile_ctx is not None or executable_pin is not None):
        refuse_unintegrated_provider()
    if selected_context is not None and any(route["provider"] not in API_ROUTES for route in resolved_routes.values()):
        _refuse("selected_context_route_unsupported", "The selected route cannot enforce a complete stage-only source view.")
    if privacy_enabled() and any(route["provider"] not in API_ROUTES for route in resolved_routes.values()):
        refuse_opaque_outbound()

    repo_str = str(repository)
    task_input, contract, checks, task_digest_payload, writable_outputs, run_base_checks, build_spec = _normalize_task(
        task,
        repository=repo_str,
        run_id=run_id,
        base_commit=base_commit,
    )
    repo_label = task_input["repository"]
    if build_receipt is not None:
        task_digest_payload = {
            **task_digest_payload,
            "external_build_receipt_digest": digest(build_receipt, exclude_digest=False),
        }
    task_digest = digest(task_digest_payload, exclude_digest=False)
    check_timeout = task_digest_payload.get("check_timeout_seconds", _DEFAULT_WORKFLOW_CHECK_TIMEOUT_SECONDS)

    # Idempotent replay check BEFORE any Git subprocess, worktree, or model call.
    if _reconcile_ctx is None and not resume_interrupted:
        replayed = _check_replay(
            store,
            run_id=run_id,
            operation_key=operation_key,
            repo_label=repo_label,
            base_commit=base_commit,
            config_digest=config_digest,
            task_digest=task_digest,
            max_repairs=max_repairs,
            overlay_sha256=overlay_sha256,
            effective_workflow_digest=effective_workflow_digest,
            authority_digest=authority_digest,
            context_authority=context_authority,
        )
        if replayed is not None:
            return replayed
    else:
        existing_frozen = store.setting(_live_run_key(run_id))
        if existing_frozen is not None:
            replayed = _check_replay(
                store,
                run_id=run_id,
                operation_key=operation_key,
                repo_label=repo_label,
                base_commit=base_commit,
                config_digest=config_digest,
                task_digest=task_digest,
                max_repairs=max_repairs,
                overlay_sha256=overlay_sha256,
                effective_workflow_digest=effective_workflow_digest,
                authority_digest=authority_digest,
                context_authority=context_authority,
            )
            if replayed is not None:
                return replayed
    provider_ledger = None
    if integration_enabled():
        if store.setting(_live_op_key(operation_key)) is not None or store.setting(_ckpt_key(run_id)) is not None:
            _refuse("provider_contract_reconcile_original", "An admitted run cannot switch its provider contract.")
        resolutions = [_provider_resolution(route) for route in resolved_routes.values()]
        provider_ledger = preflight_workflow(store, run_id, resolutions)

    # A fresh live workflow checks every mandatory adapter before any stage
    # can incur a call. Receipt-only recovery needs only retained evidence.
    # Before a new call, reconciliation checks every mandatory stage that
    # can still dispatch; completed one-shot stages need their saved evidence,
    # not a new executable binding. A repairable Coder is still pending.
    dispatchers_checked = False
    finished_dispatch_stages: set[str] = set()

    def check_mandatory_dispatchers() -> None:
        nonlocal dispatchers_checked
        if dispatchers_checked or stage_executor is not None:
            return
        for spec in effective_wf["stages"]:
            if spec["mandatory"] and spec["id"] not in finished_dispatch_stages:
                provider = resolved_routes[spec["id"]]["provider"]
                _stage_dispatcher(provider)
                if provider in API_ROUTES:
                    if integration_enabled():
                        preflight_api_route(provider, check_credential=False)
                    else:
                        preflight_api_route(provider)
                if provider in CLI_PROFILES:
                    preflight_cli_route(provider)
        dispatchers_checked = True

    if _reconcile_ctx is None:
        check_mandatory_dispatchers()
    rec_ctx = _reconcile_ctx or {}

    # Validate base_run_id (if supplied) strictly against (repo_label, base_commit)
    # BEFORE any Git subprocess. Require non-empty string repo and base_commit on
    # every present record so None == None can never pass.
    base_cache: dict[str, dict[str, Any]] = {}
    base_verified_pass = False
    if base_run_id is not None:
        if staged_run_requires_privacy(store, base_run_id):
            _refuse("outbound_privacy_unsupported", "Protected runs cannot seed reusable stage caches.")
        base_journal = store.setting(_ckpt_key(base_run_id)) or {}
        if "context_authority" in base_journal:
            _refuse("context_reuse_unsupported", "A frozen context cannot seed an unrelated stage cache.")
        base_record = store.setting(_live_run_key(base_run_id))
        cache_record = store.setting(_live_cache_key(base_run_id))
        if base_record is None and cache_record is None:
            _refuse("staged_workflow_not_found", f"No frozen base run or stage cache found for base_run_id {base_run_id!r}.", exit_code=3)

        def _check_subject_fields(rec: Any, label: str) -> tuple[str, str]:
            if type(rec) is not dict:
                _refuse("staged_workflow_corrupt", f"{label} for {base_run_id!r} is malformed.", exit_code=70)
            r_repo = rec.get("repo")
            r_base = rec.get("base_commit")
            if type(r_repo) is not str or not r_repo.strip() or type(r_base) is not str or not _HEX40.fullmatch(r_base):
                _refuse("staged_workflow_corrupt", f"{label} for {base_run_id!r} has missing or invalid subject fields.", exit_code=70)
            return r_repo, r_base

        base_subject = _check_subject_fields(base_record, "Base run record") if base_record is not None else None
        cache_subject = _check_subject_fields(cache_record, "Stage cache record") if cache_record is not None else None
        if base_subject is not None and cache_subject is not None and base_subject != cache_subject:
            _refuse("staged_workflow_corrupt", f"Base run record and stage cache disagree on subject for {base_run_id!r}.", exit_code=70)
        stored_repo, stored_base = base_subject if base_subject is not None else cache_subject  # type: ignore[misc]
        if stored_repo != repo_label or stored_base != base_commit:
            _refuse(
                "stage_subject_mismatch",
                f"base_run_id {base_run_id!r} belongs to a different repository or base_commit.",
                exit_code=4,
            )
        base_cache, cache_verified = _load_stage_cache(store, base_run_id)
        base_verified_pass = bool(base_record is not None and cache_verified)

    # Re-observe Git repository cleanly.
    repo_path, resolved_base, base_tree = _reobserve_git_repo(repository, base_commit)

    # Validate any existing checkpoint journal pins BEFORE mutating _live_op_key or journal.
    existing_ckpt = store.setting(_ckpt_key(run_id))
    context_mode = "selected" if selected_context is not None else "full"
    if isinstance(existing_ckpt, dict) and _checkpoint_context_mode(existing_ckpt) != context_mode:
        _refuse("context_selection_mode_changed", "The staged run requires its original context selection mode.")
    # An admitted run keeps its original wire format. New runs opt into compact
    # coverage through selected context. Stage reuse still requires an exact fingerprint.
    compact_coverage = (
        existing_ckpt.get("source_coverage_encoding") == COMPACT_SOURCE_COVERAGE
        if isinstance(existing_ckpt, dict) else selected_context is not None
    )
    packet_budget = partial(_packet_budget, compact_coverage=compact_coverage)
    checkpoint_digest = effective_workflow_digest
    legacy_intent = _reconcile_ctx is not None and isinstance(existing_ckpt, dict) and _legacy_prelaunch(
        existing_ckpt, run_id, effective_wf, base_checks=bool(run_base_checks and checks),
    )
    if legacy_intent:
        checkpoint_digest = existing_ckpt["effective_workflow_digest"]
    if isinstance(existing_ckpt, dict) and (
        existing_ckpt.get("operation_key") != operation_key
        or existing_ckpt.get("repo") != repo_label
        or existing_ckpt.get("base_commit") != resolved_base
        or existing_ckpt.get("config_digest") != config_digest
        or existing_ckpt.get("task_digest") != task_digest
        or existing_ckpt.get("effective_workflow_digest") != checkpoint_digest
        or existing_ckpt.get("overlay_sha256") != overlay_sha256
        or existing_ckpt.get("authority_digest") != authority_digest
        or existing_ckpt.get("max_repairs") != max_repairs
    ):
        _refuse(
            "stage_replay_conflict",
            f"Existing checkpoint journal for run {run_id!r} does not match subject, config, overlay, or authority.",
            exit_code=4,
        )

    # Inventory the full selection before consuming an operation or launching
    # any stage. A capacity refusal leaves no partial stage to reconcile.
    if type(task_input.get("read_scope", [])) is not list:
        _refuse("stage_projection_invalid", "read_scope must be a list.", exit_code=2)
    reads = tuple(_validate_rel_path(p, "task.read_scope") for p in task_input.get("read_scope", []))
    specs = effective_wf["stages"]
    source_stages = {s["id"] for s in specs
                     if s["id"] in ("ImplementationPlanner", "Coder") or "source.snippets" in s.get("reads", ())}
    if any(s["route"]["budget"]["max_calls"]["effective"] == 0 for s in specs):
        _refuse("stage_call_capacity", "A selected stage has no permitted launches.", exit_code=2)
    repair_limit = min([max_repairs] + [
        s["route"]["budget"]["max_calls"]["effective"] - 1 for s in specs
        if s["id"] in ("Coder", "SelfReviewer") or s.get("before") == "SelfReviewer"
    ])
    allow_read = sorted(set(reads) | set(task_input["permitted_write_scope"]))
    checkpoint_reads = checkpoint_writes = ()
    if context_checkpoint is not None:
        checkpoint_writes = _checkpoint_scopes(task["permitted_write_scope"], "task.permitted_write_scope")
        checkpoint_reads = (
            *_checkpoint_scopes(task_input.get("read_scope", []), "task.read_scope"), *checkpoint_writes,
        )
    if selected_context is None:
        source_snippets = _read_pinned_source_snippets(
            repo_path, resolved_base, allow_read, required_reads=reads,
            max_source_bytes=min(resolved_routes[s]["budget"]["max_source_bytes"]["effective"] for s in source_stages),
        )
        # No preview may advance the session used by the actual outbound calls.
        for spec in specs:
            stage_id = spec["id"]
            budget = packet_budget(stage_id, resolved_routes[stage_id], runtime_map[stage_id], lower_bound=True)
            if stage_id in source_stages:
                preflight_source_input(
                    stage_id, source_snippets, is_advisory=spec["kind"] == ADVISORY_KIND,
                    sanitizer=SanitizationSession(task_scope=f"staged-run:{run_id}:preview:{stage_id}"),
                    budget=budget,
                )
            else:
                budget.require(stage_id, {})
    else:
        selected_execution = SelectedExecution(
            selected_context, repository=repo_path, base_commit=resolved_base, base_tree=base_tree,
            task_input=task_input, task_digest=task_digest, writable_outputs=writable_outputs,
            write_scopes=tuple(task["permitted_write_scope"]), specifications=stage_spec_by_id,
            runtime=runtime_map, packet_budget=packet_budget,
        )
        selected_execution.verify_known(existing=existing_ckpt, run_id=run_id)
        source_snippets = []
    inventory = source_inventory(source_snippets)
    source_coverage = {k: v for k, v in inventory.items() if k != "entries"}
    source_coverage["manifest_sha256"] = store.put_blob(canonical_bytes(inventory))["sha256"]

    # The run checkpoint, operation claim and mode markers share one SQLite snapshot.
    # A contender may have passed all preflight reads before the first claim committed.
    with store.transaction() as db:
        prior_op = store.setting(_live_op_key(operation_key))
        if prior_op is not None:
            context_receipts.require_authority(prior_op, context_authority)
            if prior_op.get("run_id") != run_id:
                _refuse(
                    "stage_replay_conflict",
                    f"Operation key {operation_key!r} is already bound to a different run_id.",
                    exit_code=4,
                )
        prior_ckpt = store.setting(_ckpt_key(run_id))
        required_privacy = staged_run_requires_privacy(store, run_id)
        required_provider = store.setting(ledger_key(run_id)) is not None
        protected = privacy_enabled()
        integrated = provider_ledger is not None
        if prior_op is not None or prior_ckpt is not None or required_privacy or required_provider:
            if protected != required_privacy:
                _refuse("outbound_privacy_recovery_required", "An admitted run cannot change its outbound privacy mode.")
            if integrated or required_provider:
                _refuse(
                    "provider_contract_reconcile_original", "An admitted run cannot switch its provider contract.",
                    effect_outcome="unknown" if required_provider else "not_sent",
                )
            # The checkpoint is the dispatch claim. Only native reconciliation may resume it.
            if prior_ckpt is not None and not (resume_interrupted and _reconcile_ctx is not None):
                _refuse(
                    "stage_replay_conflict",
                    "The staged run is already claimed. Use native reconciliation to continue the original run.",
                    exit_code=4,
                )

        if prior_op is None:
            db.execute(
                "INSERT INTO settings VALUES (?,?)",
                (_live_op_key(operation_key), canonical_bytes({
                    "run_id": run_id, "operation_key": operation_key,
                    **({"context_authority": context_authority} if context_authority is not None else {}),
                }).decode("utf-8")),
            )
        if protected and not required_privacy:
            db.execute("INSERT INTO settings VALUES (?,?)",
                       (staged_run_privacy_key(run_id), canonical_bytes({"mode": "required"}).decode()))
        if provider_ledger is not None:
            db.execute("INSERT INTO settings VALUES (?,?)",
                       (ledger_key(run_id), canonical_bytes(provider_ledger).decode()))

        ckpt_journal = _ckpt_init(
            db,
            existing=prior_ckpt,
            run_id=run_id,
            operation_key=operation_key,
            repo=repo_label,
            base_commit=resolved_base,
            config_digest=config_digest,
            task_digest=task_digest,
            effective_workflow_digest=checkpoint_digest,
            overlay_sha256=overlay_sha256,
            authority_digest=authority_digest,
            max_repairs=max_repairs,
            context_authority=context_authority,
            context_mode=context_mode,
            compact_coverage=compact_coverage,
        )
    if selected_execution is not None:
        selected_execution.journal = ckpt_journal
    bind_context_stage = partial(
        _bound_context_input, store, ckpt_journal, context_checkpoint, repo_path, base_tree,
        checkpoint_reads, checkpoint_writes,
    )
    if legacy_intent and ckpt_journal != existing_ckpt:
        _refuse("stage_replay_conflict", "Legacy prelaunch checkpoint changed during recovery.", exit_code=4)
    if legacy_intent:
        # Persist both workflow identities together at the next normal
        # checkpoint. An already acknowledged preparation is verified first.
        ckpt_journal.update(legacy_effective_workflow_digest=checkpoint_digest,
                            effective_workflow_digest=effective_workflow_digest, completion_bindings=1)
    prepare_already_acked = (
        (ckpt_journal.get("stages") or {}).get("prepare", {}).get("acknowledgment_state") == "acknowledged"
    )
    if not prepare_already_acked:
        _ckpt_record(
            store,
            ckpt_journal,
            "prepare",
            workspace_stage_id="code:prepare",
            acknowledgment_state="intent_committed",
            execution_state="not_started",
            effect_certainty="not_sent",
            next_safe_action="resume",
            native_operation_id=f"{operation_key}:prepare",
        )

    # Prepare/reuse durable PreparedTask/v1.
    prep_record = prepare_code_task(
        store,
        task_input=task_input,
        operation_key=f"{operation_key}:prepare",
    )
    prepared_task = prep_record["artifact"]
    prep_digest = prepared_task["digest"]
    if legacy_intent and prepare_already_acked and ckpt_journal["stages"]["prepare"]["prepared_task_digest"] != prep_digest:
        _refuse("stage_replay_conflict", "Legacy prepared task changed during recovery.", exit_code=4)
    if not prepare_already_acked:
        _ckpt_record(
            store,
            ckpt_journal,
            "prepare",
            workspace_stage_id="code:prepare",
            acknowledgment_state="acknowledged",
            execution_state="completed",
            effect_certainty="confirmed",
            next_safe_action="replay",
            native_operation_id=f"{operation_key}:prepare",
            extra={"prepared_task_digest": prep_digest},
        )

    # ONE task-scoped SanitizationSession shared across ALL outbound model calls.
    sanitizer = SanitizationSession(task_scope=f"staged-run:{run_id}")

    # Optional base-phase independent checks (e.g., RED checks for TDD).
    base_checks: list[dict[str, Any]] = []
    if run_base_checks and checks:
        with tempfile.TemporaryDirectory(prefix="cs-staged-base-") as tmp_base:
            base_wt = Path(tmp_base) / "wt"
            try:
                _add_worktree(repo_path, base_wt, resolved_base)
                base_checks = _run_independent_checks(
                    base_wt,
                    checks,
                    phase="base",
                    commit=resolved_base,
                    tree=base_tree,
                    timeout_seconds=check_timeout,
                )
            finally:
                _remove_worktree(repo_path, base_wt)

    total_calls = 0
    reused_stages: list[str] = []
    executed_stages: list[str] = []
    upstream_invalidated: set[str] = set()
    cache_stages: dict[str, dict[str, Any]] = {}
    advisory_outputs: list[dict[str, Any]] = []
    advice_by_consumer: dict[str, list[dict[str, Any]]] = {
        "ImplementationPlanner.advice": [],
        "Coder.advice": [],
        "SelfReviewer.advice": [],
    }
    has_advisory_for_consumer: dict[str, bool] = {
        "ImplementationPlanner.advice": any(
            s["kind"] == ADVISORY_KIND and s["deliver_to"] == "ImplementationPlanner.advice"
            for s in effective_wf["stages"]
        ),
        "Coder.advice": any(
            s["kind"] == ADVISORY_KIND and s["deliver_to"] == "Coder.advice"
            for s in effective_wf["stages"]
        ),
        "SelfReviewer.advice": any(
            s["kind"] == ADVISORY_KIND and s["deliver_to"] == "SelfReviewer.advice"
            for s in effective_wf["stages"]
        ),
    }

    advisories_before: dict[str, list[dict[str, Any]]] = {name: [] for name in STAGES}
    for s in effective_wf["stages"]:
        if s["kind"] == ADVISORY_KIND:
            advisories_before[s["before"]].append(s)

    # --- Advisory stages before ImplementationPlanner ---
    for adv_spec in advisories_before["ImplementationPlanner"]:
        adv_art, adv_calls = _execute_advisory_stage(
            store,
            journal=ckpt_journal,
            checkpoint_hook=_checkpoint_hook,
            check_mandatory_dispatchers=check_mandatory_dispatchers,
            stage_spec=adv_spec,
            runtime_info=runtime_map[adv_spec["id"]],
            run_id=run_id,
            operation_key=operation_key,
            attempt=0,
            prepared_task=prepared_task,
            source_snippets=source_snippets,
            implementation_plan=None,
            worker_proposal=None,
            actual_diff=None,
            candidate_commit=None,
            claimed_outcomes=None,
            claimed_effects=None,
            claimed_checks=None,
            repo_label=repo_label,
            resolved_base=resolved_base,
            prep_digest=prep_digest,
            sanitizer=sanitizer,
            sanitization_mode=sanitization_mode,
            stage_executor=stage_executor,
            timeout_seconds=timeout_seconds,
            base_cache=base_cache,
            base_verified_pass=base_verified_pass,
            upstream_invalidated=upstream_invalidated,
            cache_stages=cache_stages,
            reused_stages=reused_stages,
            executed_stages=executed_stages,
            bind_context_stage=bind_context_stage,
            selected_execution=selected_execution,
        )
        finished_dispatch_stages.add(adv_spec["id"])
        total_calls += adv_calls
        advisory_outputs = [
            item for item in advisory_outputs
            if item["specialist_id"] != adv_spec["id"]
        ]
        advisory_outputs.append(adv_art)
        advice_by_consumer[adv_spec["deliver_to"]] = [
            item for item in advice_by_consumer[adv_spec["deliver_to"]]
            if item["specialist_id"] != adv_spec["id"]
        ]
        advice_by_consumer[adv_spec["deliver_to"]].append(_advice_entry_from_artifact(adv_art))
        _save_stage_cache(store, run_id, cache_stages, repo=repo_label, base_commit=resolved_base)

    # --- Stage 1: ImplementationPlanner ---
    planner_spec = stage_spec_by_id["ImplementationPlanner"]
    planner_runtime = runtime_map["ImplementationPlanner"]
    planner_route = resolved_routes["ImplementationPlanner"]
    planner_advice = (
        advice_by_consumer["ImplementationPlanner.advice"]
        if has_advisory_for_consumer["ImplementationPlanner.advice"]
        else None
    )
    planner_input = partial(
        build_planner_input, input_version=2, prepared_task=prepared_task,
        qualified_skills=planner_route["qualified_skills"],
        prompt_version=planner_runtime["prompt_version"],
        advice=planner_advice,
    )
    planner_envelope, planner_wire_sha = _selected_stage_input(
        selected_execution, store, "ImplementationPlanner", 0, route=planner_route, runtime=planner_runtime,
        builder=planner_input, source_field="source_snippets", source_snippets=source_snippets,
        sanitizer=sanitizer, compact_coverage=compact_coverage,
    )
    planner_fp = _stage_input_fingerprint(
        stage_id="ImplementationPlanner",
        prompt_sha256=planner_runtime["prompt_sha256"],
        prompt_version=planner_runtime["prompt_version"],
        resolved_route=planner_route,
        qualified_skills=planner_route["qualified_skills"],
        envelope=planner_envelope,
    )
    planner_context, planner_bound_wire_sha = bind_context_stage(
        stage_key="plan", operation_id=f"{operation_key}:plan:0", stage="ImplementationPlanner",
        attempt=0, route=planner_route, envelope=planner_envelope, fingerprint=planner_fp,
        instruction=planner_runtime["prompt_text"],
    )
    planner_can_reuse = (
        "ImplementationPlanner" in base_cache
        and not any(dep in upstream_invalidated for dep in planner_spec["depends_on"])
        and base_cache["ImplementationPlanner"].get("input_fingerprint") == planner_fp
    )
    pre_plan = (rec_ctx.get("stages") or {}).get("plan")
    if planner_can_reuse:
        cached_plan = base_cache["ImplementationPlanner"]
        plan_wire, plan_finish = _read_completed_wire(store, cached_plan, planner_fp, cached=True)
        planner_obs = cached_plan.get("observed_route", "unknown")
        planner_cost = cached_plan.get("usage_cost", "unknown")
        planner_calls = 0
        planner_lims: list[str] = [f"Reused from base_run_id (fingerprint={planner_fp[:12]})."]
        reused_stages.append("ImplementationPlanner")
    elif isinstance(pre_plan, dict) and pre_plan.get("wire_blob_sha"):
        plan_wire, plan_finish = _read_completed_wire(store, pre_plan, planner_fp)
        planner_obs = pre_plan.get("observed_route", "unknown")
        planner_cost = pre_plan.get("usage_cost", "unknown")
        planner_calls = int(pre_plan.get("calls", 0))
        planner_lims = ["Reconciled from persisted stage checkpoint (0 new model calls)."]
        reused_stages.append("ImplementationPlanner")
    else:
        _ckpt_record(
            store,
            ckpt_journal,
            "plan",
            workspace_stage_id="code:plan",
            acknowledgment_state="intent_committed",
            execution_state="not_started",
            effect_certainty="not_sent",
            next_safe_action="resume",
            native_operation_id=f"{operation_key}:plan:0",
            dispatched=False,
            hook=_checkpoint_hook,
            hook_event="before_launch:ImplementationPlanner",
            extra=planner_context,
        )
        check_mandatory_dispatchers()
        if before_dispatch is not None:
            before_dispatch()
        _ckpt_record(
            store,
            ckpt_journal,
            "plan",
            workspace_stage_id="code:plan",
            acknowledgment_state="dispatched_unacknowledged",
            execution_state="running",
            effect_certainty="unknown",
            next_safe_action="reconcile",
            native_operation_id=f"{operation_key}:plan:0",
            dispatched=True,
            hook=_checkpoint_hook,
            extra={"input_fingerprint": planner_fp},
            hook_event="after_launch_intent:ImplementationPlanner",
        )
        planner_res = _invoke_committed_stage(store, ckpt_journal, "plan",
            executable_pin=executable_pin,
            stage="ImplementationPlanner",
            resolved_route=planner_route,
            envelope=planner_envelope,
            stage_executor=stage_executor,
            sanitizer=sanitizer,
            sanitization_mode=sanitization_mode,
            attempt_id=f"{operation_key}:plan:0",
            timeout_seconds=timeout_seconds,
            system_instruction=planner_runtime["prompt_text"],
            expected_wire_sha256=planner_wire_sha,
            bound_wire_sha256=planner_bound_wire_sha,
        )
        planner_calls = planner_res["calls"]
        total_calls += planner_calls
        plan_wire = planner_res["output"]
        plan_finish = planner_res["finish_reason"]
        planner_obs = planner_res["observed_route"]
        planner_cost = planner_res["usage_cost"]
        planner_lims = []
        executed_stages.append("ImplementationPlanner")
        upstream_invalidated.add("ImplementationPlanner")
        staged_plan_blob = store.put_blob(stage_wire_bytes(plan_wire), media_type="application/json")["sha256"]
        _ckpt_record(
            store,
            ckpt_journal,
            "plan",
            workspace_stage_id="code:plan",
            acknowledgment_state="receipt_staged",
            execution_state="completed",
            effect_certainty="confirmed",
            next_safe_action="reconcile",
            native_operation_id=f"{operation_key}:plan:0",
            dispatched=True,
            counter_inc={"model_calls": planner_calls},
            extra={**_completion(planner_fp, staged_plan_blob, plan_finish),
                   "wire_blob_sha": staged_plan_blob, "observed_route": planner_obs, "usage_cost": planner_cost, "calls": planner_calls},
            hook=_checkpoint_hook,
            hook_event="after_result_before_receipt:ImplementationPlanner",
        )

    # Enforce strict scope containment BEFORE calling Coder.
    permitted_scope = list(prepared_task["permitted_write_scope"])
    for step in plan_wire["steps"]:
        for tp in step["target_paths"]:
            rel = _validate_rel_path(tp, "ImplementationPlan.steps.target_paths", reject_root=True)
            if not _path_in_scope(rel, permitted_scope):
                _refuse("stage_scope_violation", f"Planner step {step['step_id']!r} targets path {rel!r} outside permitted_write_scope.")
    if selected_execution is not None:
        planned = set(plan_wire["scope_summary"]) | {
            path for step in plan_wire["steps"] for path in step["target_paths"]
        }
        if not planned <= set(writable_outputs):
            _refuse("stage_scope_violation", "The selected plan requests writes outside the original concrete outputs.")
    for sp in plan_wire["scope_summary"]:
        rel = _validate_rel_path(sp, "ImplementationPlan.scope_summary", reject_root=True)
        if not _path_in_scope(rel, permitted_scope):
            _refuse("stage_scope_violation", f"Planner scope_summary path {rel!r} is outside permitted_write_scope.")

    plan_doc = {
        "subject": {"repo": repo_label, "base": resolved_base, "head": None},
        "prepared_task_digest": prep_digest,
        "base_commit": resolved_base,
        "summary": plan_wire["summary"],
        "steps": plan_wire["steps"],
        "scope_summary": plan_wire["scope_summary"],
        "risks": plan_wire["risks"],
    }
    plan_record = record_implementation_plan(
        store,
        run_id=run_id,
        operation_key=f"{operation_key}:plan",
        prepared_task=prepared_task,
        plan=plan_doc,
        attempt_id=f"{operation_key}:plan:0",
        requested_route=planner_route["requested_route"],
        observed_route=planner_obs,
        method_version=planner_route["method_version"],
        prompt_version=planner_runtime["prompt_version"],
        prompt_source=planner_runtime["prompt_source"],
        prompt_sha256=planner_runtime["prompt_sha256"],
        qualified_skills=planner_route["qualified_skills"],
        input_digest=planner_envelope["request_digest"],
        sanitizer=_sanitizer_meta(store, sanitizer),
        calls=planner_calls,
        usage_cost=planner_cost,
        limitations=planner_lims,
    )
    plan_artifact = plan_record["artifact"]
    plan_digest = plan_artifact["digest"]
    selected_step_ids = [step["step_id"] for step in plan_artifact["steps"]]
    plan_wire_blob = store.put_blob(stage_wire_bytes(plan_wire), media_type="application/json")["sha256"]
    cache_stages["ImplementationPlanner"] = {
        "stage_id": "ImplementationPlanner",
        "kind": "builtin",
        **_completion(planner_fp, plan_wire_blob, plan_finish),
        "output_digest": plan_digest,
        "output_wire_blob_sha": plan_wire_blob,
        "observed_route": planner_obs,
        "usage_cost": planner_cost,
        "prompt_source": planner_runtime["prompt_source"],
        "prompt_sha256": planner_runtime["prompt_sha256"],
        "prompt_version": planner_runtime["prompt_version"],
    }
    _save_stage_cache(store, run_id, cache_stages, repo=repo_label, base_commit=resolved_base)
    _ckpt_record(
        store,
        ckpt_journal,
        "plan",
        workspace_stage_id="code:plan",
        acknowledgment_state="acknowledged",
        execution_state="completed",
        effect_certainty="confirmed",
        next_safe_action="replay",
        native_operation_id=f"{operation_key}:plan:0",
        dispatched=bool(planner_calls),
        extra={"plan_digest": plan_digest, "wire_blob_sha": plan_wire_blob,
                   **_completion(planner_fp, plan_wire_blob, plan_finish)},
    )

    finished_dispatch_stages.add("ImplementationPlanner")

    # --- Advisory stages before Coder ---
    for adv_spec in advisories_before["Coder"]:
        adv_art, adv_calls = _execute_advisory_stage(
            store,
            journal=ckpt_journal,
            checkpoint_hook=_checkpoint_hook,
            check_mandatory_dispatchers=check_mandatory_dispatchers,
            stage_spec=adv_spec,
            runtime_info=runtime_map[adv_spec["id"]],
            run_id=run_id,
            operation_key=operation_key,
            attempt=0,
            prepared_task=prepared_task,
            source_snippets=source_snippets,
            implementation_plan=plan_artifact,
            worker_proposal=None,
            actual_diff=None,
            candidate_commit=None,
            claimed_outcomes=None,
            claimed_effects=None,
            claimed_checks=None,
            repo_label=repo_label,
            resolved_base=resolved_base,
            prep_digest=prep_digest,
            sanitizer=sanitizer,
            sanitization_mode=sanitization_mode,
            stage_executor=stage_executor,
            timeout_seconds=timeout_seconds,
            base_cache=base_cache,
            base_verified_pass=base_verified_pass,
            upstream_invalidated=upstream_invalidated,
            cache_stages=cache_stages,
            reused_stages=reused_stages,
            executed_stages=executed_stages,
            bind_context_stage=bind_context_stage,
            selected_execution=selected_execution,
        )
        finished_dispatch_stages.add(adv_spec["id"])
        total_calls += adv_calls
        advisory_outputs = [
            item for item in advisory_outputs
            if item["specialist_id"] != adv_spec["id"]
        ]
        advisory_outputs.append(adv_art)
        advice_by_consumer[adv_spec["deliver_to"]] = [
            item for item in advice_by_consumer[adv_spec["deliver_to"]]
            if item["specialist_id"] != adv_spec["id"]
        ]
        advice_by_consumer[adv_spec["deliver_to"]].append(_advice_entry_from_artifact(adv_art))
        _save_stage_cache(store, run_id, cache_stages, repo=repo_label, base_commit=resolved_base)

    # --- Stage 2 & Stage 3 bounded loop ---
    coder_spec = stage_spec_by_id["Coder"]
    coder_runtime = runtime_map["Coder"]
    coder_route = resolved_routes["Coder"]
    reviewer_spec = stage_spec_by_id["SelfReviewer"]
    reviewer_runtime = runtime_map["SelfReviewer"]
    reviewer_route = resolved_routes["SelfReviewer"]
    coder_method_refs = _select_stage_method_refs(coder_route, contract["admitted_methods"])

    prior_repair_findings: dict[str, Any] | None = None
    repair_priority_paths: tuple[str, ...] = ()
    repair_decision = None
    repair_subject = None
    repair_signature = None
    targeted_diagnostic: dict[str, Any] | None = None
    blocked_check_labels: set[str] = set()
    final_wt: Path | None = None
    final_wt_parent: tempfile.TemporaryDirectory[str] | None = None
    candidate_commit = ""
    candidate_tree = ""
    actual_diff_text = ""
    diff_sha256 = ""
    candidate_checks: list[dict[str, Any]] = []
    proposal_artifact: dict[str, Any] | None = None
    self_review_artifact: dict[str, Any] | None = None
    coder_wire: dict[str, Any] = {}
    attempts_run = 0
    repairs_performed = 0
    repair_needed = False
    last_repair_trigger: str | None = None
    repair_blocked_reason: str | None = None
    total_rehydrated = 0
    completed_normally = False

    try:
        for attempt in range(repair_limit + 1):
            attempts_run = attempt + 1
            if attempt > 0:
                repairs_performed += 1

            # --- Stage 2: Coder ---
            coder_attempt_id = f"{operation_key}:coder:{attempt}"
            coder_advice = (
                advice_by_consumer["Coder.advice"]
                if has_advisory_for_consumer["Coder.advice"]
                else None
            )
            coder_input = partial(
                build_coder_input, input_version=2,
                prepared_task=prepared_task,
                implementation_plan=plan_artifact,
                selected_step_ids=selected_step_ids,
                writable_outputs=writable_outputs,
                qualified_skills=coder_route["qualified_skills"],
                attempt_id=coder_attempt_id,
                repair_findings=prior_repair_findings,
                targeted_diagnostic=targeted_diagnostic,
                _retained_check_verifier=(
                    _retained_evidence_verifier(store, candidate_check_meta)
                    if type(targeted_diagnostic) is dict and "failures" in targeted_diagnostic
                    else None
                ),
                method_refs=coder_method_refs,
                prompt_version=coder_runtime["prompt_version"],
                advice=coder_advice,
            )
            coder_envelope, coder_wire_sha = _selected_stage_input(
                selected_execution, store, "Coder", attempt, route=coder_route, runtime=coder_runtime,
                builder=coder_input, source_field="read_context", source_snippets=source_snippets,
                sanitizer=sanitizer, repair_priority_paths=repair_priority_paths,
                compact_coverage=compact_coverage,
            )
            if repair_decision is not None:
                delta = validate_repair_selection(store, selected_execution, repair_subject, attempt, repair_decision)
                selected_execution.metrics[f"attempt:{attempt}"]["repair_delta"] = delta
            coder_fp = _stage_input_fingerprint(
                stage_id="Coder",
                prompt_sha256=coder_runtime["prompt_sha256"],
                prompt_version=coder_runtime["prompt_version"],
                resolved_route=coder_route,
                qualified_skills=coder_route["qualified_skills"],
                envelope=coder_envelope,
            )
            coder_context, coder_bound_wire_sha = bind_context_stage(
                stage_key=f"attempt:{attempt}", operation_id=coder_attempt_id, stage="Coder",
                attempt=attempt, route=coder_route, envelope=coder_envelope, fingerprint=coder_fp,
                instruction=coder_runtime["prompt_text"],
            )
            coder_can_reuse = (
                attempt == 0
                and base_verified_pass
                and "Coder" in base_cache
                and not any(dep in upstream_invalidated for dep in coder_spec["depends_on"])
                and base_cache["Coder"].get("input_fingerprint") == coder_fp
                and "changes_blob_sha" in base_cache["Coder"]
            )
            pre_coder = (rec_ctx.get("stages") or {}).get(f"attempt:{attempt}")
            if coder_can_reuse:
                cached_coder = base_cache["Coder"]
                coder_wire, coder_finish = _read_completed_wire(store, cached_coder, coder_fp, cached=True)
                coder_obs = cached_coder.get("observed_route", "unknown")
                coder_cost = cached_coder.get("usage_cost", "unknown")
                coder_calls = 0
                coder_lims: list[str] = [f"Reused from base_run_id (fingerprint={coder_fp[:12]})."]
                if "Coder" not in reused_stages:
                    reused_stages.append("Coder")
            elif isinstance(pre_coder, dict) and pre_coder.get("wire_blob_sha"):
                coder_wire, coder_finish = _read_completed_wire(store, pre_coder, coder_fp)
                coder_obs = pre_coder.get("observed_route", "unknown")
                coder_cost = pre_coder.get("usage_cost", "unknown")
                coder_calls = int(pre_coder.get("calls", 0))
                coder_lims = ["Reconciled from persisted stage checkpoint (0 new model calls)."]
                if "Coder" not in reused_stages:
                    reused_stages.append("Coder")
            else:
                if selected_execution is not None and f"attempt:{attempt}" not in ckpt_journal["stages"]:
                    coder_context.update(freeze_repair_required_paths(
                        store, selected_execution, attempt, coder_context["context_binding_sha256"],
                    ))
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"attempt:{attempt}",
                    workspace_stage_id="code:attempt",
                    acknowledgment_state="intent_committed",
                    execution_state="not_started",
                    effect_certainty="not_sent",
                    next_safe_action="resume",
                    native_operation_id=coder_attempt_id,
                    dispatched=False,
                    hook=_checkpoint_hook,
                    hook_event="before_launch:Coder",
                    extra=coder_context,
                )
                check_mandatory_dispatchers()
                if before_dispatch is not None:
                    before_dispatch()
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"attempt:{attempt}",
                    workspace_stage_id="code:attempt",
                    acknowledgment_state="dispatched_unacknowledged",
                    execution_state="running",
                    effect_certainty="unknown",
                    next_safe_action="reconcile",
                    native_operation_id=coder_attempt_id,
                    dispatched=True,
                    hook=_checkpoint_hook,
                    extra={"input_fingerprint": coder_fp},
                    hook_event="after_launch_intent:Coder",
                )
                coder_res = _invoke_committed_stage(store, ckpt_journal, f"attempt:{attempt}",
                    executable_pin=executable_pin,
                    stage="Coder",
                    resolved_route=coder_route,
                    envelope=coder_envelope,
                    stage_executor=stage_executor,
                    sanitizer=sanitizer,
                    sanitization_mode=sanitization_mode,
                    attempt_id=coder_attempt_id,
                    timeout_seconds=timeout_seconds,
                    system_instruction=coder_runtime["prompt_text"],
                    expected_wire_sha256=coder_wire_sha,
                    bound_wire_sha256=coder_bound_wire_sha,
                )
                coder_calls = coder_res["calls"]
                total_calls += coder_calls
                coder_wire = coder_res["output"]
                coder_finish = coder_res["finish_reason"]
                coder_obs = coder_res["observed_route"]
                coder_cost = coder_res["usage_cost"]
                coder_lims = []
                if "Coder" not in executed_stages:
                    executed_stages.append("Coder")
                upstream_invalidated.add("Coder")
                staged_coder_blob = store.put_blob(stage_wire_bytes(coder_wire), media_type="application/json")["sha256"]
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"attempt:{attempt}",
                    workspace_stage_id="code:attempt",
                    acknowledgment_state="receipt_staged",
                    execution_state="completed",
                    effect_certainty="confirmed",
                    next_safe_action="reconcile",
                    native_operation_id=coder_attempt_id,
                    dispatched=True,
                    counter_inc={"model_calls": coder_calls},
                    extra={**_completion(coder_fp, staged_coder_blob, coder_finish),
                           "wire_blob_sha": staged_coder_blob, "observed_route": coder_obs, "usage_cost": coder_cost, "calls": coder_calls},
                    hook=_checkpoint_hook,
                    hook_event="after_result_before_receipt:Coder",
                )

            if attempt == repair_limit:
                finished_dispatch_stages.add("Coder")

            if exact_modify_path is not None:
                if "Coder" not in executed_stages or "Coder" in reused_stages:
                    _refuse("stage_reuse_unavailable", "Exact-scope modifications require a fresh Coder stage.")
                _require_exact_modification(coder_wire["changes"], exact_modify_path)
            # Clean up previous attempt's isolated worktree before creating a fresh one.
            if final_wt is not None:
                _remove_worktree(repo_path, final_wt)
                final_wt = None
            if final_wt_parent is not None:
                final_wt_parent.cleanup()
                final_wt_parent = None

            if worktree_output is not None and attempt == repair_limit:
                candidate_wt = Path(worktree_output).resolve()
            else:
                final_wt_parent = tempfile.TemporaryDirectory(prefix=f"cs-staged-cand-{attempt}-")
                candidate_wt = Path(final_wt_parent.name) / "wt"

            _add_worktree(repo_path, candidate_wt, resolved_base)
            final_wt = candidate_wt

            changed_paths, patch_refs, attempt_rehydrated = _apply_coder_changes(
                candidate_wt,
                coder_wire["changes"],
                permitted_write_scope=permitted_scope,
                writable_outputs=writable_outputs,
                sanitizer=sanitizer,
                blocked_labels=blocked_check_labels,
            )
            total_rehydrated += attempt_rehydrated
            pre_cand = (rec_ctx.get("stages") or {}).get(f"candidate-freeze:{attempt}")
            if (
                isinstance(pre_cand, dict)
                and pre_cand.get("acknowledgment_state") == "acknowledged"
                and pre_cand.get("candidate_commit")
                and git(repo_path, "cat-file", "-t", pre_cand["candidate_commit"], failure_code="git_source_mismatch") == "commit"
            ):
                candidate_commit = pre_cand["candidate_commit"]
                candidate_tree = pre_cand["candidate_tree"]
                actual_tree = git(repo_path, "rev-parse", f"{candidate_commit}^{{tree}}", failure_code="git_source_mismatch")
                if actual_tree != candidate_tree:
                    _refuse("staged_workflow_corrupt", "Checkpointed candidate_tree does not match commit tree.", exit_code=70)
                try:
                    git(repo_path, "merge-base", "--is-ancestor", resolved_base, candidate_commit, failure_code="staged_workflow_corrupt")
                except CodeSenseiError:
                    _refuse("staged_workflow_corrupt", "Checkpointed candidate commit is not reachable from base_commit.", exit_code=70)
                _remove_worktree(repo_path, candidate_wt)
                _add_worktree(repo_path, candidate_wt, candidate_commit)
                final_wt = candidate_wt
                exp_diff_sha = pre_cand.get("diff_sha256")
                if type(exp_diff_sha) is not str or not _HEX64.fullmatch(exp_diff_sha):
                    _refuse("staged_workflow_corrupt", "Checkpointed candidate entry is missing valid diff_sha256.", exit_code=70)
                check_diff = git(
                    candidate_wt,
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--binary",
                    resolved_base,
                    candidate_commit,
                    "--",
                    binary=True,
                    failure_code="git_source_mismatch",
                )
                if _sha256_bytes(check_diff) != exp_diff_sha:
                    _refuse("staged_workflow_corrupt", "Checkpointed candidate diff_sha256 does not match repository diff.", exit_code=70)
                touched_out = git(
                    candidate_wt,
                    "diff",
                    "--name-only",
                    resolved_base,
                    candidate_commit,
                    "--",
                    failure_code="git_source_mismatch",
                )
                touched_paths = sorted(ln for ln in touched_out.splitlines() if ln.strip())
                if touched_paths != sorted(changed_paths):
                    _refuse("staged_workflow_corrupt", "Checkpointed candidate touched paths do not match producer changes.", exit_code=70)
            else:
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"candidate-freeze:{attempt}",
                    workspace_stage_id="code:candidate-freeze",
                    acknowledgment_state="intent_committed",
                    execution_state="running",
                    effect_certainty="pending",
                    next_safe_action="reconcile",
                    native_operation_id=f"{operation_key}:candidate:{attempt}",
                )
                candidate_commit, candidate_tree = _commit_candidate(candidate_wt, changed_paths, attempt=attempt)
                cand_diff_bytes = git(
                    candidate_wt,
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--binary",
                    resolved_base,
                    candidate_commit,
                    "--",
                    binary=True,
                    failure_code="git_source_mismatch",
                )
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"candidate-freeze:{attempt}",
                    workspace_stage_id="code:candidate-freeze",
                    acknowledgment_state="acknowledged",
                    execution_state="completed",
                    effect_certainty="confirmed",
                    next_safe_action="replay",
                    native_operation_id=f"{operation_key}:candidate:{attempt}",
                    counter_inc={"candidate_commits": 1},
                    extra={
                        "candidate_commit": candidate_commit,
                        "candidate_tree": candidate_tree,
                        "diff_sha256": _sha256_bytes(cand_diff_bytes),
                    },
                    hook=_checkpoint_hook,
                    hook_event="after_candidate_freeze",
                )
            diff_bytes = git(
                candidate_wt,
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--binary",
                resolved_base,
                candidate_commit,
                "--",
                binary=True,
                failure_code="git_source_mismatch",
            )
            diff_sha256 = _sha256_bytes(diff_bytes)
            actual_diff_text = diff_bytes.decode("utf-8", errors="replace")

            # Run independent developer checks inside the candidate worktree (or reconcile retained verified checks).
            checks_spec_digest = digest({"checks": checks, "timeout_seconds": check_timeout}, exclude_digest=False)
            pre_checks = (rec_ctx.get("stages") or {}).get(f"checks:{attempt}")
            if (
                isinstance(pre_checks, dict)
                and pre_checks.get("acknowledgment_state") == "acknowledged"
                and pre_checks.get("candidate_commit") == candidate_commit
                and pre_checks.get("candidate_tree") == candidate_tree
                and pre_checks.get("checks_blob_sha")
            ):
                if pre_checks.get("checks_spec_digest") != checks_spec_digest:
                    _refuse("staged_checks_corrupt", "Saved candidate checks do not match current check specification.", exit_code=70)
                saved_checks_doc = loads(store.get_blob(pre_checks["checks_blob_sha"]))
                candidate_checks, candidate_check_meta = _validate_saved_checks_doc(saved_checks_doc)
            else:
                candidate_checks, candidate_check_meta = _run_independent_checks_with_diagnostics(
                    candidate_wt,
                    checks,
                    phase="candidate",
                    commit=candidate_commit,
                    tree=candidate_tree,
                    timeout_seconds=check_timeout,
                    diagnostic_store=store,
                )
                checks_blob_sha = store.put_blob(
                    canonical_bytes({
                        "candidate_checks": candidate_checks,
                        "candidate_check_meta": candidate_check_meta,
                    }),
                    media_type="application/json",
                )["sha256"]
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"checks:{attempt}",
                    workspace_stage_id="code:checks",
                    acknowledgment_state="acknowledged",
                    execution_state="completed",
                    effect_certainty="confirmed",
                    next_safe_action="replay",
                    native_operation_id=f"{operation_key}:checks:{attempt}",
                    counter_inc={"check_runs": len(candidate_checks)},
                    extra={
                        "candidate_commit": candidate_commit,
                        "candidate_tree": candidate_tree,
                        "checks_blob_sha": checks_blob_sha,
                        "checks_spec_digest": checks_spec_digest,
                    },
                    hook=_checkpoint_hook,
                    hook_event="after_checks",
                )

            # Record WorkerProposal/v1 (validates prior SelfReviewer receipt if present,
            # then atomically invalidates it upon Coder revision).
            proposal_doc = {
                "subject": {"repo": repo_label, "base": resolved_base, "head": candidate_commit},
                "plan_digest": plan_digest,
                "selected_step_ids": selected_step_ids,
                "base_commit": resolved_base,
                "changed_paths": changed_paths,
                "patch_refs": patch_refs,
                "claimed_outcomes": list(coder_wire["claimed_outcomes"]),
                "claimed_effects": list(coder_wire["claimed_effects"]),
                "claims_are_evidence": False,
                "summary": coder_wire["summary"],
            }
            preds = [prep_digest, plan_digest]
            if prior_repair_findings is not None:
                preds.append(prior_repair_findings["digest"])
            proposal_record = record_coder_proposal(
                store,
                run_id=run_id,
                operation_key=f"{operation_key}:coder:{attempt}",
                prepared_task=prepared_task,
                implementation_plan=plan_artifact,
                proposal=proposal_doc,
                attempt_id=coder_attempt_id,
                requested_route=coder_route["requested_route"],
                observed_route=coder_obs,
                method_version=coder_route["method_version"],
                prompt_version=coder_runtime["prompt_version"],
                prompt_source=coder_runtime["prompt_source"],
                prompt_sha256=coder_runtime["prompt_sha256"],
                qualified_skills=coder_route["qualified_skills"],
                input_digest=coder_envelope["request_digest"],
                predecessor_digests=preds,
                sanitizer=_sanitizer_meta(store, sanitizer),
                calls=coder_calls,
                usage_cost=coder_cost,
                limitations=coder_lims,
            )
            proposal_artifact = proposal_record["artifact"]
            coder_wire_blob = store.put_blob(stage_wire_bytes(coder_wire), media_type="application/json")["sha256"]
            coder_changes_blob = store.put_blob(stage_wire_bytes({"changes": coder_wire["changes"]}), media_type="application/json")["sha256"]
            coder_diff_blob = store.put_blob(diff_bytes, media_type="text/plain")["sha256"]
            cache_stages["Coder"] = {
                "stage_id": "Coder",
                "kind": "builtin",
                **_completion(coder_fp, coder_wire_blob, coder_finish),
                "output_digest": proposal_artifact["digest"],
                "output_wire_blob_sha": coder_wire_blob,
                "changes_blob_sha": coder_changes_blob,
                "diff_blob_sha": coder_diff_blob,
                "candidate_commit": candidate_commit,
                "candidate_tree": candidate_tree,
                "changed_paths": changed_paths,
                "observed_route": coder_obs,
                "usage_cost": coder_cost,
                "prompt_source": coder_runtime["prompt_source"],
                "prompt_sha256": coder_runtime["prompt_sha256"],
                "prompt_version": coder_runtime["prompt_version"],
            }
            _save_stage_cache(store, run_id, cache_stages, repo=repo_label, base_commit=resolved_base)
            _ckpt_record(
                store,
                ckpt_journal,
                f"attempt:{attempt}",
                workspace_stage_id="code:attempt",
                acknowledgment_state="acknowledged",
                execution_state="completed",
                effect_certainty="confirmed",
                next_safe_action="replay",
                native_operation_id=coder_attempt_id,
                dispatched=bool(coder_calls),
                extra={
                    "proposal_digest": proposal_artifact["digest"],
                    **_completion(coder_fp, coder_wire_blob, coder_finish),
                    "wire_blob_sha": coder_wire_blob,
                    "candidate_commit": candidate_commit,
                    "candidate_tree": candidate_tree,
                },
            )

            # --- Advisory stages before SelfReviewer ---
            for adv_spec in advisories_before["SelfReviewer"]:
                adv_art, adv_calls = _execute_advisory_stage(
                    store,
                    journal=ckpt_journal,
                    checkpoint_hook=_checkpoint_hook,
                    check_mandatory_dispatchers=check_mandatory_dispatchers,
                    stage_spec=adv_spec,
                    runtime_info=runtime_map[adv_spec["id"]],
                    run_id=run_id,
                    operation_key=operation_key,
                    attempt=attempt,
                    prepared_task=prepared_task,
                    source_snippets=source_snippets,
                    implementation_plan=plan_artifact,
                    worker_proposal=proposal_artifact,
                    actual_diff=actual_diff_text,
                    candidate_commit=candidate_commit,
                    claimed_outcomes=list(coder_wire["claimed_outcomes"]),
                    claimed_effects=list(coder_wire["claimed_effects"]),
                    claimed_checks=list(coder_wire["claimed_checks"]),
                    repo_label=repo_label,
                    resolved_base=resolved_base,
                    prep_digest=prep_digest,
                    sanitizer=sanitizer,
                    sanitization_mode=sanitization_mode,
                    stage_executor=stage_executor,
                    timeout_seconds=timeout_seconds,
                    base_cache=base_cache,
                    base_verified_pass=base_verified_pass,
                    upstream_invalidated=upstream_invalidated,
                    cache_stages=cache_stages,
                    reused_stages=reused_stages,
                    executed_stages=executed_stages,
                    bind_context_stage=bind_context_stage,
                    selected_execution=selected_execution,
                )
                if attempt == repair_limit:
                    finished_dispatch_stages.add(adv_spec["id"])
                total_calls += adv_calls
                advisory_outputs = [
                    item for item in advisory_outputs
                    if item["specialist_id"] != adv_spec["id"]
                ]
                advisory_outputs.append(adv_art)
                advice_by_consumer[adv_spec["deliver_to"]] = [
                    item for item in advice_by_consumer[adv_spec["deliver_to"]]
                    if item["specialist_id"] != adv_spec["id"]
                ]
                advice_by_consumer[adv_spec["deliver_to"]].append(_advice_entry_from_artifact(adv_art))
                _save_stage_cache(store, run_id, cache_stages, repo=repo_label, base_commit=resolved_base)

            # --- Stage 3: SelfReviewer (zero prior transcript) ---
            sr_attempt_id = f"{operation_key}:self-review:{attempt}"
            sr_advice = (
                advice_by_consumer["SelfReviewer.advice"]
                if has_advisory_for_consumer["SelfReviewer.advice"]
                else None
            )
            reviewer_input = partial(
                build_self_reviewer_input, input_version=2,
                prepared_task=prepared_task,
                actual_diff=actual_diff_text,
                candidate_commit=candidate_commit,
                claimed_outcomes=list(coder_wire["claimed_outcomes"]),
                claimed_effects=list(coder_wire["claimed_effects"]),
                qualified_skills=reviewer_route["qualified_skills"],
                prompt_version=reviewer_runtime["prompt_version"],
                advice=sr_advice,
            )
            sr_envelope, reviewer_wire_sha = _selected_stage_input(
                selected_execution, store, "SelfReviewer", attempt, route=reviewer_route, runtime=reviewer_runtime,
                builder=reviewer_input, source_field="read_context", source_snippets=None,
                sanitizer=sanitizer, compact_coverage=compact_coverage,
            )
            sr_fp = _stage_input_fingerprint(
                stage_id="SelfReviewer",
                prompt_sha256=reviewer_runtime["prompt_sha256"],
                prompt_version=reviewer_runtime["prompt_version"],
                resolved_route=reviewer_route,
                qualified_skills=reviewer_route["qualified_skills"],
                envelope=sr_envelope,
            )
            reviewer_context, reviewer_bound_wire_sha = bind_context_stage(
                stage_key=f"self-review:{attempt}", operation_id=sr_attempt_id, stage="SelfReviewer",
                attempt=attempt, route=reviewer_route, envelope=sr_envelope, fingerprint=sr_fp,
                instruction=reviewer_runtime["prompt_text"],
            )
            sr_can_reuse = (
                attempt == 0
                and base_verified_pass
                and "SelfReviewer" in base_cache
                and not any(dep in upstream_invalidated for dep in reviewer_spec["depends_on"])
                and base_cache["SelfReviewer"].get("input_fingerprint") == sr_fp
            )
            pre_sr = (rec_ctx.get("stages") or {}).get(f"self-review:{attempt}")
            if sr_can_reuse:
                cached_sr = base_cache["SelfReviewer"]
                sr_wire, sr_finish = _read_completed_wire(store, cached_sr, sr_fp, cached=True)
                sr_obs = cached_sr.get("observed_route", "unknown")
                sr_cost = cached_sr.get("usage_cost", "unknown")
                sr_calls = 0
                sr_lims: list[str] = [f"Reused from base_run_id (fingerprint={sr_fp[:12]})."]
                if "SelfReviewer" not in reused_stages:
                    reused_stages.append("SelfReviewer")
            elif isinstance(pre_sr, dict) and pre_sr.get("wire_blob_sha"):
                sr_wire, sr_finish = _read_completed_wire(store, pre_sr, sr_fp)
                sr_obs = pre_sr.get("observed_route", "unknown")
                sr_cost = pre_sr.get("usage_cost", "unknown")
                sr_calls = int(pre_sr.get("calls", 0))
                sr_lims = ["Reconciled from persisted stage checkpoint (0 new model calls)."]
                if "SelfReviewer" not in reused_stages:
                    reused_stages.append("SelfReviewer")
            else:
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"self-review:{attempt}",
                    workspace_stage_id="code:self-review",
                    acknowledgment_state="intent_committed",
                    execution_state="not_started",
                    effect_certainty="not_sent",
                    next_safe_action="resume",
                    native_operation_id=sr_attempt_id,
                    dispatched=False,
                    hook=_checkpoint_hook,
                    hook_event="before_launch:SelfReviewer",
                    extra=reviewer_context,
                )
                check_mandatory_dispatchers()
                if before_dispatch is not None:
                    before_dispatch()
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"self-review:{attempt}",
                    workspace_stage_id="code:self-review",
                    acknowledgment_state="dispatched_unacknowledged",
                    execution_state="running",
                    effect_certainty="unknown",
                    next_safe_action="reconcile",
                    native_operation_id=sr_attempt_id,
                    dispatched=True,
                    hook=_checkpoint_hook,
                    extra={"input_fingerprint": sr_fp},
                    hook_event="after_launch_intent:SelfReviewer",
                )
                sr_res = _invoke_committed_stage(store, ckpt_journal, f"self-review:{attempt}",
                    executable_pin=executable_pin,
                    stage="SelfReviewer",
                    resolved_route=reviewer_route,
                    envelope=sr_envelope,
                    stage_executor=stage_executor,
                    sanitizer=sanitizer,
                    sanitization_mode=sanitization_mode,
                    attempt_id=sr_attempt_id,
                    timeout_seconds=timeout_seconds,
                    system_instruction=reviewer_runtime["prompt_text"],
                    expected_wire_sha256=reviewer_wire_sha,
                    bound_wire_sha256=reviewer_bound_wire_sha,
                )
                sr_calls = sr_res["calls"]
                total_calls += sr_calls
                sr_wire = sr_res["output"]
                sr_finish = sr_res["finish_reason"]
                sr_obs = sr_res["observed_route"]
                sr_cost = sr_res["usage_cost"]
                sr_lims = []
                if "SelfReviewer" not in executed_stages:
                    executed_stages.append("SelfReviewer")
                upstream_invalidated.add("SelfReviewer")
                staged_sr_blob = store.put_blob(stage_wire_bytes(sr_wire), media_type="application/json")["sha256"]
                _ckpt_record(
                    store,
                    ckpt_journal,
                    f"self-review:{attempt}",
                    workspace_stage_id="code:self-review",
                    acknowledgment_state="receipt_staged",
                    execution_state="completed",
                    effect_certainty="confirmed",
                    next_safe_action="reconcile",
                    native_operation_id=sr_attempt_id,
                    dispatched=True,
                    counter_inc={"model_calls": sr_calls},
                    extra={**_completion(sr_fp, staged_sr_blob, sr_finish),
                           "wire_blob_sha": staged_sr_blob, "observed_route": sr_obs, "usage_cost": sr_cost, "calls": sr_calls},
                    hook=_checkpoint_hook,
                    hook_event="after_result_before_receipt:SelfReviewer",
                )

            # Validate finding paths strictly to prevent malformed repair output.
            for item in sr_wire["findings"]:
                _validate_rel_path(item["path"], "RepairFindings.findings.path", reject_root=False)

            findings_doc = {
                "subject": {"repo": repo_label, "base": resolved_base, "head": candidate_commit},
                "actual_diff_sha256": _sha256_text(actual_diff_text),
                "candidate_commit": candidate_commit,
                "findings": sr_wire["findings"],
                "clean": sr_wire["clean"],
                "summary": sr_wire["summary"],
                "self_review_only": True,
                "substitutes_for_review": False,
                "substitutes_for_qa": False,
                "delivery_authorized": False,
                "publication": None,
            }
            sr_record = record_self_review_findings(
                store,
                run_id=run_id,
                operation_key=f"{operation_key}:self-review:{attempt}",
                prepared_task=prepared_task,
                findings=findings_doc,
                attempt_id=sr_attempt_id,
                requested_route=reviewer_route["requested_route"],
                observed_route=sr_obs,
                method_version=reviewer_route["method_version"],
                prompt_version=reviewer_runtime["prompt_version"],
                prompt_source=reviewer_runtime["prompt_source"],
                prompt_sha256=reviewer_runtime["prompt_sha256"],
                qualified_skills=reviewer_route["qualified_skills"],
                input_digest=sr_envelope["request_digest"],
                predecessor_digests=[prep_digest, proposal_artifact["digest"]],
                sanitizer=_sanitizer_meta(store, sanitizer),
                calls=sr_calls,
                usage_cost=sr_cost,
                limitations=sr_lims,
            )
            self_review_artifact = sr_record["artifact"]
            sr_wire_blob = store.put_blob(stage_wire_bytes(sr_wire), media_type="application/json")["sha256"]
            cache_stages["SelfReviewer"] = {
                "stage_id": "SelfReviewer",
                "kind": "builtin",
                **_completion(sr_fp, sr_wire_blob, sr_finish),
                "output_digest": self_review_artifact["digest"],
                "output_wire_blob_sha": sr_wire_blob,
                "observed_route": sr_obs,
                "usage_cost": sr_cost,
                "prompt_source": reviewer_runtime["prompt_source"],
                "prompt_sha256": reviewer_runtime["prompt_sha256"],
                "prompt_version": reviewer_runtime["prompt_version"],
            }
            _ckpt_record(
                store,
                ckpt_journal,
                f"self-review:{attempt}",
                workspace_stage_id="code:self-review",
                acknowledgment_state="acknowledged",
                execution_state="completed",
                effect_certainty="confirmed",
                next_safe_action="replay",
                native_operation_id=sr_attempt_id,
                dispatched=bool(sr_calls),
                extra={"self_review_digest": self_review_artifact["digest"], "wire_blob_sha": sr_wire_blob,
                           **_completion(sr_fp, sr_wire_blob, sr_finish)},
            )

            sr_repair_needed = (not self_review_artifact["clean"]) or any(
                item["blocking"] for item in self_review_artifact["findings"]
            )
            nonrepairable_mandatory = [
                c
                for c in candidate_checks
                if candidate_check_meta[c["check_id"]]["mandatory"]
                and c["status"] != "passed"
                and not _is_assertion_failure(candidate_check_meta[c["check_id"]])
            ]
            repairable_mandatory_failures = [
                c
                for c in candidate_checks
                if candidate_check_meta[c["check_id"]]["mandatory"]
                and _is_assertion_failure(candidate_check_meta[c["check_id"]])
            ]

            if nonrepairable_mandatory:
                # Non-repairable infrastructure/tool/timeout/signal failures must
                # hold/incomplete immediately rather than trigger automatic edits.
                repair_needed = False
                repair_blocked_reason = "nonrepairable_check_failure"
                break

            peer_references = ()
            if selected_execution is not None:
                repair_subject = FailureSubject(run_id, repo_label, candidate_commit, candidate_tree)
                lookup = selected_context.repair_observations
                if lookup is not None:
                    try:
                        peer_references = lookup(repair_subject)
                    except (KeyError, OSError, CodeSenseiError):
                        peer_references = None
                    if (type(peer_references) is not tuple or len(peer_references) > 32
                            or any(type(reference) is not PeerReference for reference in peer_references)):
                        repair_needed = True
                        repair_blocked_reason = "repair_peer_unavailable"
                        break

            repair_triggered = sr_repair_needed or bool(repairable_mandatory_failures or peer_references)
            committed_repair = (
                selected_execution is not None
                and f"attempt:{attempt + 1}" in (rec_ctx.get("stages") or {})
            )
            if committed_repair and (not repair_triggered or attempt >= repair_limit):
                # A changed lookup cannot clear a repair already in the journal.
                repair_needed = True
                repair_blocked_reason = "repair_frozen_input_changed"
                break

            if repair_triggered:
                repair_blocked_reason = "stage_call_capacity" if attempt >= repair_limit and repair_limit < max_repairs else None
                if sr_repair_needed and repairable_mandatory_failures:
                    last_repair_trigger = "self_review_and_check_failure"
                elif repairable_mandatory_failures:
                    last_repair_trigger = "independent_check_failure"
                elif sr_repair_needed:
                    last_repair_trigger = "self_review_findings"
                else:
                    last_repair_trigger = None
                if selected_execution is not None and attempt >= repair_limit:
                    repair_blocked_reason = repair_blocked_reason or "repair_budget_exhausted"
                    if sr_repair_needed or not repairable_mandatory_failures:
                        repair_needed = True
                        break
                # If SelfReviewer is clean and no repair attempts remain, fall through
                # to deterministic #138 reconciliation so the rejected integrity receipt
                # records mandatory_check_failed / missing_required_outcome discrepancies.
                if (not sr_repair_needed) and attempt >= repair_limit:
                    repair_needed = False
                    break
                repair_needed = True
            else:
                repair_needed = False
                repair_blocked_reason = None
                break

            if attempt < repair_limit:
                prior_repair_findings = self_review_artifact
                if selected_execution is not None:
                    effect = ckpt_journal["stages"][f"self-review:{attempt}"]["effect_certainty"]
                    repair_decision = prepare_selected_repair(
                        store, selected_execution, repair_subject, attempt=attempt,
                        observations=repairable_mandatory_failures, check_meta=candidate_check_meta,
                        checks=checks, remaining=repair_limit - attempt, effect_certainty=effect,
                        previous_signature=repair_signature, peer_references=peer_references,
                    )
                    if repair_decision.status != "ready":
                        repair_needed = True
                        repair_blocked_reason = repair_decision.reason
                        break
                    if peer_references:
                        # The frozen binding pins receipt identities. Recheck
                        # that those exact receipts still verify for this candidate,
                        # including when execution stopped before the next attempt checkpoint.
                        try:
                            for reference in peer_references:
                                peer_failure(store, repair_subject, reference)
                        except CodeSenseiError as failure:
                            repair_needed = True
                            repair_blocked_reason = (
                                failure.code if failure.code.startswith("repair_") else "repair_evidence_unavailable"
                            )
                            break
                    if peer_references and not repairable_mandatory_failures:
                        last_repair_trigger = "verified_peer_failure"
                    repair_signature = repair_decision.signature
                    repair_priority_paths = repair_decision.priority_paths
                    native_diagnostic = _repair_diagnostic(
                        store, attempt, repairable_mandatory_failures, candidate_check_meta,
                        blocked_labels=blocked_check_labels,
                    ) if repairable_mandatory_failures else None
                    targeted_diagnostic = repair_diagnostic(repair_decision, native_diagnostic, candidate_check_meta)
                    continue
                if repairable_mandatory_failures:
                    targeted_diagnostic = _repair_diagnostic(
                        store, attempt, repairable_mandatory_failures, candidate_check_meta,
                        blocked_labels=blocked_check_labels,
                    )
                else:
                    first_blocking = next(
                        (f for f in self_review_artifact["findings"] if f["blocking"]),
                        self_review_artifact["findings"][0] if self_review_artifact["findings"] else None,
                    )
                    targeted_diagnostic = (
                        {
                            "diagnostic_id": f"sr:{attempt}:{first_blocking['finding_id']}",
                            "summary": first_blocking["message"],
                            "path": first_blocking["path"],
                            "line": first_blocking.get("line"),
                        }
                        if first_blocking is not None
                        else None
                    )

        assert proposal_artifact is not None and self_review_artifact is not None
        assert final_wt is not None

        # Copy winning worktree to worktree_output if requested and we broke out early.
        persisted_wt_path: str | None = None
        if worktree_output is not None:
            dest = Path(worktree_output).resolve()
            if final_wt.resolve() != dest:
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.exists():
                    _remove_worktree(repo_path, dest)
                _add_worktree(repo_path, dest, candidate_commit)
                _remove_worktree(repo_path, final_wt)
                final_wt = dest
            persisted_wt_path = str(dest)

        # If SelfReviewer still requires repair after max_repairs, refuse to claim success
        # while still persisting the stage cache so subsequent --base-run-id runs reuse
        # unaffected upstream stages.
        if repair_needed:
            _save_stage_cache(store, run_id, cache_stages, repo=repo_label, base_commit=resolved_base)
            return {
                "schema": LIVE_RUN_SCHEMA,
                "run_id": run_id,
                "operation_key": operation_key,
                "status": "held",
                "verified_pass": False,
                "replayed": False,
                "new_model_calls": total_calls,
                "total_model_calls": total_calls,
                "source_coverage": source_coverage,
                "stage_completions": _stage_completions(ckpt_journal),
                "subject": {
                    "repo": repo_label,
                    "base_commit": resolved_base,
                    "base_tree": base_tree,
                    "candidate_commit": candidate_commit,
                    "candidate_tree": candidate_tree,
                    "diff_sha256": diff_sha256,
                },
                "config_digest": config_digest,
                "task_digest": task_digest,
                "recipe": DEFAULT_RECIPE_ID,
                "overlay_applied": overlay_applied,
                "overlay_sha256": overlay_sha256,
                "effective_workflow_digest": effective_workflow_digest,
                "stage_order": stage_order,
                "advisory_outputs": advisory_outputs,
                "reuse_summary": {
                    "base_run_id": base_run_id,
                    "reused_stages": reused_stages,
                    "executed_stages": executed_stages,
                },
                "max_repairs": max_repairs,
                "attempts": attempts_run,
                "repairs_performed": repairs_performed,
                "effective_max_repairs": repair_limit,
                "repair_trigger": last_repair_trigger,
                "repair_blocked_reason": repair_blocked_reason,
                "prepared_task_digest": prep_digest,
                "plan_digest": plan_digest,
                "proposal_digest": proposal_artifact["digest"],
                "self_review_digest": self_review_artifact["digest"],
                "stage_routes": resolved_routes,
                "stage_receipts": inspect_staged_workflow(store, run_id=run_id)["stages"],
                "observed_checks": base_checks + candidate_checks,
                "base_checks": base_checks,
                "candidate_checks": candidate_checks,
                "sanitization": sanitizer.report(),
                "rehydration": {
                    "rehydrated_placeholders": total_rehydrated,
                    "unmapped_placeholders": 0,
                },
                "integrity_receipt": None,
                "handoff": None,
                "build_status": "skipped_repair_exhausted",
                "build_reason": "repair_exhausted",
                "build_receipt_digest": None,
                "build_receipt": None,
                "worktree_output": persisted_wt_path,
                "reason": "repair_exhausted",
                "invariants": {
                    "chat_history_included": False,
                    "claims_are_evidence": False,
                    "self_review_only": True,
                    "substitutes_for_review": False,
                    "substitutes_for_qa": False,
                    "independently_reviewed": False,
                    "independently_qa_verified": False,
                    "publication_authorized": False,
                    "delivery_authorized": False,
                    "publication": None,
                    "fallback_used": False,
                },
            }

        # --- Stage 4: Optional/Required Native Build Receipt + Deterministic Reconciliation (#138) ---
        git_inv = compute_git_diff_tree_inventory(final_wt, resolved_base, candidate_commit)
        resolved_build_receipt: dict[str, Any] | None = None
        build_status = "not_applicable"
        build_reason = "standalone_non_build_task"
        expected_build_sha: str | None = None
        build_required = build_spec["mode"] == "required"
        if repair_blocked_reason == "nonrepairable_check_failure":
            # Do not execute a build after a non-repairable check hold; let reconciliation hold cleanly.
            build_status = "skipped_check_hold" if build_required else "not_applicable"
            build_reason = "nonrepairable_check_failure" if build_required else build_spec.get("reason", "standalone_non_build_task")
        elif any(
            candidate_check_meta[c["check_id"]]["mandatory"]
            and c["status"] != "passed"
            for c in candidate_checks
        ):
            build_status = "skipped_check_hold" if build_required else "not_applicable"
            build_reason = "mandatory_check_failed" if build_required else build_spec.get("reason", "standalone_non_build_task")
        else:
            pre_build = (rec_ctx.get("stages") or {}).get("build-receipt")
            ext_build_digest = digest(build_receipt, exclude_digest=False) if build_receipt is not None else None
            build_spec_digest = digest(
                {"build_spec": build_spec, "permitted_runner_outputs": contract.get("permitted_runner_outputs")},
                exclude_digest=False,
            )
            saved_build: dict[str, Any] | None = None
            if (
                isinstance(pre_build, dict)
                and pre_build.get("acknowledgment_state") == "acknowledged"
                and pre_build.get("build_receipt_blob_sha")
            ):
                cand_saved = _validate_saved_build_doc(loads(store.get_blob(pre_build["build_receipt_blob_sha"])))
                if (
                    cand_saved.get("candidate_commit") != candidate_commit
                    or cand_saved.get("candidate_tree") != git_inv["candidate_tree"]
                    or cand_saved.get("diff_sha256") != git_inv["diff_sha256"]
                    or cand_saved.get("external_build_receipt_digest") != ext_build_digest
                    or cand_saved.get("build_spec_digest") != build_spec_digest
                ):
                    _refuse(
                        "staged_build_corrupt",
                        "Saved build receipt blob does not match current candidate, build spec, or build receipt input.",
                        exit_code=70,
                    )
                s_rec = cand_saved["resolved_build_receipt"]
                s_status = cand_saved["build_status"]
                s_exp_sha = cand_saved["expected_build_sha"]
                if s_status == "verified":
                    if (
                        type(s_rec) is not dict
                        or (s_rec.get("commit") is not None and s_rec.get("commit") != candidate_commit)
                        or (s_rec.get("tree") is not None and s_rec.get("tree") != git_inv["candidate_tree"])
                        or (s_rec.get("diff_sha256") is not None and s_rec.get("diff_sha256") != git_inv["diff_sha256"])
                        or (s_exp_sha is not None and s_rec.get("output_sha256") != s_exp_sha)
                    ):
                        _refuse(
                            "staged_build_corrupt",
                            "Saved verified build receipt is internally inconsistent with status or expected output SHA-256.",
                            exit_code=70,
                        )
                elif s_status == "mismatch" and s_rec is not None and type(s_rec) is not dict:
                    _refuse(
                        "staged_build_corrupt",
                        "Saved mismatch build receipt must be a JSON object or null.",
                        exit_code=70,
                    )
                saved_build = cand_saved
            if saved_build is not None:
                resolved_build_receipt = saved_build["resolved_build_receipt"]
                build_status = saved_build["build_status"]
                build_reason = saved_build["build_reason"]
                expected_build_sha = saved_build["expected_build_sha"]
            else:
                if build_required or build_receipt is not None:
                    _ckpt_record(
                        store,
                        ckpt_journal,
                        "build-receipt",
                        workspace_stage_id="code:build-receipt",
                        acknowledgment_state="intent_committed",
                        execution_state="running",
                        effect_certainty="pending",
                        next_safe_action="reconcile",
                        native_operation_id=f"{operation_key}:build",
                    )
                resolved_build_receipt, build_status, build_reason, expected_build_sha = _execute_and_record_candidate_build(
                    store,
                    worktree=final_wt,
                    base_commit=resolved_base,
                    candidate_commit=candidate_commit,
                    candidate_tree=git_inv["candidate_tree"],
                    diff_sha256=git_inv["diff_sha256"],
                    plan_digest=plan_digest,
                    task_revision=f"rev-{prepared_task['story_revision']}",
                    operation_key=operation_key,
                    build_spec=build_spec,
                    external_receipt=build_receipt,
                    permitted_runner_outputs=contract.get("permitted_runner_outputs"),
                )
                if resolved_build_receipt is not None or build_required:
                    build_blob_sha = store.put_blob(
                        canonical_bytes({
                            "candidate_commit": candidate_commit,
                            "candidate_tree": git_inv["candidate_tree"],
                            "diff_sha256": git_inv["diff_sha256"],
                            "external_build_receipt_digest": ext_build_digest,
                            "build_spec_digest": build_spec_digest,
                            "resolved_build_receipt": resolved_build_receipt,
                            "build_status": build_status,
                            "build_reason": build_reason,
                            "expected_build_sha": expected_build_sha,
                        }),
                        media_type="application/json",
                    )["sha256"]
                    _ckpt_record(
                        store,
                        ckpt_journal,
                        "build-receipt",
                        workspace_stage_id="code:build-receipt",
                        acknowledgment_state="acknowledged",
                        execution_state="completed" if resolved_build_receipt is not None else "failed",
                        effect_certainty="confirmed" if resolved_build_receipt is not None else "unknown",
                        next_safe_action="replay" if resolved_build_receipt is not None else "hold",
                        native_operation_id=(resolved_build_receipt or {}).get("receipt_id") or f"{operation_key}:build",
                        counter_inc={"builds": 1 if resolved_build_receipt is not None else 0},
                        extra={
                            "build_receipt_id": (resolved_build_receipt or {}).get("receipt_id"),
                            "build_receipt_blob_sha": build_blob_sha,
                        },
                        hook=_checkpoint_hook,
                        hook_event="after_build_before_ack",
                    )

        candidate_spec = {
            "repository_id": repo_label,
            "base_commit": resolved_base,
            "commit": candidate_commit,
            "tree": git_inv["candidate_tree"],
            "diff_sha256": git_inv["diff_sha256"],
        }
        observed_operations = [
            {
                "operation_id": "staged-commit",
                "kind": "git_commit",
                "status": "observed",
                "observed_by": _TRUSTED_OBSERVER,
                "commit": candidate_commit,
                "tree": git_inv["candidate_tree"],
                "paths": list(git_inv["touched_paths"]),
            }
        ]
        claims = {
            "claimed_changed_paths": list(proposal_artifact["changed_paths"]),
            "claimed_completed_outcomes": list(coder_wire["claimed_outcomes"]),
            "claimed_checks_passed": list(coder_wire["claimed_checks"]),
            "claimed_methods_executed": [],
            "claimed_done": not bool(coder_wire["unresolved_work"]),
            "summary_prose": coder_wire["summary"],
        }
        all_checks = base_checks + candidate_checks
        # Prevent a mismatched build verification (e.g., artifact_match=False without an
        # output_sha256 diff) from yielding verified_pass/handoff while preserving auditability
        # on the returned build_receipt field.
        reconcile_build_receipt = resolved_build_receipt
        if build_status == "mismatch" and (
            resolved_build_receipt is None
            or expected_build_sha is None
            or expected_build_sha == resolved_build_receipt.get("output_sha256")
        ):
            reconcile_build_receipt = None
        pre_handoff = (rec_ctx.get("stages") or {}).get("handoff")
        cur_br_digest = digest(reconcile_build_receipt, exclude_digest=False) if reconcile_build_receipt is not None else None
        if isinstance(pre_handoff, dict) and pre_handoff.get("integrity_receipt_blob_sha"):
            integrity_receipt = loads(store.get_blob(pre_handoff["integrity_receipt_blob_sha"]))
            if (
                type(integrity_receipt) is not dict
                or (pre_handoff.get("integrity_receipt_digest") is not None and integrity_receipt.get("digest") != pre_handoff.get("integrity_receipt_digest"))
                or (pre_handoff.get("candidate_commit") is not None and pre_handoff.get("candidate_commit") != candidate_commit)
                or (pre_handoff.get("candidate_tree") is not None and pre_handoff.get("candidate_tree") != git_inv["candidate_tree"])
                or (pre_handoff.get("diff_sha256") is not None and pre_handoff.get("diff_sha256") != git_inv["diff_sha256"])
                or (pre_handoff.get("plan_digest") is not None and pre_handoff.get("plan_digest") != plan_digest)
                or (pre_handoff.get("story_revision") is not None and pre_handoff.get("story_revision") != prepared_task["story_revision"])
                or (pre_handoff.get("build_required") is not None and pre_handoff.get("build_required") != build_required)
                or ("expected_build_sha" in pre_handoff and pre_handoff.get("expected_build_sha") != expected_build_sha)
                or ("build_receipt_digest" in pre_handoff and pre_handoff.get("build_receipt_digest") != cur_br_digest)
                or (integrity_receipt.get("candidate_lineage") or {}).get("build_receipt_digest") != cur_br_digest
            ):
                _refuse(
                    "staged_handoff_corrupt",
                    "Saved integrity receipt or handoff lineage does not match current candidate, plan, or build receipt.",
                    exit_code=70,
                )
            try:
                verify_delivery_integrity_receipt(integrity_receipt, expected_contract=contract)
            except CodeSenseiError as exc:
                _refuse("staged_handoff_corrupt", f"Saved integrity receipt failed verification: {exc.message}", exit_code=70)
            if build_status == "supplied":
                reconciled_bl = integrity_receipt["candidate_lineage"]["build_lineage"]
                build_status = "verified" if (reconciled_bl is not None and reconciled_bl["matched"]) else "mismatched"
            handoff = inspect_candidate_handoff(store, handoff_digest=pre_handoff["handoff_digest"]) if pre_handoff.get("handoff_digest") else None
            if pre_handoff.get("handoff_digest") and (
                handoff is None or handoff.get("integrity_receipt_digest") != integrity_receipt.get("digest")
            ):
                _refuse(
                    "staged_handoff_corrupt",
                    "Saved candidate handoff is missing or does not match stored integrity receipt digest.",
                    exit_code=70,
                )
        else:
            if privacy_enabled():
                verify_packet(
                    {"candidate": candidate_spec, "checks": all_checks, "claims": claims,
                     "build": reconcile_build_receipt, "contract": contract},
                    channel="report", destination="local-review", outcome="unknown",
                )
            integrity_receipt = reconcile_delivery_integrity(
                store,
                contract=contract,
                candidate=candidate_spec,
                observed_operations=observed_operations,
                observed_checks=all_checks,
                claims=claims,
                operation_key=f"{operation_key}:reconcile",
                repository=final_wt,
                build_receipt=reconcile_build_receipt,
                build_required=build_required,
                expected_build_output_sha256=expected_build_sha,
            )

            if build_status == "supplied":
                reconciled_bl = integrity_receipt["candidate_lineage"]["build_lineage"]
                build_status = "verified" if (reconciled_bl is not None and reconciled_bl["matched"]) else "mismatched"

            handoff = None
            if integrity_receipt["status"] == "verified_pass":
                handoff = build_candidate_handoff(
                    store,
                    integrity_receipt=integrity_receipt,
                    task_revision=f"rev-{prepared_task['story_revision']}",
                    plan_revision=f"plan-{plan_digest[:12]}",
                    build_receipt=reconcile_build_receipt,
                )
            int_blob_sha = store.put_blob(canonical_bytes(integrity_receipt), media_type="application/json")["sha256"]
            _ckpt_record(
                store,
                ckpt_journal,
                "handoff",
                workspace_stage_id="code:handoff",
                acknowledgment_state="receipt_staged" if handoff is not None else "acknowledged",
                execution_state="completed" if integrity_receipt["status"] == "verified_pass" else "failed",
                effect_certainty="confirmed",
                next_safe_action="reconcile" if handoff is not None else "hold",
                native_operation_id=(handoff or {}).get("digest") or f"{operation_key}:reconcile",
                counter_inc={"handoffs": 1 if handoff is not None else 0},
                extra={
                    "integrity_receipt_digest": integrity_receipt.get("digest"),
                    "integrity_receipt_blob_sha": int_blob_sha,
                    "handoff_digest": (handoff or {}).get("digest"),
                    "candidate_commit": candidate_commit,
                    "candidate_tree": git_inv["candidate_tree"],
                    "diff_sha256": git_inv["diff_sha256"],
                    "plan_digest": plan_digest,
                    "story_revision": prepared_task["story_revision"],
                    "build_required": build_required,
                    "expected_build_sha": expected_build_sha,
                    "build_receipt_digest": cur_br_digest,
                },
                hook=_checkpoint_hook,
                hook_event="after_handoff_before_status",
            )

        result: dict[str, Any] = {
            "schema": LIVE_RUN_SCHEMA,
            "run_id": run_id,
            "operation_key": operation_key,
            "status": integrity_receipt["status"],
            "verified_pass": integrity_receipt["status"] == "verified_pass",
            "replayed": False,
            "new_model_calls": total_calls,
            "total_model_calls": total_calls,
            "source_coverage": source_coverage,
            "stage_completions": _stage_completions(ckpt_journal),
            "subject": {
                "repo": repo_label,
                "base_commit": resolved_base,
                "base_tree": base_tree,
                "candidate_commit": candidate_commit,
                "candidate_tree": git_inv["candidate_tree"],
                "diff_sha256": git_inv["diff_sha256"],
            },
            "config_digest": config_digest,
            "task_digest": task_digest,
            "recipe": DEFAULT_RECIPE_ID,
            "overlay_applied": overlay_applied,
            "overlay_sha256": overlay_sha256,
            "effective_workflow_digest": effective_workflow_digest,
            "stage_order": stage_order,
            "advisory_outputs": advisory_outputs,
            "reuse_summary": {
                "base_run_id": base_run_id,
                "reused_stages": reused_stages,
                "executed_stages": executed_stages,
            },
            "max_repairs": max_repairs,
            "attempts": attempts_run,
            "repairs_performed": repairs_performed,
            "effective_max_repairs": repair_limit,
            "repair_trigger": last_repair_trigger,
            "repair_blocked_reason": repair_blocked_reason,
            "prepared_task_digest": prep_digest,
            "plan_digest": plan_digest,
            "proposal_digest": proposal_artifact["digest"],
            "self_review_digest": self_review_artifact["digest"],
            "stage_routes": resolved_routes,
            "stage_receipts": inspect_staged_workflow(store, run_id=run_id)["stages"],
            "observed_checks": all_checks,
            "base_checks": base_checks,
            "candidate_checks": candidate_checks,
            "sanitization": sanitizer.report(),
            "rehydration": {
                "rehydrated_placeholders": total_rehydrated,
                "unmapped_placeholders": 0,
            },
            "build_status": build_status,
            "build_reason": build_reason,
            "build_receipt_digest": integrity_receipt["candidate_lineage"]["build_receipt_digest"],
            "build_receipt": resolved_build_receipt,
            "integrity_receipt": integrity_receipt,
            "handoff": handoff,
            "worktree_output": persisted_wt_path,
            "invariants": {
                "chat_history_included": False,
                "claims_are_evidence": False,
                "self_review_only": True,
                "substitutes_for_review": False,
                "substitutes_for_qa": False,
                "independently_reviewed": False,
                "independently_qa_verified": False,
                "publication_authorized": False,
                "delivery_authorized": False,
                "publication": None,
                "fallback_used": False,
            },
        }
        if selected_execution is not None:
            result["context_selection"] = selected_execution.metrics
        if context_authority is not None:
            result["context_checkpoints"] = {
                "authority": context_authority, "stages": context_receipts.stage_refs(ckpt_journal),
            }
        _verify_stage_receipt_sanitizer_refs(store, result["stage_receipts"])
        screen_sensitive(result)
        report_seal = verify_packet(result, channel="report", destination="local-review", outcome="unknown")

        # RS-088B48: Remove temporary worktrees BEFORE committing the durable
        # replay index so a cleanup failure can never leave a verified_pass
        # replay record behind after raising an exception.
        if final_wt is not None and (worktree_output is None or final_wt.resolve() != Path(worktree_output).resolve()):
            _remove_worktree(repo_path, final_wt)
            final_wt = None
        if final_wt_parent is not None:
            final_wt_parent.cleanup()
            final_wt_parent = None

        # Persist stage cache unconditionally (including rejected/held runs where
        # handoff is None) so subsequent --base-run-id runs reuse unaffected upstream
        # stages without re-calling them. Only verified_pass runs with a handoff
        # mark base_verified_pass=True and enter the replayable run index.
        is_verified = handoff is not None and integrity_receipt["status"] == "verified_pass"
        _save_stage_cache(
            store,
            run_id,
            cache_stages,
            repo=repo_label,
            base_commit=resolved_base,
            base_verified_pass=is_verified,
        )
        if handoff is not None:
            blob_sha = store.put_blob(canonical_bytes(result), media_type="application/json")["sha256"]
            index_doc = {
                "run_id": run_id,
                "repo": repo_label,
                "base_commit": resolved_base,
                "config_digest": config_digest,
                "task_digest": task_digest,
                "max_repairs": max_repairs,
                "overlay_sha256": overlay_sha256,
                "effective_workflow_digest": effective_workflow_digest,
                "handoff_digest": handoff["digest"],
                "run_blob_sha256": blob_sha,
            }
            with store.transaction() as db:
                db.execute(
                    "INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
                    (_live_run_key(run_id), canonical_bytes(index_doc).decode("utf-8")),
                )
            _ckpt_record(
                store,
                ckpt_journal,
                "handoff",
                workspace_stage_id="code:handoff",
                acknowledgment_state="acknowledged",
                execution_state="completed" if is_verified else "failed",
                effect_certainty="confirmed",
                next_safe_action="replay" if is_verified else "hold",
                native_operation_id=handoff["digest"],
                extra={
                    "integrity_receipt_digest": integrity_receipt.get("digest"),
                    "handoff_digest": handoff["digest"],
                    "run_blob_sha256": blob_sha,
                },
            )

        if sensei_dir is not None and workspace_run_namespace is not None:
            from .workspace_checkpoint import export_code_run_to_workspace
            export_code_run_to_workspace(
                sensei_dir,
                run_namespace=workspace_run_namespace,
                store=store,
                rebuild_status=True,
            )

        _confirm_staged_report(report_seal, result)
        completed_normally = True
        return result
    finally:
        # Clean up ephemeral temp worktree (preserve explicit worktree_output).
        cleanup_error: CodeSenseiError | None = None
        if final_wt is not None and (worktree_output is None or final_wt.resolve() != Path(worktree_output).resolve()):
            try:
                _remove_worktree(repo_path, final_wt)
            except CodeSenseiError as exc:
                cleanup_error = exc
        if final_wt_parent is not None:
            final_wt_parent.cleanup()
        if cleanup_error is not None and completed_normally:
            raise cleanup_error


@wraps(_run_staged_workflow)
def run_staged_workflow(store: Any, *, run_id: str, operation_key: str, **kwargs: Any) -> dict[str, Any]:
    """Serialize starts with reconciliation on the original native store."""
    run_id = _uuid_str(run_id, "run_id")
    key_check(operation_key)
    # Guarded architecture calls reject incompatible reuse before touching Store.
    _require_fresh_guarded_stages(
        reusing=(kwargs.get("base_run_id") is not None or kwargs.get("_reconcile_ctx") is not None
                 or bool(kwargs.get("resume_interrupted"))),
        before_dispatch=kwargs.get("before_dispatch"),
        exact_modify_path=kwargs.get("exact_modify_path"),
        executable_pin=kwargs.get("executable_pin"),
    )
    if os.name == "posix":
        with store.guard(run_id, "dispatch"):
            result = _run_staged_workflow(store, run_id=run_id, operation_key=operation_key, **kwargs)
    else:
        result = _run_staged_workflow(store, run_id=run_id, operation_key=operation_key, **kwargs)
    if result.get("replayed"):
        return _release_staged_replay(store, run_id, result)
    return result


def _reconcile_staged_workflow(
    store: Any,
    *,
    run_id: str,
    repository: str | Path,
    base_commit: str,
    config: dict[str, Any],
    task: dict[str, Any],
    operation_key: str,
    max_repairs: int = 1,
    worktree_output: str | Path | None = None,
    stage_executor: Callable[..., dict[str, Any]] | None = None,
    original_status_probe: Callable[[str, dict[str, Any]], dict[str, Any] | None] | None = None,
    available_routes: Any = None,
    sanitization_mode: str = "sanitize-and-continue",
    timeout_seconds: int | None = None,
    invocation: dict[str, int] | None = None,
    overlay: dict[str, Any] | str | Path | None = None,
    overlay_dir: str | Path | None = None,
    build_receipt: dict[str, Any] | None = None,
    authority_digest: str | None = None,
    sensei_dir: str | Path | None = None,
    workspace_run_namespace: str | None = None,
    reconcile_lock_ttl_seconds: int = 3600,
    context_checkpoint: context_receipts.ContextCheckpoint | None = None,
    selected_context: SelectedContext | None = None,
    _checkpoint_hook: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Reconcile an interrupted staged workflow from its original durable checkpoints.

    - Never blindly redispatches a ``dispatched_unacknowledged`` provider stage:
      if ``original_status_probe`` is absent or reports unknown/unavailable,
      holds cleanly with zero new model calls.
    - Reuses verified ``receipt_staged`` / ``acknowledged`` stage outputs,
      candidate commits, independent check observations, build receipts, and
      handoffs with zero duplicate calls, commits, checks, builds, or handoffs.
    - For unfinished protected or integrated runs, settles original provider
      outcomes and holds workflow continuation even when all effects are known.
    - Holds without mutation on changed subject/config/task/overlay/authority
      or missing/corrupt blobs.
    """
    run_id = _uuid_str(run_id, "run_id")
    key_check(operation_key)

    if selected_context is not None:
        if type(selected_context) is not SelectedContext or context_checkpoint is not None:
            _refuse("selected_context_invalid", "Select one explicit native context admission.")
        context_checkpoint = context_receipts.ContextCheckpoint(selected_context.authority)
    context_authority = context_receipts.authority_document(context_checkpoint)
    if staged_run_requires_privacy(store, run_id):
        bind_privacy_task("staged-run", run_id)
    else:
        refuse_opaque_outbound()
    refuse_unintegrated_provider()

    norm_config = validate_stage_config(config)
    config_digest = _stage_config_digest(norm_config)
    invocation = _invocation_limits(invocation, timeout_seconds)
    resolved_workflow = resolve_effective_workflow_runtime(
        norm_config,
        invocation=invocation, max_repairs=max_repairs,
        overlay=overlay,
        overlay_dir=overlay_dir,
        available_routes=available_routes,
        repository=repository,
    )
    effective_wf, _ = resolved_workflow
    advisory_specs = {s["id"]: s for s in effective_wf["stages"] if s["kind"] == ADVISORY_KIND}
    overlay_sha256 = effective_wf["overlay_sha256"]
    effective_workflow_digest = effective_wf["effective_workflow_digest"]
    task_input, _, checks, task_digest_payload, _, run_base_checks, _ = _normalize_task(
        task,
        repository=str(repository),
        run_id=run_id,
        base_commit=base_commit,
    )
    repo_label = task_input["repository"]
    if build_receipt is not None:
        task_digest_payload = {
            **task_digest_payload,
            "external_build_receipt_digest": digest(build_receipt, exclude_digest=False),
        }
    task_digest = digest(task_digest_payload, exclude_digest=False)

    # Terminal frozen run -> pure zero-call replay.
    frozen_index = store.setting(_live_run_key(run_id))
    if frozen_index is not None:
        replayed = _check_replay(
            store,
            run_id=run_id,
            operation_key=operation_key,
            repo_label=repo_label,
            base_commit=base_commit,
            config_digest=config_digest,
            task_digest=task_digest,
            max_repairs=max_repairs,
            overlay_sha256=overlay_sha256,
            effective_workflow_digest=effective_workflow_digest,
            authority_digest=authority_digest,
            context_authority=context_authority,
        )
        if replayed is not None:
            replayed["reconciled"] = True
            replayed["new_checks"] = 0
            replayed["new_builds"] = 0
            replayed["new_handoffs"] = 0
            return replayed

    import contextlib as _contextlib
    reconcile_lock_key = f"staged-workflow-reconcile-lock:{run_id}"
    reconcile_lock_doc: str | None = None
    with _contextlib.ExitStack() as _stack:
        if os.name == "posix":
            try:
                uuid.UUID(run_id)
                _is_uuid_run = True
            except (ValueError, AttributeError, TypeError):
                _is_uuid_run = False
            if _is_uuid_run:
                try:
                    _stack.enter_context(store.guard(run_id, "dispatch"))
                except CodeSenseiError as exc:
                    if exc.code == "operation_in_progress":
                        return {
                            "state": "held",
                            "status": "held",
                            "run_id": run_id,
                            "operation_key": operation_key,
                            "acknowledgment_state": "unknown",
                            "next_safe_action": "hold",
                            "reason": "concurrent_writer_active",
                            "new_model_calls": 0,
                            "new_checks": 0,
                            "new_builds": 0,
                            "new_handoffs": 0,
                            "reconciled": False,
                        }
                    raise

        now_epoch = int(time.time())
        stage_timeout = max(s["route"]["budget"]["timeout_seconds"]["effective"] for s in effective_wf["stages"])
        ttl = max(int(reconcile_lock_ttl_seconds), stage_timeout * 4, 1)
        lock_payload = canonical_bytes({
            "run_id": run_id,
            "operation_key": operation_key,
            "lock_token": str(uuid.uuid4()),
            "pid": os.getpid(),
            "at": _ckpt_now(),
            "expires_at_epoch": now_epoch + ttl,
        }).decode("utf-8")
        with store.transaction() as db:
            row = db.execute("SELECT document FROM settings WHERE name=?", (reconcile_lock_key,)).fetchone()
            acquired = False
            if row is None:
                cur = db.execute("INSERT OR IGNORE INTO settings VALUES (?, ?)", (reconcile_lock_key, lock_payload))
                acquired = cur.rowcount == 1
            else:
                try:
                    existing_lock = loads(row[0])
                except CodeSenseiError:
                    existing_lock = None
                exp = existing_lock.get("expires_at_epoch") if isinstance(existing_lock, dict) else None
                if type(exp) in (int, float) and exp <= now_epoch:
                    cur = db.execute(
                        "UPDATE settings SET document=? WHERE name=? AND document=?",
                        (lock_payload, reconcile_lock_key, row[0]),
                    )
                    acquired = cur.rowcount == 1
            if not acquired:
                return {
                    "state": "held",
                    "status": "held",
                    "run_id": run_id,
                    "operation_key": operation_key,
                    "acknowledgment_state": "unknown",
                    "next_safe_action": "hold",
                    "reason": "concurrent_reconcile_active",
                    "new_model_calls": 0,
                    "new_checks": 0,
                    "new_builds": 0,
                    "new_handoffs": 0,
                    "reconciled": False,
                }
        reconcile_lock_doc = lock_payload

        try:
            # Re-check terminal frozen run under lock to avoid racing a concurrent completion.
            if store.setting(_live_run_key(run_id)) is not None:
                replayed = _check_replay(
                    store,
                    run_id=run_id,
                    operation_key=operation_key,
                    repo_label=repo_label,
                    base_commit=base_commit,
                    config_digest=config_digest,
                    task_digest=task_digest,
                    max_repairs=max_repairs,
                    overlay_sha256=overlay_sha256,
                    effective_workflow_digest=effective_workflow_digest,
                    authority_digest=authority_digest,
                    context_authority=context_authority,
                )
                if replayed is not None:
                    replayed["reconciled"] = True
                    replayed["new_checks"] = 0
                    replayed["new_builds"] = 0
                    replayed["new_handoffs"] = 0
                    return replayed

            integrated_reconciliation = store.setting(ledger_key(run_id)) is not None
            protected_reconciliation = staged_run_requires_privacy(store, run_id)
            stage_providers = {spec["id"]: spec["route"]["provider"] for spec in effective_wf["stages"]}
            journal = store.setting(_ckpt_key(run_id))
            if not isinstance(journal, dict):
                _refuse("staged_checkpoint_not_found", f"No checkpoint journal found for run {run_id!r}.", exit_code=3)

            def held_checkpoint(reason: str, stage_key: str | None = None) -> dict[str, Any]:
                return {
                    "state": "held", "status": "held", "run_id": run_id,
                    "operation_key": operation_key, "held_stage": stage_key,
                    "acknowledgment_state": "unknown", "next_safe_action": "hold",
                    "reason": reason, "new_model_calls": 0, "new_checks": 0,
                    "new_builds": 0, "new_handoffs": 0, "reconciled": False,
                }

            # Verify original subject/config/task/overlay/authority pins strictly.
            if (
                journal.get("operation_key") != operation_key
                or journal.get("repo") != repo_label
                or journal.get("base_commit") != base_commit
                or journal.get("config_digest") != config_digest
                or journal.get("task_digest") != task_digest
                or journal.get("overlay_sha256") != overlay_sha256
                or journal.get("max_repairs") != max_repairs
                or (journal.get("authority_digest") is not None and journal.get("authority_digest") != authority_digest)
                or (journal.get("authority_digest") is None and authority_digest is not None)
            ):
                return held_checkpoint("subject_or_authority_changed")

            try:
                context_receipts.require_authority(journal, context_authority)
                context_receipts.require_authority(store.setting(_live_op_key(operation_key)) or {}, context_authority)
                original_context_mode = _checkpoint_context_mode(journal)
                context_mode = "selected" if selected_context is not None else "full"
                if original_context_mode is not None and original_context_mode != context_mode:
                    return held_checkpoint("context_selection_mode_changed")
                if context_authority is not None:
                    root, _, tree = _reobserve_git_repo(repository, base_commit)
                    context_receipts.verify_history(
                        store, journal, checkout=root, base_tree=tree, checkpoint=context_checkpoint,
                    )
                else:
                    context_receipts.verify_history(store, journal)
            except CodeSenseiError as exc:
                return held_checkpoint(exc.code)

            # Pre-budget workflow digests also differ. Identify an unbound
            # receipt before reporting that generic mismatch. Never replay it.
            legacy_stage = _legacy_completion_stage(journal)
            if legacy_stage is not None:
                return {
                    **held_checkpoint("legacy_stage_completion_unrecorded", legacy_stage),
                    "message": "This checkpoint predates terminal evidence. Preserve the journal and blobs. "
                               "Use the original CodeSensei version to inspect the interrupted run. "
                               "Do not start a replacement stage.",
                }
            if "completion_bindings" not in journal:
                if not _legacy_prelaunch(journal, run_id, effective_wf, base_checks=bool(run_base_checks and checks)):
                    return held_checkpoint("subject_or_authority_changed")
            elif journal.get("effective_workflow_digest") != effective_workflow_digest:
                return held_checkpoint("subject_or_authority_changed")

            if advisory_specs and journal.get("advisory_dispatch_journal") != 1:
                # Old incomplete runs may have sent advice without any checkpoint
                # entry. Do not enroll them retroactively or infer no send.
                return held_checkpoint("legacy_advisory_dispatch_untracked")
            stages: dict[str, dict[str, Any]] = dict(journal.get("stages") or {})
            for key, entry in stages.items():
                if key.startswith("advisory:") and _advisory_checkpoint_spec(
                    key, entry, advisory_specs, operation_key, max_repairs,
                ) is None:
                    return held_checkpoint("advisory_checkpoint_mismatch", key)

            # Verify all persisted blobs before proceeding; missing/corrupt blobs hold.
            blob_fields = ("wire_blob_sha", "checks_blob_sha", "build_receipt_blob_sha", "integrity_receipt_blob_sha")
            for stage_key, entry in stages.items():
                for bf in blob_fields:
                    sha = entry.get(bf)
                    if sha is not None:
                        try:
                            raw_blob = store.get_blob(sha)
                            if bf == "checks_blob_sha":
                                _validate_saved_checks_doc(loads(raw_blob))
                            elif bf == "build_receipt_blob_sha":
                                _validate_saved_build_doc(loads(raw_blob))
                        except CodeSenseiError as exc:
                            return {
                                "state": "held",
                                "status": "held",
                                "run_id": run_id,
                                "operation_key": operation_key,
                                "held_stage": stage_key,
                                "acknowledgment_state": "unknown",
                                "next_safe_action": "hold",
                                "reason": exc.code,
                                "new_model_calls": 0,
                                "new_checks": 0,
                                "new_builds": 0,
                                "new_handoffs": 0,
                                "reconciled": False,
                            }

            # Resolve possible sends only through the original native operation probe.
            settlement_only = integrated_reconciliation or protected_reconciliation
            for stage_key, entry in list(stages.items()):
                advisory_spec = _advisory_checkpoint_spec(
                    stage_key, entry, advisory_specs, operation_key, max_repairs,
                )
                if entry.get("acknowledgment_state") != "dispatched_unacknowledged" and not (
                    (advisory_spec is not None or settlement_only)
                    and entry.get("acknowledgment_state") == "unknown"
                    and original_status_probe is not None
                ):
                    continue
                stage_name = advisory_spec["id"] if advisory_spec is not None else _probe_stage_name(stage_key)
                probe_res: dict[str, Any] | None = None
                if original_status_probe is not None:
                    try:
                        probe_res = original_status_probe(stage_key, copy.deepcopy(entry))
                    except Exception:
                        probe_res = {"status": "unknown"}
                if type(probe_res) is not dict:
                    probe_res = None
                probe_status = (probe_res or {}).get("status", "unknown")
                native_operation = entry.get("native_operation_id")
                original_binding_invalid = settlement_only and (
                    not isinstance(native_operation, str) or not native_operation
                    or (probe_res or {}).get("native_operation_id") != native_operation
                )
                if probe_status == "not_sent":
                    if (
                        stage_name is None
                        or entry.get("dispatched") is not True
                        or original_binding_invalid
                        or (advisory_spec is not None
                            and (probe_res or {}).get("native_operation_id") != native_operation)
                    ):
                        _ckpt_record(
                            store,
                            journal,
                            stage_key,
                            workspace_stage_id=entry.get("workspace_stage_id", f"code:{stage_key}"),
                            acknowledgment_state="unknown",
                            execution_state="unknown",
                            effect_certainty="unknown",
                            next_safe_action="hold",
                            native_operation_id=entry.get("native_operation_id"),
                            dispatched=bool(entry.get("dispatched")),
                            extra={"reason": "probe_output_invalid"},
                        )
                        return {
                            "state": "held",
                            "status": "held",
                            "run_id": run_id,
                            "operation_key": operation_key,
                            "held_stage": stage_key,
                            "native_operation_id": entry.get("native_operation_id"),
                            "acknowledgment_state": "unknown",
                            "next_safe_action": "hold",
                            "reason": "probe_output_invalid",
                            "new_model_calls": 0,
                            "new_checks": 0,
                            "new_builds": 0,
                            "new_handoffs": 0,
                            "reconciled": False,
                        }
                    if integrated_reconciliation and isinstance(native_operation, str):
                        ledger = store.setting(ledger_key(run_id))
                        if ledger is not None:
                            attempts = ledger.get("attempts") if type(ledger) is dict else None
                            op_digest = hashlib.sha256(native_operation.encode("utf-8")).hexdigest()
                            ledger_conflict = type(attempts) is not list
                            if not ledger_conflict:
                                for row in attempts:
                                    if type(row) is not dict:
                                        ledger_conflict = True
                                        break
                                    if row.get("operation") == op_digest:
                                        receipt = row.get("receipt")
                                        if (
                                            row.get("state") not in {"not_sent", "reserved", "in_flight", "unknown"}
                                            or (type(receipt) is dict and receipt.get("outcome") == "confirmed")
                                        ):
                                            ledger_conflict = True
                                            break
                            if ledger_conflict:
                                return {
                                    "state": "held",
                                    "status": "held",
                                    "run_id": run_id,
                                    "operation_key": operation_key,
                                    "held_stage": stage_key,
                                    "native_operation_id": native_operation,
                                    "acknowledgment_state": entry.get("acknowledgment_state", "unknown"),
                                    "next_safe_action": "hold",
                                    "reason": "provider_contract_ledger_conflict",
                                    "new_model_calls": 0,
                                    "new_checks": 0,
                                    "new_builds": 0,
                                    "new_handoffs": 0,
                                    "reconciled": False,
                                }
                    entry = _ckpt_record(
                        store,
                        journal,
                        stage_key,
                        workspace_stage_id=entry.get("workspace_stage_id", f"code:{stage_key}"),
                        acknowledgment_state="not_sent",
                        execution_state="not_started",
                        effect_certainty="not_sent",
                        next_safe_action="hold" if settlement_only else "resume",
                        native_operation_id=entry.get("native_operation_id"),
                        dispatched=False,
                        drop_keys=("wire_blob_sha", "finish_reason", "completion_digest", "observed_route", "usage_cost", "calls", "reason"),
                    )
                    stages[stage_key] = entry
                    if integrated_reconciliation and isinstance(entry.get("native_operation_id"), str):
                        reconcile_original(store, run_id, entry["native_operation_id"], not_sent=True)
                elif probe_status == "completed" and probe_res is not None and (
                    settlement_only or isinstance(probe_res.get("output"), dict)
                ):
                    raw_calls = probe_res.get("calls")
                    exp_op_id = native_operation
                    got_op_id = probe_res.get("native_operation_id")
                    settle_without_output = settlement_only
                    if (
                        stage_name is None
                        or entry.get("dispatched") is not True
                        or not isinstance(entry.get("input_fingerprint"), str)
                        or type(raw_calls) is not int
                        or isinstance(raw_calls, bool)
                        or raw_calls < 1
                        or original_binding_invalid
                        or (settlement_only and raw_calls != 1)
                        or (exp_op_id is not None and got_op_id != exp_op_id)
                    ):
                        probe_err = "probe_output_invalid"
                    else:
                        probe_err = None
                        try:
                            validated_cost = _validate_usage_cost(probe_res.get("usage_cost", "unknown"), stage_name)
                        except CodeSenseiError:
                            probe_err = "probe_output_invalid"
                    if probe_err is None and not settlement_only:
                        try:
                            probe_finish = _finish_reason(probe_res, "completed", allowed=_RECORDED_TERMINALS)
                            validated_out = _normalize_and_validate_stage_output(
                                stage_name, probe_res.get("output"),
                                output_schema=ADVISORY_OUTPUT_WIRE_SCHEMA if advisory_spec is not None else None,
                            )
                            if advisory_spec is not None:
                                screen_sensitive(validated_out)
                            validated_route = _validate_observed_route(
                                probe_res.get("observed_route", "unknown"), stage_name,
                            )
                        except CodeSenseiError:
                            if integrated_reconciliation:
                                settle_without_output = True
                            else:
                                probe_err = "probe_output_invalid"
                    if probe_err is not None:
                        _ckpt_record(
                            store,
                            journal,
                            stage_key,
                            workspace_stage_id=entry.get("workspace_stage_id", f"code:{stage_key}"),
                            acknowledgment_state="unknown",
                            execution_state="unknown",
                            effect_certainty="unknown",
                            next_safe_action="hold",
                            native_operation_id=entry.get("native_operation_id"),
                            dispatched=bool(entry.get("dispatched")),
                            extra={"reason": probe_err},
                        )
                        return {
                            "state": "held",
                            "status": "held",
                            "run_id": run_id,
                            "operation_key": operation_key,
                            "held_stage": stage_key,
                            "native_operation_id": entry.get("native_operation_id"),
                            "acknowledgment_state": "unknown",
                            "next_safe_action": "hold",
                            "reason": probe_err,
                            "new_model_calls": 0,
                            "new_checks": 0,
                            "new_builds": 0,
                            "new_handoffs": 0,
                            "reconciled": False,
                        }
                    if protected_reconciliation:
                        provider = stage_providers[stage_name]
                        if type(validated_cost) is dict and validated_cost.get("provider") == provider:
                            counts = validated_cost.get("usage", {})
                            validated_cost = {
                                "provider": provider,
                                "total_cost_usd": validated_cost.get("total_cost_usd", "unknown"),
                                "usage": {key: counts[key] for key in (
                                    "input_tokens", "output_tokens", "total_tokens",
                                    "cached_input_tokens", "reasoning_tokens",
                                ) if key in counts},
                            }
                        else:
                            validated_cost = "unknown"
                    if integrated_reconciliation and isinstance(exp_op_id, str):
                        ledger = store.setting(ledger_key(run_id))
                        attempts = ledger.get("attempts") if type(ledger) is dict else None
                        op_digest = hashlib.sha256(exp_op_id.encode("utf-8")).hexdigest()
                        ledger_conflict = type(attempts) is not list
                        matched_row = False
                        if not ledger_conflict:
                            for row in attempts:
                                if type(row) is not dict:
                                    ledger_conflict = True
                                    break
                                if row.get("operation") == op_digest:
                                    matched_row = True
                                    if row.get("state") not in {"in_flight", "unknown", "acknowledged"}:
                                        ledger_conflict = True
                                        break
                        if not matched_row:
                            ledger_conflict = True
                        if ledger_conflict:
                            return {
                                "state": "held",
                                "status": "held",
                                "run_id": run_id,
                                "operation_key": operation_key,
                                "held_stage": stage_key,
                                "native_operation_id": exp_op_id,
                                "acknowledgment_state": entry.get("acknowledgment_state", "unknown"),
                                "next_safe_action": "hold",
                                "reason": "provider_contract_ledger_conflict",
                                "new_model_calls": 0,
                                "new_checks": 0,
                                "new_builds": 0,
                                "new_handoffs": 0,
                                "reconciled": False,
                            }
                    if settle_without_output:
                        # Keep the confirmed effect and usage without a reusable output.
                        stages[stage_key] = _ckpt_record(
                            store, journal, stage_key,
                            workspace_stage_id=entry.get("workspace_stage_id", f"code:{stage_key}"),
                            acknowledgment_state="acknowledged", execution_state="completed",
                            effect_certainty="confirmed", next_safe_action="hold",
                            native_operation_id=exp_op_id, dispatched=True,
                            counter_inc={"model_calls": raw_calls},
                            extra={"calls": raw_calls, "usage_cost": validated_cost},
                            drop_keys=("reason", "wire_blob_sha", "completion_digest", "finish_reason", "observed_route"),
                        )
                        if not protected_reconciliation and isinstance(exp_op_id, str):
                            reconcile_original(store, run_id, exp_op_id, not_sent=False, usage=validated_cost)
                        continue
                    wire_sha = store.put_blob(stage_wire_bytes(validated_out), media_type="application/json")["sha256"]
                    entry = _ckpt_record(
                        store,
                        journal,
                        stage_key,
                        workspace_stage_id=entry.get("workspace_stage_id", f"code:{stage_key}"),
                        acknowledgment_state="receipt_staged",
                        execution_state="completed",
                        effect_certainty="confirmed",
                        next_safe_action="reconcile",
                        native_operation_id=entry.get("native_operation_id"),
                        dispatched=True,
                        extra={
                            "wire_blob_sha": wire_sha,
                            **_completion(entry["input_fingerprint"], wire_sha, probe_finish),
                            "observed_route": validated_route,
                            "usage_cost": validated_cost,
                            "calls": raw_calls,
                            **({
                                "advisory_status": "completed",
                                "advisory_limitations": ["Recovered the original advisory operation without a new call."],
                            } if advisory_spec is not None else {}),
                        },
                        counter_inc={"model_calls": raw_calls} if advisory_spec is not None else None,
                        drop_keys=("reason",),
                    )
                    stages[stage_key] = entry
                    if integrated_reconciliation and isinstance(exp_op_id, str):
                        reconcile_original(store, run_id, exp_op_id, not_sent=False, usage=validated_cost)
                else:
                    _ckpt_record(
                        store,
                        journal,
                        stage_key,
                        workspace_stage_id=entry.get("workspace_stage_id", f"code:{stage_key}"),
                        acknowledgment_state="unknown",
                        execution_state="unknown",
                        effect_certainty="unknown",
                        next_safe_action="hold",
                        native_operation_id=entry.get("native_operation_id"),
                        dispatched=True,
                        extra={"reason": "original_provider_status_unknown"},
                    )
                    if not protected_reconciliation and sensei_dir is not None and workspace_run_namespace is not None:
                        from .workspace_checkpoint import export_code_run_to_workspace
                        export_code_run_to_workspace(
                            sensei_dir,
                            run_namespace=workspace_run_namespace,
                            store=store,
                            rebuild_status=True,
                        )
                    return {
                        "state": "held",
                        "status": "held",
                        "run_id": run_id,
                        "operation_key": operation_key,
                        "held_stage": stage_key,
                        "native_operation_id": entry.get("native_operation_id"),
                        "acknowledgment_state": "unknown",
                        "next_safe_action": "hold",
                        "reason": "original_provider_status_unknown",
                        "new_model_calls": 0,
                        "new_checks": 0,
                        "new_builds": 0,
                        "new_handoffs": 0,
                        "reconciled": False,
                    }

            # Check for any already-held/unknown stage (never blindly retry).
            for stage_key, entry in stages.items():
                if entry.get("acknowledgment_state") == "unknown":
                    return {
                        "state": "held",
                        "status": "held",
                        "run_id": run_id,
                        "operation_key": operation_key,
                        "held_stage": stage_key,
                        "native_operation_id": entry.get("native_operation_id"),
                        "acknowledgment_state": "unknown",
                        "next_safe_action": "hold",
                        "reason": entry.get("reason") or "prior_stage_unknown",
                        "new_model_calls": 0,
                        "new_checks": 0,
                        "new_builds": 0,
                        "new_handoffs": 0,
                        "reconciled": False,
                    }

            if integrated_reconciliation:
                # Reapply already validated native observations if the original
                # reconciler stopped between its checkpoint and usage write.
                for entry in stages.values():
                    operation = entry.get("native_operation_id")
                    if not isinstance(operation, str):
                        continue
                    if entry["acknowledgment_state"] == "not_sent":
                        reconcile_original(store, run_id, operation, not_sent=True)
                    elif entry["acknowledgment_state"] in {"receipt_staged", "acknowledged"} and entry.get("calls") == 1:
                        reconcile_original(store, run_id, operation, not_sent=False, usage=entry.get("usage_cost", "unknown"))
            if settlement_only:
                return {
                    "state": "held", "status": "held", "run_id": run_id, "operation_key": operation_key,
                    "next_safe_action": "hold",
                    "reason": ("outbound_privacy_recovery_required" if protected_reconciliation
                               else "provider_contract_reconcile_original"),
                    "new_model_calls": 0, "new_checks": 0, "new_builds": 0, "new_handoffs": 0,
                    "reconciled": True,
                }

            if original_context_mode is None:
                return held_checkpoint("context_selection_mode_unrecorded")

            before_counters = dict(journal.get("counters") or {})
            res = _run_staged_workflow(
                store,
                repository=repository,
                base_commit=base_commit,
                config=config,
                task=task,
                run_id=run_id,
                operation_key=operation_key,
                max_repairs=max_repairs,
                worktree_output=worktree_output,
                stage_executor=stage_executor,
                available_routes=available_routes,
                sanitization_mode=sanitization_mode,
                invocation=invocation,
                overlay=overlay,
                overlay_dir=overlay_dir,
                build_receipt=build_receipt,
                authority_digest=authority_digest,
                sensei_dir=sensei_dir,
                workspace_run_namespace=workspace_run_namespace,
                resume_interrupted=True,
                _checkpoint_hook=_checkpoint_hook,
                _reconcile_ctx={"stages": stages},
                _resolved_workflow=resolved_workflow,
                context_checkpoint=context_checkpoint if selected_context is None else None,
                selected_context=selected_context,
            )
            after_counters = dict((store.setting(_ckpt_key(run_id)) or {}).get("counters") or {})
            res["reconciled"] = True
            res["new_checks"] = int(after_counters.get("check_runs", 0)) - int(before_counters.get("check_runs", 0))
            res["new_builds"] = int(after_counters.get("builds", 0)) - int(before_counters.get("builds", 0))
            res["new_handoffs"] = int(after_counters.get("handoffs", 0)) - int(before_counters.get("handoffs", 0))
            res["new_candidate_commits"] = int(after_counters.get("candidate_commits", 0)) - int(before_counters.get("candidate_commits", 0))
            return res
        finally:
            if reconcile_lock_doc is not None:
                with store.transaction() as db:
                    db.execute("DELETE FROM settings WHERE name=? AND document=?", (reconcile_lock_key, reconcile_lock_doc))


@wraps(_reconcile_staged_workflow)
def reconcile_staged_workflow(store: Any, *, run_id: str, **kwargs: Any) -> dict[str, Any]:
    run_id = _uuid_str(run_id, "run_id")
    result = _reconcile_staged_workflow(store, run_id=run_id, **kwargs)
    if result.get("replayed"):
        return _release_staged_replay(store, run_id, result)
    return result
