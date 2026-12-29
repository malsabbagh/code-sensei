"""Declarative persona workflow recipes, safe overlays, and port projection.

Defines the packaged default recipe ``code.implementation/1`` as the single
source of truth for built-in stage prompts and port metadata, plus safe
zero-code-loading overlays (``sensei.code.persona-overlay/1`` and ``/2``) that can:
- Override built-in stage ``prompt``, ``prompt_version``, ``route``, or
  ``qualified_skills`` without removing or reordering mandatory stages.
- Add read-only ``advisory/1`` specialist stages strictly before a built-in
  stage, reading only earlier declared ports and delivering only to a
  declared downstream ``<Stage>.advice`` port.

Security & honesty boundaries:
- Rejects symlinks, ``..`` traversal, absolute prompt paths, non-regular files,
  and files exceeding 64 KiB.
- Stores only config-relative ``prompt_source`` values and SHA-256 digests;
  never records absolute host paths or raw prompt text in public artifacts.
- Performs zero dynamic code loading, zero hidden route fallback, zero model
  calls, and zero workspace mutations during inspection or resolution.
"""
from __future__ import annotations

import copy
import errno
import hashlib
import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from .errors import CodeSenseiError
from .llm_routing import STAGED_ROLE_IDS, CodeRouteOverrides
from .staged_evidence import stage_budget
from .staged_workflow import (
    ADVISORY_INPUT_SCHEMA,
    ADVISORY_OUTPUT_SCHEMA,
    PREPARED_TASK_SCHEMA,
    STAGES,
    _load_schema,
    _nonempty_str,
    _nonempty_str_list,
    _norm_rel,
    _normalize_claims,
    _normalize_route,
    _normalize_skills,
    _normalize_snippets,
    _reject_floats_and_non_json,
    _reject_forbidden_history,
    _sha256_text,
    _validate_schema,
    resolve_route_entry,
    select_stage_route_entry,
    validate_stage_config,
)
from .validation import canonical_bytes, digest, loads, screen_sensitive

DEFAULT_RECIPE_ID = "code.implementation/1"
OVERLAY_SCHEMA = "sensei.code.persona-overlay/1"
OVERLAY_SCHEMA_V2 = "sensei.code.persona-overlay/2"
EFFECTIVE_WORKFLOW_SCHEMA = "sensei.code.effective-workflow/1.0"
EFFECTIVE_WORKFLOW_SCHEMA_V2 = "sensei.code.effective-workflow/2.0"
EFFECTIVE_WORKFLOW_SCHEMA_V3 = "sensei.code.effective-workflow/3.0"
ADVISORY_KIND = "advisory/1"

MAX_OVERLAY_BYTES = 64 * 1024
MAX_PROMPT_BYTES = 64 * 1024

BUILTIN_STAGES: tuple[str, ...] = STAGES
BUILTIN_STAGE_ORDER: dict[str, int] = {
    "PreparedTask": 0,
    "ImplementationPlanner": 1,
    "Coder": 2,
    "SelfReviewer": 3,
}
RESERVED_PERSONA_IDS = frozenset({
    "PreparedTask",
    "ImplementationPlanner",
    "Coder",
    "SelfReviewer",
    "all",
    "default",
    "repair",
    "overlay",
})
_PERSONA_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_PROMPT_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")

_OVERLAY_ALLOWED_KEYS = frozenset({"schema", "recipe", "overrides", "add"})
_OVERRIDE_ALLOWED_KEYS = frozenset({"prompt", "prompt_version", "route", "qualified_skills"})
_SPECIALIST_REQUIRED_KEYS = frozenset({"id", "before", "kind", "reads", "deliver_to"})
_SPECIALIST_OPTIONAL_KEYS = frozenset({"prompt", "prompt_version", "route", "qualified_skills", "optional", "role"})

# Single source of truth for packaged built-in stage system instructions.
BUILTIN_STAGE_PROMPTS: dict[str, str] = {
    "ImplementationPlanner": (
        "You are ImplementationPlanner in Code Sensei's staged workflow. "
        "Produce a concise, strictly scoped implementation plan inside permitted_write_scope only. "
        "Every entry in steps[].target_paths and scope_summary MUST be a bare relative POSIX file path "
        "(for example 'src/calc.py'), NOT prose or sentences. "
        "Do NOT expand scope beyond permitted_write_scope. Return ONLY valid JSON matching the schema."
    ),
    "Coder": (
        "You are Coder in Code Sensei's staged workflow. "
        "Implement ONLY the selected_steps using complete UTF-8 file contents in changes "
        "(use content=null to delete a file). Every changes[].path MUST be a bare relative POSIX file path "
        "inside permitted_write_scope and writable_outputs. "
        "If repair_findings or targeted_diagnostic is provided, fix those targeted issues cleanly. "
        "Do NOT write prose sentences in claimed_steps, claimed_outcomes, claimed_effects, or claimed_checks. "
        "Leave claimed_checks as [] because you run read-only and the runner executes checks independently; "
        "leave claimed_outcomes as [] unless exact outcome IDs are explicitly listed; "
        "use only bare effect names (e.g. 'modify', 'create', 'delete') in claimed_effects. "
        "Your claims are never treated as verification evidence. "
        "Return ONLY valid JSON matching the schema."
    ),
    "SelfReviewer": (
        "You are SelfReviewer in Code Sensei's staged workflow. "
        "Independently inspect actual_diff against goal, acceptance_criteria, non_goals, "
        "permitted_write_scope, and constraints. Report concrete defects as blocking findings "
        "(clean=false when any blocking finding exists; every findings[].path MUST be a bare relative "
        "POSIX file path, not prose). Return clean=true with findings=[] (or only blocking=false findings) "
        "only when no blocking defects remain. This self-review never substitutes for independent "
        "ReviewSensei or QASensei. Return ONLY valid JSON matching the schema."
    ),
}

DEFAULT_ADVISORY_PROMPT: str = (
    "You are a read-only advisory specialist in Code Sensei's staged workflow. "
    "Analyze only the declared input ports provided in STAGE_INPUT_ENVELOPE_JSON. "
    "Do NOT propose expanding permitted_write_scope or claiming verification/review authority. "
    "Return ONLY valid JSON matching the schema with concise summary, notes, risks, constraints, "
    "questions, and limitations."
)

# Strict OpenAI/Claude-compatible structured-output schema for advisory/1 stages.
ADVISORY_OUTPUT_WIRE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["summary", "notes", "risks", "constraints", "questions", "limitations"],
    "properties": {
        "summary": {"type": "string", "minLength": 1},
        "notes": {"type": "array", "items": {"type": "string"}},
        "risks": {"type": "array", "items": {"type": "string"}},
        "constraints": {"type": "array", "items": {"type": "string"}},
        "questions": {"type": "array", "items": {"type": "string"}},
        "limitations": {"type": "array", "items": {"type": "string"}},
    },
}

BUILTIN_STAGE_SPECS: dict[str, dict[str, Any]] = {
    "ImplementationPlanner": {
        "id": "ImplementationPlanner",
        "kind": "builtin",
        "order": 1,
        "mandatory": True,
        "role": "implementation_planner",
        "prompt_source": "builtin:ImplementationPlanner",
        "prompt_version": "1.0",
        "prompt_sha256": _sha256_text(BUILTIN_STAGE_PROMPTS["ImplementationPlanner"]),
        "reads": ["prepared.task", "prepared.acceptance", "prepared.scope", "source.snippets"],
        "emits": ["plan.steps", "plan.interface_steps", "plan.checks", "plan.questions"],
        "accepts_advice_port": "ImplementationPlanner.advice",
        "required_capabilities": ["plan"],
        "allowed_effects": ["read_only"],
    },
    "Coder": {
        "id": "Coder",
        "kind": "builtin",
        "order": 2,
        "mandatory": True,
        "role": "coder",
        "prompt_source": "builtin:Coder",
        "prompt_version": "1.0",
        "prompt_sha256": _sha256_text(BUILTIN_STAGE_PROMPTS["Coder"]),
        "reads": ["prepared.task", "prepared.acceptance", "prepared.scope", "source.snippets", "plan.steps", "plan.checks"],
        "emits": ["coder.proposal", "coder.diff", "coder.claims"],
        "accepts_advice_port": "Coder.advice",
        "required_capabilities": ["edit"],
        "allowed_effects": ["authorized_write_scope"],
    },
    "SelfReviewer": {
        "id": "SelfReviewer",
        "kind": "builtin",
        "order": 3,
        "mandatory": True,
        "role": "self_reviewer",
        "prompt_source": "builtin:SelfReviewer",
        "prompt_version": "1.0",
        "prompt_sha256": _sha256_text(BUILTIN_STAGE_PROMPTS["SelfReviewer"]),
        "reads": ["prepared.task", "prepared.acceptance", "prepared.scope", "coder.diff", "coder.claims"],
        "emits": ["self_review.findings"],
        "accepts_advice_port": "SelfReviewer.advice",
        "required_capabilities": ["review"],
        "allowed_effects": ["read_only"],
    },
}

DEFAULT_RECIPE_PACKAGED: dict[str, Any] = {
    "recipe": DEFAULT_RECIPE_ID,
    "stages": [copy.deepcopy(BUILTIN_STAGE_SPECS[name]) for name in BUILTIN_STAGES],
}

AVAILABLE_PORTS: dict[str, dict[str, Any]] = {
    # Order 0: PreparedTask
    "prepared.task": {
        "producer": "PreparedTask",
        "order": 0,
        "description": "Goal, non-goals, story metadata, constraints, and data restrictions.",
    },
    "prepared.acceptance": {
        "producer": "PreparedTask",
        "order": 0,
        "description": "Acceptance criteria and declared developer check IDs.",
    },
    "prepared.scope": {
        "producer": "PreparedTask",
        "order": 0,
        "description": "Permitted write scope, read scope, and permitted effects.",
    },
    "source.snippets": {
        "producer": "PreparedTask",
        "order": 0,
        "description": "Allowlisted, pinned UTF-8 source snippets from base_commit.",
    },
    # Order 1: ImplementationPlanner
    "plan.steps": {
        "producer": "ImplementationPlanner",
        "order": 1,
        "description": "Ordered implementation plan steps with target paths and verification checks.",
    },
    "plan.interface_steps": {
        "producer": "ImplementationPlanner",
        "order": 1,
        "description": "Subset of plan steps referencing public/API/interface/contract/schema/signature changes.",
    },
    "plan.checks": {
        "producer": "ImplementationPlanner",
        "order": 1,
        "description": "Unique verification check IDs, scope summary, and plan risks.",
    },
    "plan.questions": {
        "producer": "ImplementationPlanner",
        "order": 1,
        "description": "Open risks and questions surfaced by ImplementationPlanner.",
    },
    # Order 2: Coder
    "coder.proposal": {
        "producer": "Coder",
        "order": 2,
        "description": "Worker proposal summary, selected step IDs, changed paths, and patch refs.",
    },
    "coder.diff": {
        "producer": "Coder",
        "order": 2,
        "description": "Candidate commit SHA, actual unified diff, and diff SHA-256.",
    },
    "coder.claims": {
        "producer": "Coder",
        "order": 2,
        "description": "Coder claimed outcomes, effects, and checks (claims_are_evidence=false).",
    },
}

ADVICE_CONSUMER_PORTS: dict[str, dict[str, Any]] = {
    "ImplementationPlanner.advice": {
        "consumer": "ImplementationPlanner",
        "order": 1,
        "optional_absence_allowed": True,
    },
    "Coder.advice": {
        "consumer": "Coder",
        "order": 2,
        "optional_absence_allowed": True,
    },
    "SelfReviewer.advice": {
        "consumer": "SelfReviewer",
        "order": 3,
        "optional_absence_allowed": True,
    },
}

_INTERFACE_TERM_RE = re.compile(
    r"\b(?:api|apis|interface|interfaces|contract|contracts|schema|schemas|signature|signatures|"
    r"public|export|exports|exported|compat|compatibility|backward|cli|endpoint|endpoints|"
    r"parameter|parameters|param|params|argument|arguments|return|returns|protocol|route|routes|"
    r"config|format|method|function|class|module)\b",
    re.IGNORECASE,
)

_BUILTIN_REQUIRED_UPSTREAMS: dict[str, list[str]] = {
    "ImplementationPlanner": ["PreparedTask"],
    "Coder": ["PreparedTask", "ImplementationPlanner"],
    "SelfReviewer": ["PreparedTask", "Coder"],
}


def _refuse(code: str, message: str, *, exit_code: int = 2) -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _open_nofollow_regular(path: Path, *, max_bytes: int, label: str, code: str) -> bytes:
    """Open a regular file without following leaf symlinks and read bounded bytes."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            _refuse(code, f"Symlink is forbidden for {label}.", exit_code=2)
        if exc.errno == errno.ENOENT:
            _refuse(code, f"{label} does not exist.", exit_code=2)
        _refuse(code, f"{label} cannot be opened safely.", exit_code=2)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            _refuse(code, f"{label} must be a regular file.", exit_code=2)
        if st.st_size > max_bytes:
            _refuse(code, f"{label} exceeds the {max_bytes}-byte limit.", exit_code=2)
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, min(65536, max_bytes + 1 - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
            if total > max_bytes:
                _refuse(code, f"{label} exceeds the {max_bytes}-byte limit.", exit_code=2)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _resolve_relative_prompt(raw_prompt: Any, *, overlay_dir: Path | None, label: str) -> tuple[str, str, str]:
    """Validate and read a prompt file strictly relative to ``overlay_dir``.

    Returns ``(relative_posix_source, prompt_text, prompt_sha256)``.
    """
    raw = _nonempty_str(raw_prompt, label, code="persona_overlay_invalid")
    if raw.startswith(("/", "~", "-")) or any(ch in raw for ch in ("\\", "\x00", "\n", "\r")):
        _refuse("persona_overlay_invalid", f"{label} must be a safe relative POSIX path.", exit_code=2)
    posix = PurePosixPath(raw)
    segments = raw.rstrip("/").split("/")
    if posix.is_absolute() or any(part in ("", ".", "..") or not _PROMPT_SEGMENT_RE.fullmatch(part) for part in segments):
        _refuse(
            "persona_overlay_invalid",
            f"{label} contains unsafe or unsupported path segment characters (allowed: [A-Za-z0-9._-]).",
            exit_code=2,
        )
    rel_posix = posix.as_posix().rstrip("/")
    if not rel_posix or rel_posix == ".":
        _refuse("persona_overlay_invalid", f"{label} must name a regular file.", exit_code=2)
    if overlay_dir is None:
        _refuse("persona_overlay_invalid", f"{label} requires overlay_dir to resolve relative prompt file.", exit_code=2)

    base = Path(overlay_dir)
    if not base.is_dir():
        _refuse("persona_overlay_invalid", f"overlay_dir is not an existing directory for {label}.", exit_code=2)

    # Walk every path component relative to overlay_dir to reject intermediate or leaf symlinks.
    cursor = base
    for part in PurePosixPath(rel_posix).parts:
        cursor = cursor / part
        try:
            lst = os.lstat(cursor)
        except OSError:
            _refuse("persona_overlay_invalid", f"Prompt file referenced by {label} does not exist.", exit_code=2)
        if stat.S_ISLNK(lst.st_mode):
            _refuse("persona_overlay_invalid", f"Symlink is forbidden along path for {label}.", exit_code=2)

    try:
        resolved_base = base.resolve(strict=True)
        resolved_target = cursor.resolve(strict=True)
        resolved_target.relative_to(resolved_base)
    except (OSError, ValueError):
        _refuse("persona_overlay_invalid", f"Prompt path for {label} escapes overlay directory.", exit_code=2)

    raw_bytes = _open_nofollow_regular(cursor, max_bytes=MAX_PROMPT_BYTES, label=label, code="persona_overlay_invalid")
    try:
        prompt_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        _refuse("persona_overlay_invalid", f"Prompt file for {label} must be valid UTF-8.", exit_code=2)
    if not prompt_text.strip():
        _refuse("persona_overlay_invalid", f"Prompt file for {label} must not be empty.", exit_code=2)
    screen_sensitive(prompt_text)
    return rel_posix, prompt_text, _sha256_bytes(raw_bytes)


def _validate_route_or_ref(raw: Any, label: str) -> dict[str, Any] | str:
    if type(raw) is str:
        text = _nonempty_str(raw, label, code="persona_overlay_invalid")
        return text
    if type(raw) is dict:
        return _normalize_route(raw, label)
    _refuse("persona_overlay_invalid", f"{label} must be a route object or named_routes reference string.", exit_code=2)
    raise AssertionError("unreachable")


def load_persona_overlay(overlay_path: str | Path) -> dict[str, Any]:
    """Safely load and validate a persona overlay JSON file from disk."""
    if not isinstance(overlay_path, (str, Path)):
        _refuse("persona_overlay_invalid", "overlay_path must be a string or Path.", exit_code=2)
    raw_str = str(overlay_path)
    if not raw_str.strip() or "\x00" in raw_str:
        _refuse("persona_overlay_invalid", "overlay_path must be a non-empty path.", exit_code=2)
    path = Path(raw_str)
    if ".." in path.parts:
        _refuse("persona_overlay_invalid", "overlay_path must not contain '..' traversal segments.", exit_code=2)
    try:
        lst = os.lstat(path)
    except OSError:
        _refuse("persona_overlay_invalid", "Overlay file does not exist or cannot be stat'd.", exit_code=2)
    if stat.S_ISLNK(lst.st_mode):
        _refuse("persona_overlay_invalid", "Symlink is forbidden for overlay file.", exit_code=2)
    if not stat.S_ISREG(lst.st_mode):
        _refuse("persona_overlay_invalid", "Overlay path must be a regular file.", exit_code=2)

    raw_bytes = _open_nofollow_regular(path, max_bytes=MAX_OVERLAY_BYTES, label="overlay file", code="persona_overlay_invalid")
    try:
        doc = loads(raw_bytes, max_bytes=MAX_OVERLAY_BYTES)
    except CodeSenseiError as exc:
        _refuse("persona_overlay_invalid", f"Overlay JSON is invalid: {exc.code}.", exit_code=2)
    return validate_persona_overlay(doc, overlay_dir=path.parent)


def validate_persona_overlay(
    overlay: dict[str, Any],
    *,
    overlay_dir: str | Path | None = None,
    overlay_sha256: str | None = None,
) -> dict[str, Any]:
    """Validate a persona overlay document and resolve any relative prompt files."""
    if type(overlay) is not dict:
        _refuse("persona_overlay_invalid", "Persona overlay must be a JSON object.", exit_code=2)
    _reject_floats_and_non_json(overlay)
    _reject_forbidden_history(overlay, label="persona_overlay")
    screen_sensitive(overlay)

    extra_top = set(overlay) - _OVERLAY_ALLOWED_KEYS
    if extra_top:
        _refuse("persona_overlay_invalid", f"Unexpected top-level overlay key(s): {sorted(extra_top)}.", exit_code=2)

    overlay_schema = overlay.get("schema", OVERLAY_SCHEMA)
    if overlay_schema not in (OVERLAY_SCHEMA, OVERLAY_SCHEMA_V2):
        _refuse(
            "persona_overlay_invalid",
            f"Unsupported overlay schema {overlay_schema!r}. Expected {OVERLAY_SCHEMA!r} or {OVERLAY_SCHEMA_V2!r}.",
            exit_code=2,
        )

    if "recipe" not in overlay:
        _refuse("persona_overlay_invalid", "Persona overlay requires 'recipe'.", exit_code=2)
    if overlay["recipe"] != DEFAULT_RECIPE_ID:
        _refuse(
            "persona_recipe_unsupported",
            f"Unsupported recipe {overlay['recipe']!r}; expected {DEFAULT_RECIPE_ID!r}.",
            exit_code=2,
        )

    base_dir = Path(overlay_dir) if overlay_dir is not None else None
    computed_overlay_sha = digest(overlay, exclude_digest=False)
    if overlay_sha256 is not None and overlay_sha256 != computed_overlay_sha:
        _refuse(
            "persona_overlay_invalid",
            "Supplied overlay_sha256 does not match the canonical overlay digest.",
            exit_code=2,
        )

    # Validate overrides.
    raw_overrides = overlay.get("overrides", {})
    if type(raw_overrides) is not dict:
        _refuse("persona_overlay_invalid", "overlay.overrides must be a JSON object.", exit_code=2)
    norm_overrides: dict[str, dict[str, Any]] = {}
    for stage_name, entry in raw_overrides.items():
        if stage_name not in BUILTIN_STAGES:
            _refuse(
                "persona_overlay_invalid",
                f"overlay.overrides key {stage_name!r} is not a built-in stage ({list(BUILTIN_STAGES)}).",
                exit_code=2,
            )
        if type(entry) is not dict:
            _refuse("persona_overlay_invalid", f"overlay.overrides.{stage_name} must be a JSON object.", exit_code=2)
        extra = set(entry) - _OVERRIDE_ALLOWED_KEYS
        if extra:
            _refuse(
                "persona_overlay_invalid",
                f"Unexpected key(s) {sorted(extra)} in overlay.overrides.{stage_name}.",
                exit_code=2,
            )
        out_ov: dict[str, Any] = {}
        if "prompt" in entry:
            rel_src, p_text, p_sha = _resolve_relative_prompt(
                entry["prompt"],
                overlay_dir=base_dir,
                label=f"overlay.overrides.{stage_name}.prompt",
            )
            out_ov["prompt_source"] = rel_src
            out_ov["prompt_text"] = p_text
            out_ov["prompt_sha256"] = p_sha
        if "prompt_version" in entry:
            out_ov["prompt_version"] = _nonempty_str(
                entry["prompt_version"],
                f"overlay.overrides.{stage_name}.prompt_version",
                code="persona_overlay_invalid",
            )
        if "route" in entry:
            out_ov["route"] = _validate_route_or_ref(entry["route"], f"overlay.overrides.{stage_name}.route")
        if "qualified_skills" in entry:
            out_ov["qualified_skills"] = _normalize_skills(
                entry["qualified_skills"],
                f"overlay.overrides.{stage_name}.qualified_skills",
                code="persona_overlay_invalid",
            )
        norm_overrides[stage_name] = out_ov

    # Validate add specialists.
    raw_add = overlay.get("add", [])
    if type(raw_add) is not list:
        _refuse("persona_overlay_invalid", "overlay.add must be a list.", exit_code=2)
    seen_ids: set[str] = set()
    norm_add: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_add):
        label = f"overlay.add[{idx}]"
        if type(entry) is not dict:
            _refuse("persona_overlay_invalid", f"{label} must be a JSON object.", exit_code=2)
        missing = _SPECIALIST_REQUIRED_KEYS - set(entry)
        extra = set(entry) - (_SPECIALIST_REQUIRED_KEYS | _SPECIALIST_OPTIONAL_KEYS)
        if missing or extra:
            _refuse(
                "persona_overlay_invalid",
                f"Invalid {label} keys (missing={sorted(missing)}, unexpected={sorted(extra)}).",
                exit_code=2,
            )

        sid = entry["id"]
        if type(sid) is not str or not _PERSONA_ID_RE.fullmatch(sid):
            _refuse("persona_overlay_invalid", f"{label}.id {sid!r} does not match ^[a-z][a-z0-9_-]{{1,63}}$.", exit_code=2)
        if sid in RESERVED_PERSONA_IDS:
            _refuse("persona_overlay_invalid", f"{label}.id {sid!r} is reserved.", exit_code=2)
        if sid in seen_ids:
            _refuse("persona_overlay_invalid", f"Duplicate specialist id {sid!r} in overlay.add.", exit_code=2)
        seen_ids.add(sid)

        before = entry["before"]
        if before not in BUILTIN_STAGES:
            _refuse("persona_overlay_invalid", f"{label}.before must be one of {list(BUILTIN_STAGES)}.", exit_code=2)
        target_order = BUILTIN_STAGE_ORDER[before]

        kind = entry["kind"]
        if kind != ADVISORY_KIND:
            _refuse("persona_kind_unsupported", f"{label}.kind {kind!r} is unsupported; only {ADVISORY_KIND!r} is allowed.", exit_code=2)

        reads = entry["reads"]
        if type(reads) is not list or not reads:
            _refuse("persona_overlay_invalid", f"{label}.reads must be a non-empty list of port names.", exit_code=2)
        seen_reads: set[str] = set()
        norm_reads: list[str] = []
        for r_idx, port in enumerate(reads):
            if type(port) is not str or not port.strip():
                _refuse("persona_overlay_invalid", f"{label}.reads[{r_idx}] must be a non-empty string.", exit_code=2)
            if port in seen_reads:
                _refuse("persona_overlay_invalid", f"Duplicate port {port!r} in {label}.reads.", exit_code=2)
            seen_reads.add(port)
            if port not in AVAILABLE_PORTS:
                _refuse("persona_port_unknown", f"Unknown read port {port!r} in {label}.reads.", exit_code=2)
            producer_order = AVAILABLE_PORTS[port]["order"]
            if producer_order >= target_order:
                _refuse(
                    "persona_port_order_invalid",
                    f"Port {port!r} (order {producer_order}) cannot be read before {before!r} (order {target_order}).",
                    exit_code=2,
                )
            norm_reads.append(port)

        deliver_to = entry["deliver_to"]
        if type(deliver_to) is not str or deliver_to not in ADVICE_CONSUMER_PORTS:
            _refuse("persona_port_unknown", f"Unknown deliver_to advice port {deliver_to!r} in {label}.", exit_code=2)
        consumer_order = ADVICE_CONSUMER_PORTS[deliver_to]["order"]
        if consumer_order < target_order:
            _refuse(
                "persona_port_order_invalid",
                f"deliver_to port {deliver_to!r} (order {consumer_order}) precedes placement before {before!r} (order {target_order}).",
                exit_code=2,
            )

        optional = entry.get("optional", False)
        if type(optional) is not bool:
            _refuse("persona_overlay_invalid", f"{label}.optional must be a boolean.", exit_code=2)

        role = _nonempty_str(entry["role"], f"{label}.role", code="persona_overlay_invalid") if "role" in entry else sid

        if "prompt" in entry:
            rel_src, p_text, p_sha = _resolve_relative_prompt(
                entry["prompt"],
                overlay_dir=base_dir,
                label=f"{label}.prompt",
            )
        else:
            rel_src = f"builtin:{ADVISORY_KIND}"
            p_text = DEFAULT_ADVISORY_PROMPT
            p_sha = _sha256_text(DEFAULT_ADVISORY_PROMPT)

        prompt_version = (
            _nonempty_str(entry["prompt_version"], f"{label}.prompt_version", code="persona_overlay_invalid")
            if "prompt_version" in entry
            else "1.0"
        )
        route_spec = _validate_route_or_ref(entry["route"], f"{label}.route") if "route" in entry else None
        skills = (
            _normalize_skills(entry["qualified_skills"], f"{label}.qualified_skills", code="persona_overlay_invalid")
            if "qualified_skills" in entry
            else []
        )

        norm_add.append({
            "id": sid,
            "before": before,
            "kind": ADVISORY_KIND,
            "reads": norm_reads,
            "deliver_to": deliver_to,
            "optional": optional,
            "role": role,
            "prompt_source": rel_src,
            "prompt_text": p_text,
            "prompt_sha256": p_sha,
            "prompt_version": prompt_version,
            "route": route_spec,
            "qualified_skills": skills,
        })

    # Validate against packaged schema after semantic checks using a prompt-path-only copy.
    schema_doc: dict[str, Any] = {
        "schema": overlay_schema,
        "recipe": DEFAULT_RECIPE_ID,
    }
    if "overrides" in overlay:
        schema_doc["overrides"] = copy.deepcopy(overlay["overrides"])
    if "add" in overlay:
        schema_doc["add"] = copy.deepcopy(overlay["add"])
    version = "v2" if overlay_schema == OVERLAY_SCHEMA_V2 else "v1"
    _validate_schema(f"persona-overlay-{version}.schema.json", schema_doc, code="persona_overlay_invalid")

    return {
        "schema": overlay_schema,
        "recipe": DEFAULT_RECIPE_ID,
        "overlay_sha256": computed_overlay_sha,
        "overrides": norm_overrides,
        "add": norm_add,
        "_validated_overlay": True,
    }


def _resolve_route_spec(
    norm_config: dict[str, Any],
    *,
    stage_label: str,
    route_spec: dict[str, Any] | str | None,
    default_to_stage_override: str | None,
    available_routes: Any,
    required_capabilities: tuple[str, ...],
    routing: CodeRouteOverrides,
    launches: int,
) -> tuple[dict[str, Any], str]:
    """Resolve an overlay's native route underneath the common override layers."""
    named_routes = norm_config.get("named_routes", {})
    if type(route_spec) is str:
        if route_spec not in named_routes:
            _refuse(
                "persona_route_unknown",
                f"Unknown named_routes reference {route_spec!r} for stage {stage_label!r}.",
                exit_code=2,
            )
        native_route = named_routes[route_spec]
        native_source = f"named_route:{route_spec}"
    elif route_spec is not None:
        native_route = route_spec
        native_source = "persona_overlay"
    else:
        native_route = norm_config["stage_overrides"].get(default_to_stage_override)
        native_source = "stage_override"
    role = STAGED_ROLE_IDS[default_to_stage_override] if default_to_stage_override else f"advisory-{stage_label}"
    raw_route, source, selected = select_stage_route_entry(
        routing,
        role,
        native_route,
        norm_config.get("default_route"),
        native_source,
        named_routes=named_routes,
        available_routes=available_routes,
    )
    resolved = resolve_route_entry(
        raw_route,
        label=stage_label,
        source=source,
        available_routes=available_routes,
        required_capabilities=required_capabilities,
        method_version=norm_config["method_version"],
        prompt_version=norm_config["prompt_versions"].get(stage_label, "1.0"),
        qualified_skills=norm_config["qualified_skills"].get(stage_label, []),
        selected=selected,
    )
    resolved["budget"] = stage_budget(selected, launches=launches)
    return resolved, source


def _format_public_route(resolved: dict[str, Any], source: str, *, show_native_preview: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "provider": resolved["provider"],
        "budget": copy.deepcopy(resolved["budget"]),
        "model": resolved["model"],
        "route_id": resolved["route_id"],
        "route_mode": resolved["route_mode"],
        "source": source,
        "capabilities": list(resolved["capabilities"]),
        "qualified": True,
        "health": resolved["health"],
        "fallback_used": False,
    }
    out.update({k: resolved[k] for k in ("reasoning", "reasoning_source", "native_reasoning_effort", "native_reasoning_source") if k in resolved})
    out.update({key: resolved[key] for key in ("api_profile", "api_upstream") if key in resolved})
    if show_native_preview:
        out.update({key: resolved[key] for key in ("cli_profile", "cli_live_admission") if key in resolved})
    req = resolved.get("requested_route", {})
    if "harness" in req:
        out["harness"] = req["harness"]
    if "profile_id" in req:
        out["profile_id"] = req["profile_id"]
    return out


def _coerce_loaded_overlay(
    overlay: dict[str, Any] | str | Path | None,
    *,
    overlay_dir: str | Path | None,
) -> dict[str, Any] | None:
    if overlay is None:
        return None
    if isinstance(overlay, (str, Path)):
        return load_persona_overlay(overlay)
    if type(overlay) is dict:
        if overlay.get("_validated_overlay") is True:
            return overlay
        return validate_persona_overlay(overlay, overlay_dir=overlay_dir)
    _refuse("persona_overlay_invalid", "overlay must be a path, JSON object, or null.", exit_code=2)
    raise AssertionError("unreachable")


def _workflow_body_v1(body: dict[str, Any]) -> dict[str, Any]:
    """Project the already resolved route, without re-reading mutable settings."""
    legacy = copy.deepcopy(body)
    legacy.pop("effective_workflow_digest", None)
    legacy["schema"] = EFFECTIVE_WORKFLOW_SCHEMA
    for stage in legacy["stages"]:
        del stage["route"]["budget"]
    return legacy


def legacy_workflow_digest(effective: dict[str, Any]) -> str:
    return digest(_workflow_body_v1(effective), exclude_digest=False)


def resolve_effective_workflow_runtime(
    config: dict[str, Any],
    *,
    overlay: dict[str, Any] | str | Path | None = None,
    overlay_dir: str | Path | None = None,
    available_routes: Any = None,
    repository: str | Path | None = None,
    invocation: dict[str, int] | None = None,
    max_repairs: int = 1,
    routing: CodeRouteOverrides | None = None,
    workflow_version: int = 2,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Resolve both the public effective-workflow document and internal prompt runtime map.

    Prompt texts are returned ONLY in the second element for trusted execution
    and are never embedded in a public workflow document. Execution
    and reconciliation use version 2 so budgets are part of replay identity.
    """
    if type(workflow_version) is not int or workflow_version not in (1, 2, 3):
        _refuse("stage_projection_invalid", "workflow_version must be 1, 2 or 3.")
    norm_config = validate_stage_config(config)
    loaded = _coerce_loaded_overlay(overlay, overlay_dir=overlay_dir)
    overlay_applied = loaded is not None
    overlay_sha256 = loaded["overlay_sha256"] if loaded is not None else None
    ov_overrides = loaded["overrides"] if loaded is not None else {}
    ov_add = loaded["add"] if loaded is not None else []
    if routing is None:
        routing = CodeRouteOverrides.load(repository, stages=tuple(f"advisory-{spec['id']}" for spec in ov_add))


    if type(max_repairs) is not int or max_repairs < 0:
        _refuse("stage_projection_invalid", "max_repairs must be a non-negative integer.")
    routing = routing.with_limits(invocation)

    # Group advisory additions by their `before` built-in stage, preserving declaration order.
    adds_before: dict[str, list[dict[str, Any]]] = {name: [] for name in BUILTIN_STAGES}
    advice_providers: dict[str, list[str]] = {port: [] for port in ADVICE_CONSUMER_PORTS}
    for spec in ov_add:
        adds_before[spec["before"]].append(spec)
        advice_providers[spec["deliver_to"]].append(spec["id"])

    stages_public: list[dict[str, Any]] = []
    runtime_prompts: dict[str, dict[str, Any]] = {}
    seq_order = 0

    for builtin_name in BUILTIN_STAGES:
        for spec in adds_before[builtin_name]:
            seq_order += 1
            sid = spec["id"]
            resolved_r, r_source = _resolve_route_spec(
                norm_config,
                stage_label=sid,
                route_spec=spec["route"],
                default_to_stage_override=None,
                available_routes=available_routes,
                required_capabilities=("structured_output",),
                routing=routing,
                launches=1 + max_repairs if builtin_name == "SelfReviewer" else 1,
            )
            public_route = _format_public_route(resolved_r, r_source, show_native_preview=workflow_version == 3)
            producers_ordered: list[str] = []
            for port in spec["reads"]:
                prod = AVAILABLE_PORTS[port]["producer"]
                if prod not in producers_ordered:
                    producers_ordered.append(prod)
            stages_public.append({
                "id": sid,
                "kind": ADVISORY_KIND,
                "order": seq_order,
                "mandatory": not spec["optional"],
                "optional": spec["optional"],
                "before": builtin_name,
                "role": spec["role"],
                "reads": list(spec["reads"]),
                "emits": [spec["deliver_to"]],
                "deliver_to": spec["deliver_to"],
                "accepts_advice_port": None,
                "depends_on": producers_ordered,
                "prompt_source": spec["prompt_source"],
                "prompt_version": spec["prompt_version"],
                "prompt_sha256": spec["prompt_sha256"],
                "required_capabilities": ["structured_output"],
                "allowed_effects": ["read_only"],
                "route": public_route,
                "qualified_skills": copy.deepcopy(spec["qualified_skills"]),
            })
            runtime_prompts[sid] = {
                "prompt_source": spec["prompt_source"],
                "prompt_version": spec["prompt_version"],
                "prompt_sha256": spec["prompt_sha256"],
                "prompt_text": spec["prompt_text"],
                "resolved_route": {
                    **resolved_r,
                    "stage": sid,
                    "source": r_source,
                    "qualified_skills": copy.deepcopy(spec["qualified_skills"]),
                    "prompt_version": spec["prompt_version"],
                    "requested_route": {
                        **resolved_r["requested_route"],
                        "source": r_source,
                    },
                },
            }

        seq_order += 1
        base_spec = BUILTIN_STAGE_SPECS[builtin_name]
        ov = ov_overrides.get(builtin_name, {})
        req_caps = tuple(base_spec["required_capabilities"])
        resolved_r, r_source = _resolve_route_spec(
            norm_config,
            stage_label=builtin_name,
            route_spec=ov.get("route"),
            default_to_stage_override=builtin_name,
            available_routes=available_routes,
            required_capabilities=req_caps,
            routing=routing,
            launches=1 if builtin_name == "ImplementationPlanner" else 1 + max_repairs,
        )
        public_route = _format_public_route(resolved_r, r_source, show_native_preview=workflow_version == 3)

        prompt_source = ov.get("prompt_source", base_spec["prompt_source"])
        prompt_text = ov.get("prompt_text", BUILTIN_STAGE_PROMPTS[builtin_name])
        prompt_sha256 = ov.get("prompt_sha256", base_spec["prompt_sha256"])
        prompt_version = ov.get(
            "prompt_version",
            norm_config["prompt_versions"].get(builtin_name, base_spec["prompt_version"]),
        )
        skills = copy.deepcopy(
            ov["qualified_skills"]
            if "qualified_skills" in ov
            else norm_config["qualified_skills"].get(builtin_name, [])
        )
        advice_port = base_spec["accepts_advice_port"]
        deps = list(_BUILTIN_REQUIRED_UPSTREAMS[builtin_name])
        for adv_id in advice_providers.get(advice_port, []):
            if adv_id not in deps:
                deps.append(adv_id)

        stages_public.append({
            "id": builtin_name,
            "kind": "builtin",
            "order": seq_order,
            "mandatory": True,
            "optional": False,
            "before": None,
            "role": base_spec["role"],
            "reads": list(base_spec["reads"]),
            "emits": list(base_spec["emits"]),
            "deliver_to": None,
            "accepts_advice_port": advice_port,
            "depends_on": deps,
            "prompt_source": prompt_source,
            "prompt_version": prompt_version,
            "prompt_sha256": prompt_sha256,
            "required_capabilities": list(req_caps),
            "allowed_effects": list(base_spec["allowed_effects"]),
            "route": public_route,
            "qualified_skills": skills,
        })
        runtime_prompts[builtin_name] = {
            "prompt_source": prompt_source,
            "prompt_version": prompt_version,
            "prompt_sha256": prompt_sha256,
            "prompt_text": prompt_text,
            "resolved_route": {
                **resolved_r,
                "stage": builtin_name,
                "source": r_source,
                "qualified_skills": copy.deepcopy(skills),
                "prompt_version": prompt_version,
                "requested_route": {
                    **resolved_r["requested_route"],
                    "source": r_source,
                },
            },
        }

    body: dict[str, Any] = {
        "schema": EFFECTIVE_WORKFLOW_SCHEMA_V3 if workflow_version == 3 else EFFECTIVE_WORKFLOW_SCHEMA_V2,
        "recipe": DEFAULT_RECIPE_ID,
        "overlay_applied": overlay_applied,
        "overlay_sha256": overlay_sha256,
        "stages": stages_public,
        "invariants": {
            "calls_performed": 0,
            "workspace_mutated": False,
            "dynamic_code_loaded": False,
            "fallback_used": False,
        },
    }
    if workflow_version == 1:
        body = _workflow_body_v1(body)
    effective = {
        **body,
        "effective_workflow_digest": digest(body, exclude_digest=False),
    }
    _validate_schema(f"effective-workflow-v{workflow_version}.schema.json", effective, code="persona_overlay_invalid")
    return effective, runtime_prompts


def resolve_effective_workflow(
    config: dict[str, Any],
    *,
    overlay: dict[str, Any] | str | Path | None = None,
    overlay_dir: str | Path | None = None,
    available_routes: Any = None,
    repository: str | Path | None = None,
    invocation: dict[str, int] | None = None,
    max_repairs: int = 1,
    workflow_version: int = 1,
) -> dict[str, Any]:
    """Keep the original shape for non-held routes; refuse held native previews outside v3."""
    effective, runtime_prompts = resolve_effective_workflow_runtime(
        config,
        overlay=overlay,
        overlay_dir=overlay_dir,
        available_routes=available_routes,
        repository=repository,
        invocation=invocation, max_repairs=max_repairs,
        workflow_version=workflow_version,
    )
    if workflow_version != 3 and any(
        entry["resolved_route"].get("cli_live_admission") == "held"
        for entry in runtime_prompts.values()
    ):
        _refuse(
            "stage_projection_invalid",
            "Held native CLI preview routes cannot be explained in workflow_version 1 or 2; use workflow_version=3 (--workflow-version 3).",
        )
    return effective


def explain_staged_workflow(
    config: dict[str, Any],
    *,
    overlay: dict[str, Any] | str | Path | None = None,
    overlay_dir: str | Path | None = None,
    available_routes: Any = None,
    repository: str | Path | None = None,
    invocation: dict[str, int] | None = None,
    max_repairs: int = 1,
    workflow_version: int = 1,
) -> dict[str, Any]:
    """Offline, zero-call, zero-write inspection of the effective staged workflow."""
    return resolve_effective_workflow(
        config,
        overlay=overlay,
        overlay_dir=overlay_dir,
        available_routes=available_routes,
        repository=repository,
        invocation=invocation, max_repairs=max_repairs,
        workflow_version=workflow_version,
    )


def _is_interface_step(step: dict[str, Any]) -> bool:
    haystack = " ".join([
        str(step.get("description", "")),
        " ".join(str(p) for p in step.get("target_paths", [])),
    ])
    return bool(_INTERFACE_TERM_RE.search(haystack))


def project_advisory_reads(
    port_names: list[str] | tuple[str, ...],
    *,
    prepared_task: dict[str, Any],
    source_snippets: list[dict[str, Any]] | None = None,
    implementation_plan: dict[str, Any] | None = None,
    worker_proposal: dict[str, Any] | None = None,
    actual_diff: str | None = None,
    candidate_commit: str | None = None,
    claimed_outcomes: list[dict[str, str] | str] | tuple[dict[str, str] | str, ...] | None = None,
    claimed_effects: list[dict[str, str] | str] | tuple[dict[str, str] | str, ...] | None = None,
    claimed_checks: list[dict[str, str] | str] | tuple[dict[str, str] | str, ...] | None = None,
) -> dict[str, Any]:
    """Deterministically project only allowlisted typed fields for requested ports.

    Unknown ports fail closed with ``persona_port_unknown``. Undeclared extra
    keys on upstream artifacts (such as sentinel fields or raw transcripts) are
    dropped and never copied into the output.
    """
    if type(port_names) not in (list, tuple) or not port_names:
        _refuse("persona_overlay_invalid", "port_names must be a non-empty list of port names.", exit_code=2)
    seen: set[str] = set()
    ordered_ports: list[str] = []
    for port in port_names:
        if type(port) is not str or port not in AVAILABLE_PORTS:
            _refuse("persona_port_unknown", f"Unknown port {port!r}.", exit_code=2)
        if port in seen:
            _refuse("persona_overlay_invalid", f"Duplicate port {port!r} in port_names.", exit_code=2)
        seen.add(port)
        ordered_ports.append(port)

    if type(prepared_task) is not dict or prepared_task.get("schema") != PREPARED_TASK_SCHEMA:
        _refuse("stage_projection_invalid", f"prepared_task must have schema {PREPARED_TASK_SCHEMA!r}.", exit_code=2)

    projected: dict[str, Any] = {}
    for port in ordered_ports:
        if port == "prepared.task":
            projected[port] = {
                "story_id": _nonempty_str(prepared_task.get("story_id"), "prepared_task.story_id"),
                "story_revision": int(prepared_task.get("story_revision", 1)),
                "goal": _nonempty_str(prepared_task.get("goal"), "prepared_task.goal"),
                "non_goals": _nonempty_str_list(prepared_task.get("non_goals", []), "prepared_task.non_goals", allow_empty=True),
                "constraints": _nonempty_str_list(prepared_task.get("constraints", []), "prepared_task.constraints", allow_empty=True),
                "data_restrictions": _nonempty_str_list(prepared_task.get("data_restrictions", []), "prepared_task.data_restrictions", allow_empty=True),
            }
        elif port == "prepared.acceptance":
            projected[port] = {
                "acceptance_criteria": _nonempty_str_list(prepared_task.get("acceptance_criteria"), "prepared_task.acceptance_criteria"),
                "developer_checks": _nonempty_str_list(prepared_task.get("developer_checks", []), "prepared_task.developer_checks", allow_empty=True),
            }
        elif port == "prepared.scope":
            projected[port] = {
                "permitted_write_scope": [_norm_rel(p, "prepared_task.permitted_write_scope", reject_root=True) for p in _nonempty_str_list(prepared_task.get("permitted_write_scope"), "prepared_task.permitted_write_scope")],
                "read_scope": [_norm_rel(p, "prepared_task.read_scope") for p in _nonempty_str_list(prepared_task.get("read_scope", []), "prepared_task.read_scope", allow_empty=True)],
                "permitted_effects": _nonempty_str_list(prepared_task.get("permitted_effects", []), "prepared_task.permitted_effects", allow_empty=True),
            }
        elif port == "source.snippets":
            projected[port] = _normalize_snippets(source_snippets or [], "source_snippets")
        elif port in ("plan.steps", "plan.interface_steps", "plan.checks", "plan.questions"):
            if type(implementation_plan) is not dict:
                _refuse("stage_projection_invalid", f"Port {port!r} requires implementation_plan.", exit_code=2)
            raw_steps = implementation_plan.get("steps")
            if type(raw_steps) is not list:
                _refuse("stage_projection_invalid", "implementation_plan.steps must be a list.", exit_code=2)
            clean_steps: list[dict[str, Any]] = []
            for idx, step in enumerate(raw_steps):
                if type(step) is not dict:
                    _refuse("stage_projection_invalid", f"implementation_plan.steps[{idx}] must be an object.", exit_code=2)
                order_val = step.get("order")
                if type(order_val) is not int or order_val < 1:
                    _refuse("stage_projection_invalid", f"implementation_plan.steps[{idx}].order must be an integer >= 1.", exit_code=2)
                clean_steps.append({
                    "step_id": _nonempty_str(step.get("step_id"), f"implementation_plan.steps[{idx}].step_id"),
                    "order": order_val,
                    "description": _nonempty_str(step.get("description"), f"implementation_plan.steps[{idx}].description"),
                    "target_paths": [_norm_rel(p, f"implementation_plan.steps[{idx}].target_paths", reject_root=True) for p in _nonempty_str_list(step.get("target_paths"), f"implementation_plan.steps[{idx}].target_paths")],
                    "verification_checks": _nonempty_str_list(step.get("verification_checks", []), f"implementation_plan.steps[{idx}].verification_checks", allow_empty=True),
                })
            if port == "plan.steps":
                projected[port] = clean_steps
            elif port == "plan.interface_steps":
                projected[port] = [s for s in clean_steps if _is_interface_step(s)]
            elif port == "plan.checks":
                all_checks = sorted({chk for s in clean_steps for chk in s["verification_checks"]})
                scope_summary = [
                    _norm_rel(p, "implementation_plan.scope_summary", reject_root=True)
                    for p in _nonempty_str_list(implementation_plan.get("scope_summary", []), "implementation_plan.scope_summary", allow_empty=True)
                ]
                risks = implementation_plan.get("risks", [])
                if type(risks) is not list or any(type(r) is not str for r in risks):
                    _refuse("stage_projection_invalid", "implementation_plan.risks must be a list of strings.", exit_code=2)
                projected[port] = {
                    "verification_checks": all_checks,
                    "scope_summary": scope_summary,
                    "risks": list(risks),
                }
            else:
                risks = implementation_plan.get("risks", [])
                if type(risks) is not list or any(type(r) is not str for r in risks):
                    _refuse("stage_projection_invalid", "implementation_plan.risks must be a list of strings.", exit_code=2)
                questions = implementation_plan.get("questions", [])
                if type(questions) is not list or any(type(q) is not str for q in questions):
                    _refuse("stage_projection_invalid", "implementation_plan.questions must be a list of strings.", exit_code=2)
                projected[port] = {
                    "risks": list(risks),
                    "questions": list(questions),
                }
        elif port == "coder.proposal":
            if type(worker_proposal) is not dict:
                _refuse("stage_projection_invalid", "Port 'coder.proposal' requires worker_proposal.", exit_code=2)
            raw_refs = worker_proposal.get("patch_refs", [])
            if type(raw_refs) is not list:
                _refuse("stage_projection_invalid", "worker_proposal.patch_refs must be a list.", exit_code=2)
            clean_refs: list[dict[str, str]] = []
            for idx, ref in enumerate(raw_refs):
                if type(ref) is not dict:
                    _refuse("stage_projection_invalid", f"worker_proposal.patch_refs[{idx}] must be an object.", exit_code=2)
                entry_ref: dict[str, str] = {
                    "ref_id": _nonempty_str(ref.get("ref_id"), f"patch_refs[{idx}].ref_id"),
                    "sha256": _nonempty_str(ref.get("sha256"), f"patch_refs[{idx}].sha256"),
                }
                if "path" in ref:
                    entry_ref["path"] = _norm_rel(ref["path"], f"patch_refs[{idx}].path")
                clean_refs.append(entry_ref)
            projected[port] = {
                "plan_digest": _nonempty_str(worker_proposal.get("plan_digest"), "worker_proposal.plan_digest"),
                "selected_step_ids": _nonempty_str_list(worker_proposal.get("selected_step_ids", []), "worker_proposal.selected_step_ids", allow_empty=True),
                "changed_paths": [_norm_rel(p, "worker_proposal.changed_paths", reject_root=True) for p in _nonempty_str_list(worker_proposal.get("changed_paths", []), "worker_proposal.changed_paths", allow_empty=True)],
                "patch_refs": clean_refs,
                "summary": _nonempty_str(worker_proposal.get("summary"), "worker_proposal.summary"),
            }
        elif port == "coder.diff":
            if type(actual_diff) is not str:
                _refuse("stage_projection_invalid", "Port 'coder.diff' requires actual_diff string.", exit_code=2)
            projected[port] = {
                "candidate_commit": candidate_commit if type(candidate_commit) is str and candidate_commit else None,
                "actual_diff": actual_diff,
                "actual_diff_sha256": _sha256_text(actual_diff),
            }
        elif port == "coder.claims":
            projected[port] = {
                "claimed_outcomes": _normalize_claims(claimed_outcomes or [], "claimed_outcomes", frozenset({"criterion_id", "claim", "evidence_ref"}), "claim"),
                "claimed_effects": _normalize_claims(claimed_effects or [], "claimed_effects", frozenset({"effect", "target", "status"}), "effect"),
                "claimed_checks": _normalize_claims(claimed_checks or [], "claimed_checks", frozenset({"check_id", "claim", "evidence_ref"}), "check_id"),
                "claims_are_evidence": False,
            }
    return projected
