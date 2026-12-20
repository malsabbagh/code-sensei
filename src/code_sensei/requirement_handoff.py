"""Opt-in requirement-driven story handoff profile without preselected output hashes (Code #101).

Preserves ``manager_handoff.py`` (pinned-hash fixture) intact. This separately
versioned profile (``code-sensei.requirement-handoff/1``) binds requirements,
allowed paths, regular-file rules, model/tool profile, developer checks, and
single-submission limits before execution; computes observed postimage hashes
only after implementation; and settles solely against an independent story Review.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
import uuid
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any

from jsonschema import Draft202012Validator

from . import __version__
from .errors import CodeSenseiError
from .validation import canonical_bytes, digest, loads
from .workspace import git

PROFILE_SCHEMA = "code-sensei.requirement-handoff/1"
POLICY_SCHEMA = "code-sensei.requirement-handoff-policy/1"
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_ADMIT_KEYS = frozenset({"expectations", "expected_hashes", "expected_postimages", "answer_patch", "expected_files"})
_SUPPORTED_FILE_OPS = ("add", "modify")
_REJECTED_FILE_OPS = ("delete", "rename", "copy", "symlink", "mode_change")
_REGULAR_MODES = frozenset({"100644", "100755"})
_SETTING_PREFIX = "requirement-handoff-v1:"
_SETTING_OP_PREFIX = "requirement-handoff-op:"
_ADMIT_REQUIRED = frozenset({
    "run_id",
    "operation_key",
    "workflow_id",
    "story_id",
    "story_revision",
    "task_id",
    "handoff_id",
    "repository",
    "base_commit",
    "allowed_paths",
    "criteria",
    "permitted_effects",
    "developer_checks",
    "policy_sha256",
    "authority_refs",
    "model_profile",
    "limits",
})
_ADMIT_OPTIONAL = frozenset({"evidence_mode"})
_ALLOWED_LIMIT_KEYS = frozenset({"max_submissions"})
_REVIEW_KEYS = frozenset({
    "review_receipt_sha256",
    "result_sha256",
    "outcome_sha256",
    "settlement_target",
    "coverage_complete",
    "unresolved_blocking_findings",
    "verdict",
    "covered_paths",
    "covered_hunks",
})
_FREEZE_REQUIRED = frozenset({
    "run_id",
    "operation_key",
    "commit",
    "proposal_sha256",
    "model_profile",
    "developer_check_results",
})
_FREEZE_OPTIONAL = frozenset({"proposal"})
_SETTLE_REQUIRED = frozenset({
    "run_id",
    "operation_key",
    "frozen_sha256",
    "base_commit",
    "commit",
    "diff_sha256",
    "story_id",
    "review",
})


def _refuse(code: str, message: str, exit_code: int = 3) -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code)


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _nonempty_str(value: Any, field: str) -> str:
    if type(value) is not str or not value.strip():
        _refuse("requirement_handoff_invalid", f"{field} must be a non-empty string.", exit_code=2)
    return value


def _hex(value: Any, pattern: re.Pattern[str], field: str) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        _refuse("requirement_handoff_invalid", f"{field} has an invalid digest format.", exit_code=2)
    return value


def _str_list(value: Any, field: str, *, allow_empty: bool = False) -> list[str]:
    if type(value) is not list or (not allow_empty and not value) or any(type(item) is not str or not item.strip() for item in value):
        _refuse("requirement_handoff_invalid", f"{field} must be a list of non-empty strings.", exit_code=2)
    return list(value)


def _norm_rel(path: str, *, reject_root: bool = False) -> str:
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        _refuse("requirement_handoff_invalid", f"Unsafe relative path: {path!r}.", exit_code=2)
    posix = PurePosixPath(path)
    if posix.is_absolute() or ".." in posix.parts:
        _refuse("requirement_handoff_invalid", f"Path escapes repository root: {path!r}.", exit_code=2)
    normalized = posix.as_posix().rstrip("/")
    if not normalized or (reject_root and normalized == "."):
        _refuse("requirement_handoff_invalid", f"Overbroad or empty path is not allowed: {path!r}.", exit_code=2)
    return normalized


def _path_allowed(rel_path: str, allowed_prefixes: list[str]) -> bool:
    for prefix in allowed_prefixes:
        if prefix and prefix != "." and (rel_path == prefix or rel_path.startswith(prefix + "/")):
            return True
    return False


@functools.lru_cache(maxsize=None)
def _schema() -> dict[str, Any]:
    raw = resources.files("code_sensei.resources").joinpath("schemas", "v2.12", "requirement-handoff.schema.json").read_text(encoding="utf-8")
    doc = json.loads(raw)
    Draft202012Validator.check_schema(doc)
    return doc


def _validate_record(record: dict[str, Any]) -> dict[str, Any]:
    Draft202012Validator(_schema()).validate(record)
    return record


def requirement_policy() -> dict[str, Any]:
    """Describe this opt-in requirement-driven handoff profile without opening State."""
    return {
        "schema": POLICY_SCHEMA,
        "version": __version__,
        "profile": PROFILE_SCHEMA,
        "preselected_hashes": False,
        "supported_file_ops": list(_SUPPORTED_FILE_OPS),
        "rejected_file_ops": list(_REJECTED_FILE_OPS),
        "route_modes": ["deterministic_local", "live_provider"],
        "silent_fallback": False,
        "dispatch_authorized": False,
    }


def _phase_key(run_id: str, phase: str) -> str:
    return f"{_SETTING_PREFIX}{run_id}:{phase}"


def _load_phase(store: Any, run_id: str, phase: str) -> dict[str, Any] | None:
    ref = store.setting(_phase_key(run_id, phase))
    if ref is None:
        return None
    doc = loads(store.get_blob(ref["sha256"]))
    if doc.get("schema") != PROFILE_SCHEMA or doc.get("run_id") != run_id:
        _refuse("requirement_handoff_corrupt", "Persisted requirement handoff failed integrity checks.")
    return _validate_record(doc)


def _save_phase(store: Any, run_id: str, phase: str, record: dict[str, Any], *, op_key: str | None = None, req_digest: str | None = None) -> dict[str, Any]:
    _validate_record(record)
    blob = store.put_blob(canonical_bytes(record), media_type="application/json")
    ref_json = canonical_bytes({"sha256": blob["sha256"], "request_digest": req_digest}).decode()
    with store.transaction() as db:
        existing = db.execute("SELECT document FROM settings WHERE name=?", (_phase_key(run_id, phase),)).fetchone()
        if existing is not None:
            prior_ref = loads(existing[0])
            prior_doc = loads(store.get_blob(prior_ref["sha256"]))
            if req_digest is not None and prior_ref.get("request_digest") != req_digest:
                _refuse("requirement_handoff_conflict", f"Phase {phase!r} for run {run_id!r} already bound to different inputs.")
            if req_digest is None and canonical_bytes(prior_doc) != canonical_bytes(record):
                _refuse("requirement_handoff_conflict", f"Phase {phase!r} for run {run_id!r} already bound to different bytes.")
            return _validate_record(prior_doc)
        if op_key is not None:
            op_cur = db.execute(
                "INSERT OR IGNORE INTO settings VALUES (?,?)",
                (_SETTING_OP_PREFIX + op_key, canonical_bytes({"run_id": run_id}).decode()),
            )
            if op_cur.rowcount == 0:
                op_row = db.execute("SELECT document FROM settings WHERE name=?", (_SETTING_OP_PREFIX + op_key,)).fetchone()
                op_doc = loads(op_row[0])
                if op_doc.get("run_id") != run_id:
                    _refuse("requirement_handoff_conflict", f"operation_key {op_key!r} is already bound to another run.")
        ins = db.execute("INSERT OR IGNORE INTO settings VALUES (?,?)", (_phase_key(run_id, phase), ref_json))
        if ins.rowcount == 0:
            existing = db.execute("SELECT document FROM settings WHERE name=?", (_phase_key(run_id, phase),)).fetchone()
            prior_ref = loads(existing[0])
            prior_doc = loads(store.get_blob(prior_ref["sha256"]))
            if req_digest is not None and prior_ref.get("request_digest") != req_digest:
                _refuse("requirement_handoff_conflict", f"Phase {phase!r} for run {run_id!r} already bound to different inputs.")
            if req_digest is None and canonical_bytes(prior_doc) != canonical_bytes(record):
                _refuse("requirement_handoff_conflict", f"Phase {phase!r} for run {run_id!r} already bound to different bytes.")
            return _validate_record(prior_doc)
    return record


def _attempts_key(run_id: str) -> str:
    return f"{_SETTING_PREFIX}{run_id}:freeze-attempts"


def _read_attempts(store: Any, run_id: str) -> int:
    row = store.setting(_attempts_key(run_id))
    if row is None:
        return 0
    count = row.get("count")
    if type(count) is not int or count < 0:
        _refuse("requirement_handoff_corrupt", "Persisted freeze-attempt counter is invalid.")
    return count


def _reserve_freeze_attempt(
    store: Any,
    run_id: str,
    op_key: str,
    req_digest: str,
    model_profile: dict[str, Any],
    commit: str,
) -> tuple[dict[str, Any] | None, dict[str, Any], int]:
    """Atomically check replay/limits and durably consume one submission before inspecting Git."""
    with store.transaction() as db:
        freeze_row = db.execute("SELECT document FROM settings WHERE name=?", (_phase_key(run_id, "freeze"),)).fetchone()
        if freeze_row is not None:
            prior_ref = loads(freeze_row[0])
            prior_doc = _validate_record(loads(store.get_blob(prior_ref["sha256"])))
            if prior_ref.get("request_digest") != req_digest:
                _refuse("requirement_handoff_conflict", f"Phase 'freeze' for run {run_id!r} already bound to different inputs.")
            return prior_doc, prior_doc, int(prior_doc["submissions"])

        admit_row = db.execute("SELECT document FROM settings WHERE name=?", (_phase_key(run_id, "admit"),)).fetchone()
        if admit_row is None:
            _refuse("requirement_handoff_not_found", f"No admitted requirement handoff for run {run_id!r}.")
        admitted_ref = loads(admit_row[0])
        admitted = _validate_record(loads(store.get_blob(admitted_ref["sha256"])))
        if admitted["operation_key"] != op_key:
            _refuse("requirement_handoff_conflict", "Freeze operation_key does not match admitted run.")
        if model_profile != admitted["model_profile"]:
            _refuse("model_profile_changed", "Freeze model_profile does not match admitted model_profile.")

        attempt_row = db.execute("SELECT document FROM settings WHERE name=?", (_attempts_key(run_id),)).fetchone()
        prior_count = loads(attempt_row[0]).get("count", 0) if attempt_row is not None else 0
        if type(prior_count) is not int or prior_count < 0:
            _refuse("requirement_handoff_corrupt", "Persisted freeze-attempt counter is invalid.")
        if prior_count >= admitted["max_submissions"]:
            _refuse("submission_limit_exceeded", "Approved submission limit already exhausted.")
        next_count = prior_count + 1
        payload = canonical_bytes({"count": next_count, "last_commit": commit, "last_request_digest": req_digest}).decode()
        db.execute(
            "INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
            (_attempts_key(run_id), payload),
        )
        return None, admitted, next_count


def _require_review_blob(store: Any, sha256: str, field: str) -> bytes:
    try:
        return store.get_blob(sha256)
    except CodeSenseiError as exc:
        _refuse("review_evidence_missing", f"Retained review artifact {field} ({sha256}) is missing or failed integrity checks.")
        raise exc  # pragma: no cover


def _verify_retained_review(store: Any, frozen: dict[str, Any], rev: dict[str, Any], expected_target: str) -> None:
    """Bind settlement review hashes to retained ReviewSensei artifacts and the frozen candidate."""
    if set(rev) != _REVIEW_KEYS:
        extra = sorted(set(rev) - _REVIEW_KEYS)
        missing = sorted(_REVIEW_KEYS - set(rev))
        _refuse("requirement_handoff_invalid", f"Invalid review keys (missing={missing}, unexpected={extra}).", exit_code=2)
    receipt_sha = _hex(rev["review_receipt_sha256"], _HEX64, "review.review_receipt_sha256")
    result_sha = _hex(rev["result_sha256"], _HEX64, "review.result_sha256")
    outcome_sha = _hex(rev["outcome_sha256"], _HEX64, "review.outcome_sha256")
    if rev["settlement_target"] != expected_target:
        _refuse("review_scope_mismatch", f"Story settlement requires settlement_target={expected_target!r}, got {rev.get('settlement_target')!r}.")
    if rev["coverage_complete"] is not True or rev["unresolved_blocking_findings"] != 0 or rev["verdict"] != "approved":
        _refuse("review_not_approved", "Independent story Review requires complete coverage, zero blocking findings, and approved verdict.")
    covered_paths = rev["covered_paths"]
    if type(covered_paths) is not list or any(type(p) is not str or not p.strip() for p in covered_paths):
        _refuse("requirement_handoff_invalid", "review.covered_paths must be a list of non-empty strings.", exit_code=2)
    if len(set(covered_paths)) != len(covered_paths):
        _refuse("review_coverage_mismatch", "review.covered_paths contains duplicate entries.")
    covered_hunks = rev["covered_hunks"]
    if type(covered_hunks) is not int or covered_hunks < 1:
        _refuse("requirement_handoff_invalid", "review.covered_hunks must be an integer >= 1.", exit_code=2)
    if sorted(covered_paths) != sorted(frozen["changed_paths"] or []):
        _refuse("review_coverage_mismatch", "Review covered_paths do not match the frozen candidate paths.")

    receipt_raw = _require_review_blob(store, receipt_sha, "review_receipt_sha256")
    result_raw = _require_review_blob(store, result_sha, "result_sha256")
    outcome_raw = _require_review_blob(store, outcome_sha, "outcome_sha256")

    try:
        receipt_doc = loads(receipt_raw)
    except Exception:
        _refuse("review_evidence_invalid", "Retained review receipt is not valid canonical JSON.")
    if type(receipt_doc) is not dict or receipt_doc.get("schema") != "sensei.review/1.0":
        _refuse("review_evidence_invalid", "Retained review receipt must be a sensei.review/1.0 envelope.")
    if receipt_doc.get("result_sha256") != result_sha or receipt_doc.get("outcome_sha256") != outcome_sha:
        _refuse("review_evidence_mismatch", "Retained review receipt result/outcome digests do not match settlement request.")

    cand = receipt_doc.get("candidate")
    if (
        type(cand) is not dict
        or cand.get("base_sha") != frozen["base_commit"]
        or cand.get("merge_base_sha") != frozen["base_commit"]
        or cand.get("head_sha") != frozen["commit"]
        or cand.get("diff_sha256") != frozen["diff_sha256"]
        or receipt_doc.get("policy_sha256") != frozen["policy_sha256"]
    ):
        _refuse("review_subject_mismatch", "Retained review receipt candidate does not match the frozen commit/base/diff/policy.")
    repo_path = Path(frozen["repository"])
    if not repo_path.is_dir():
        _refuse("review_subject_mismatch", "Frozen repository directory is missing; cannot verify reviewed tree.")
    resolved_tree = git(repo_path, "rev-parse", f"{cand['head_sha']}^{{tree}}", failure_code="review_subject_mismatch")
    if resolved_tree != frozen["tree"]:
        _refuse("review_subject_mismatch", "Reviewed commit tree does not match the frozen candidate tree.")

    ver = receipt_doc.get("verification")
    if (
        receipt_doc.get("exit_code") != 0
        or receipt_doc.get("verdict") != "approved"
        or receipt_doc.get("coverage_complete") is not True
        or receipt_doc.get("recovery_state") != "none"
        or receipt_doc.get("effect_certainty") not in ("confirmed", "none")
        or receipt_doc.get("publication_status") == "unknown"
        or (receipt_doc.get("effect_certainty") == "none" and receipt_doc.get("publication_status") == "published")
        or (receipt_doc.get("effect_certainty") == "confirmed" and receipt_doc.get("publication_status") == "not_requested")
        or type(ver) is not dict
        or ver.get("status") != "verified"
        or ver.get("unresolved_blocking") != 0
    ):
        _refuse("review_not_approved", "Retained review receipt is not a verified, settled approval.")

    rc_paths = receipt_doc.get("covered_paths")
    rc_hunks = receipt_doc.get("covered_hunks")
    if (
        type(rc_paths) is not list
        or len(set(rc_paths)) != len(rc_paths)
        or sorted(rc_paths) != sorted(frozen["changed_paths"] or [])
        or type(rc_hunks) is not int
        or rc_hunks != covered_hunks
    ):
        _refuse("review_coverage_mismatch", "Retained review receipt coverage does not match settlement request or frozen paths.")

    try:
        result_doc = loads(result_raw)
    except Exception:
        _refuse("review_evidence_invalid", "Retained review result is not valid canonical JSON.")
    if type(result_doc) is not dict or result_doc.get("commit") != frozen["commit"]:
        _refuse("review_subject_mismatch", "Retained review result does not bind the frozen commit.")
    if "diff_sha256" in result_doc and result_doc["diff_sha256"] != frozen["diff_sha256"]:
        _refuse("review_subject_mismatch", "Retained review result diff_sha256 does not match the frozen candidate.")

    try:
        outcome_doc = loads(outcome_raw)
    except Exception:
        _refuse("review_evidence_invalid", "Retained review outcome is not valid canonical JSON.")
    if type(outcome_doc) is not dict:
        _refuse("review_evidence_invalid", "Retained review outcome must be a JSON object.")
    if "commit" in outcome_doc and outcome_doc["commit"] != frozen["commit"]:
        _refuse("review_subject_mismatch", "Retained review outcome commit does not match the frozen candidate.")
    for exit_key in ("exit_code", "exit"):
        if exit_key in outcome_doc and outcome_doc[exit_key] != 0:
            _refuse("review_not_approved", f"Retained review outcome recorded non-zero {exit_key}.")


def _validate_model_profile(value: Any) -> dict[str, Any]:
    if type(value) is not dict or set(value) != {"provider", "model", "tool_profile", "route_mode"}:
        _refuse("requirement_handoff_invalid", "model_profile must specify provider, model, tool_profile, and route_mode.", exit_code=2)
    if value["route_mode"] not in ("deterministic_local", "live_provider"):
        _refuse("requirement_handoff_invalid", "Unsupported model_profile.route_mode.", exit_code=2)
    return {
        "provider": _nonempty_str(value["provider"], "model_profile.provider"),
        "model": _nonempty_str(value["model"], "model_profile.model"),
        "tool_profile": _nonempty_str(value["tool_profile"], "model_profile.tool_profile"),
        "route_mode": value["route_mode"],
    }


def _verify_git_base(repository: str, base_commit: str) -> str:
    repo = Path(repository)
    if not repo.is_absolute() or not repo.is_dir():
        _refuse("stale_base", "repository must be an existing absolute directory.")
    resolved = git(repo, "rev-parse", f"{base_commit}^{{commit}}", failure_code="stale_base")
    if resolved != base_commit:
        _refuse("stale_base", "base_commit did not resolve to the exact requested commit.")
    return str(repo.resolve(strict=True))


def _verify_and_extract_changes(repository: str, base_commit: str, commit: str, allowed_paths: list[str]) -> tuple[str, str, list[str], dict[str, str]]:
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
            _refuse("unsupported_file_operation", f"Unsupported file change status {code!r}; only add/modify regular files allowed.")
        if idx + 1 >= len(tokens):
            _refuse("candidate_diff_failed", "Malformed git diff --name-status output.")
        rel = _norm_rel(tokens[idx + 1].decode("utf-8"))
        if not _path_allowed(rel, allowed_paths):
            _refuse("unauthorized_edit", f"Changed path {rel!r} is outside allowed_paths.")
        changed_paths.append(rel)
        idx += 2
    if not changed_paths:
        _refuse("empty_candidate", "Candidate commit introduces no file changes relative to base_commit.")

    # Verify committed modes and compute observed postimage hashes from Git blobs.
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


def admit_requirement_handoff(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Bind a requirement-driven story handoff before dispatch without preselected hashes."""
    if type(request) is not dict:
        _refuse("requirement_handoff_invalid", "Admission request must be a JSON object.", exit_code=2)
    forbidden = sorted(set(request) & _FORBIDDEN_ADMIT_KEYS)
    if forbidden:
        _refuse("preselected_hashes_forbidden", f"Preselected output fields are forbidden: {forbidden}.")
    extra = set(request) - (_ADMIT_REQUIRED | _ADMIT_OPTIONAL)
    missing = _ADMIT_REQUIRED - set(request)
    if missing or extra:
        _refuse("requirement_handoff_invalid", f"Invalid admission keys (missing={sorted(missing)}, unexpected={sorted(extra)}).", exit_code=2)

    run_id = _nonempty_str(request["run_id"], "run_id")
    if str(uuid.UUID(run_id)) != run_id:
        _refuse("requirement_handoff_invalid", "run_id must be a canonical UUID string.", exit_code=2)
    op_key = _nonempty_str(request["operation_key"], "operation_key")
    if type(request["story_revision"]) is not int or request["story_revision"] < 1:
        _refuse("requirement_handoff_invalid", "story_revision must be an integer >= 1.", exit_code=2)
    limits = request["limits"]
    if (
        type(limits) is not dict
        or set(limits) - _ALLOWED_LIMIT_KEYS
        or type(limits.get("max_submissions", 1)) is not int
        or limits.get("max_submissions", 1) < 1
    ):
        _refuse("requirement_handoff_invalid", "limits must only contain integer max_submissions >= 1.", exit_code=2)
    evidence_mode = request.get("evidence_mode", "fixture")
    if evidence_mode not in ("fixture", "actual"):
        _refuse("requirement_handoff_invalid", "evidence_mode must be 'fixture' or 'actual'.", exit_code=2)

    req_digest = digest(request)
    existing = _load_phase(store, run_id, "admit")
    if existing is not None:
        return _save_phase(store, run_id, "admit", existing, op_key=op_key, req_digest=req_digest) | {"replayed": True}

    base_commit = _hex(request["base_commit"], _HEX40, "base_commit")
    resolved_repo = _verify_git_base(_nonempty_str(request["repository"], "repository"), base_commit)
    allowed_paths = [_norm_rel(p, reject_root=True) for p in _str_list(request["allowed_paths"], "allowed_paths")]
    record: dict[str, Any] = {
        "schema": PROFILE_SCHEMA,
        "run_id": run_id,
        "operation_key": op_key,
        "workflow_id": _nonempty_str(request["workflow_id"], "workflow_id"),
        "story_id": _nonempty_str(request["story_id"], "story_id"),
        "story_revision": request["story_revision"],
        "task_id": _nonempty_str(request["task_id"], "task_id"),
        "handoff_id": _nonempty_str(request["handoff_id"], "handoff_id"),
        "state": "admitted",
        "evidence_mode": evidence_mode,
        "preselected_hashes": False,
        "independently_accepted": False,
        "publication": None,
        "submissions": 0,
        "max_submissions": int(limits.get("max_submissions", 1)),
        "repository": resolved_repo,
        "base_commit": base_commit,
        "allowed_paths": allowed_paths,
        "criteria": _str_list(request["criteria"], "criteria"),
        "permitted_effects": _str_list(request["permitted_effects"], "permitted_effects", allow_empty=True),
        "developer_checks": _str_list(request["developer_checks"], "developer_checks"),
        "policy_sha256": _hex(request["policy_sha256"], _HEX64, "policy_sha256"),
        "authority_refs": _str_list(request["authority_refs"], "authority_refs"),
        "model_profile": _validate_model_profile(request["model_profile"]),
        "commit": None,
        "tree": None,
        "proposal_sha256": None,
        "diff_sha256": None,
        "changed_paths": None,
        "observed_postimages": None,
        "developer_check_results": None,
        "frozen_sha256": None,
        "review": None,
    }
    saved = _save_phase(store, run_id, "admit", record, op_key=op_key, req_digest=req_digest)
    return saved | {"replayed": False}


def freeze_requirement_handoff(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Verify actual applied change, recompute postimage hashes, and freeze once."""
    if type(request) is not dict:
        _refuse("requirement_handoff_invalid", "Freeze request must be a JSON object.", exit_code=2)
    extra = set(request) - (_FREEZE_REQUIRED | _FREEZE_OPTIONAL)
    missing = _FREEZE_REQUIRED - set(request)
    if missing or extra:
        _refuse("requirement_handoff_invalid", f"Invalid freeze keys (missing={sorted(missing)}, unexpected={sorted(extra)}).", exit_code=2)

    run_id = _nonempty_str(request["run_id"], "run_id")
    op_key = _nonempty_str(request["operation_key"], "operation_key")
    model_profile = _validate_model_profile(request["model_profile"])
    commit = _hex(request["commit"], _HEX40, "commit")
    proposal_sha256 = _hex(request["proposal_sha256"], _HEX64, "proposal_sha256")
    req_digest = digest(request)
    replayed_doc, admitted, attempt_no = _reserve_freeze_attempt(
        store, run_id, op_key, req_digest, model_profile, commit,
    )
    if replayed_doc is not None:
        return replayed_doc | {"replayed": True}

    tree_sha, diff_sha256, changed_paths, postimages = _verify_and_extract_changes(
        admitted["repository"], admitted["base_commit"], commit, admitted["allowed_paths"],
    )
    if proposal_sha256 == diff_sha256:
        _refuse("digest_collision", "proposal_sha256 and diff_sha256 must remain distinct.")

    checks = request["developer_check_results"]
    if type(checks) is not list or not checks:
        _refuse("developer_checks_incomplete", "developer_check_results must be a non-empty list.")
    seen_checks: set[str] = set()
    normalized_checks: list[dict[str, Any]] = []
    for item in checks:
        if type(item) is not dict or set(item) != {"check_id", "passed", "evidence_sha256", "run_id", "commit", "tree"}:
            _refuse("requirement_handoff_invalid", "Malformed developer check result.", exit_code=2)
        cid = _nonempty_str(item["check_id"], "check_id")
        if cid in seen_checks:
            _refuse("requirement_handoff_invalid", f"Duplicate developer check {cid!r}.", exit_code=2)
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
    missing_checks = set(admitted["developer_checks"]) - seen_checks
    if missing_checks:
        _refuse("developer_checks_incomplete", f"Missing required developer check(s): {sorted(missing_checks)}.")

    frozen = dict(admitted)
    frozen.update(
        state="candidate_observed",
        independently_accepted=False,
        publication=None,
        submissions=attempt_no,
        commit=commit,
        tree=tree_sha,
        proposal_sha256=proposal_sha256,
        diff_sha256=diff_sha256,
        changed_paths=changed_paths,
        observed_postimages=postimages,
        developer_check_results=sorted(normalized_checks, key=lambda c: c["check_id"]),
        frozen_sha256=None,
        review=None,
    )
    frozen["frozen_sha256"] = digest({k: v for k, v in frozen.items() if k != "frozen_sha256"})
    saved = _save_phase(store, run_id, "freeze", frozen, op_key=op_key, req_digest=req_digest)
    return saved | {"replayed": False}


def settle_requirement_handoff(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Settle a frozen candidate strictly against an independent story Review (zero inference)."""
    if type(request) is not dict or set(request) != _SETTLE_REQUIRED:
        _refuse("requirement_handoff_invalid", "Settle request must contain exact required fields.", exit_code=2)
    run_id = _nonempty_str(request["run_id"], "run_id")
    op_key = _nonempty_str(request["operation_key"], "operation_key")
    req_digest = digest(request)
    prior_settle = _load_phase(store, run_id, "settle")
    if prior_settle is not None:
        return _save_phase(store, run_id, "settle", prior_settle, op_key=op_key, req_digest=req_digest) | {"replayed": True}

    frozen = _load_phase(store, run_id, "freeze")
    if frozen is None:
        _refuse("requirement_handoff_not_found", f"No frozen requirement handoff for run {run_id!r}.")
    if (
        request["operation_key"] != frozen["operation_key"]
        or request["frozen_sha256"] != frozen["frozen_sha256"]
        or request["base_commit"] != frozen["base_commit"]
        or request["commit"] != frozen["commit"]
        or request["diff_sha256"] != frozen["diff_sha256"]
        or request["story_id"] != frozen["story_id"]
    ):
        _refuse("requirement_handoff_conflict", "Settle request does not match the frozen candidate identity.")

    rev = request["review"]
    expected_target = f"journal:{frozen['story_id']}:review_candidate"
    if type(rev) is not dict:
        _refuse("requirement_handoff_invalid", "review must be a JSON object.", exit_code=2)
    _verify_retained_review(store, frozen, rev, expected_target)

    settled = dict(frozen)
    settled.update(
        state="accepted",
        independently_accepted=True,
        publication=None,
        review=dict(rev),
    )
    saved = _save_phase(store, run_id, "settle", settled, op_key=op_key, req_digest=req_digest)
    return saved | {"replayed": False}


def read_requirement_handoff(store: Any, *, run_id: str) -> dict[str, Any]:
    """Read back the latest durable phase for a run after restart without new inference."""
    run_id = _nonempty_str(run_id, "run_id")
    for phase in ("settle", "freeze", "admit"):
        doc = _load_phase(store, run_id, phase)
        if doc is not None:
            out = dict(doc)
            if phase == "admit":
                out["submissions"] = max(int(out["submissions"]), _read_attempts(store, run_id))
            return out
    _refuse("requirement_handoff_not_found", f"No requirement handoff found for run {run_id!r}.")


def handoff(store: Any, phase: str, *, request: dict[str, Any] | None = None, run_id: str | None = None) -> dict[str, Any]:
    if phase == "read":
        if not run_id:
            _refuse("invalid_cli", "requirement-handoff read requires --run-id.", exit_code=2)
        return read_requirement_handoff(store, run_id=run_id)
    if request is None:
        _refuse("invalid_cli", f"requirement-handoff {phase} requires --request.", exit_code=2)
    if phase == "admit":
        return admit_requirement_handoff(store, request)
    if phase == "freeze":
        return freeze_requirement_handoff(store, request)
    if phase == "settle":
        return settle_requirement_handoff(store, request)
    _refuse("invalid_cli", f"Unsupported requirement-handoff phase: {phase!r}.", exit_code=2)
