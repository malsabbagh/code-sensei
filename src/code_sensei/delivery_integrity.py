"""Delivery Integrity Reconciliation and CandidateHandoff/v1 (Code #135).

Produces closed, strict-JSON ``sensei.code.integrity-receipt/1.0`` and
``sensei.code.candidate-handoff/1.0`` documents reconciling a declared delivery
contract against trusted Git tree/status inventories, independently observed
operations/checks bound to exact commits and trees, and optional build or
candidate receipts.

Global invariants:
- Worker claims and model prose are never evidence.
- Method selection alone is never proof of execution.
- ``independent_review_substituted`` is always ``False``.
- ``independent_qa_substituted`` is always ``False``.
- ``delivery_authorized`` is always ``False``.
- ``publication`` is always ``None``.
- ``total_detection_claimed`` is always ``False``.
- ``verify_delivery_integrity_receipt`` is pure offline: zero subprocesses,
  zero filesystem writes, zero Store access.
"""
from __future__ import annotations

from collections import Counter
import functools
import hashlib
import json
import re
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping

from jsonschema import Draft202012Validator

from .build_receipt import validate_build_receipt
from .errors import CodeSenseiError
from .store import key_check
from .validation import canonical_bytes, digest, loads
from .workspace import decode_git_path, git

CONTRACT_SCHEMA = "sensei.code.delivery-contract/1.0"
RECONCILE_INPUT_SCHEMA = "sensei.code.reconcile-input/1.0"
INTEGRITY_RECEIPT_SCHEMA = "sensei.code.integrity-receipt/1.0"
CANDIDATE_HANDOFF_SCHEMA = "sensei.code.candidate-handoff/1.0"

PERMITTED_EFFECTS = frozenset({
    "create",
    "modify",
    "delete",
    "rename",
    "copy",
    "chmod",
    "type_change",
})
ADMITTED_METHODS = ("prove-it-works", "test-behavior-not-implementation", "tdd")
_ADMITTED_METHOD_SET = frozenset(ADMITTED_METHODS)
_VALID_STATUSES = frozenset({"verified_pass", "rejected", "held", "not_observable"})
_BEHAVIORAL_CHECK_KINDS = frozenset({
    "behavioral",
    "behavior",
    "integration",
    "e2e",
    "smoke",
    "acceptance",
    "functional",
    "tdd_behavior",
})
_UNTRUSTED_OBSERVER_NAMES = frozenset({
    "worker",
    "model",
    "assistant",
    "agent",
    "llm",
    "prose",
    "self",
    "self_report",
    "worker_claim",
    "model_prose",
    "worker_prose",
})
_UNTRUSTED_OBSERVER_PREFIXES = (
    "worker:",
    "model:",
    "assistant:",
    "agent:",
    "llm:",
    "prose:",
    "self:",
    "claim:",
)

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SAFE_REVISION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$")
_ZERO_OID = "0" * 40
_ZERO_MODE = "000000"
_GLOB_CHARS = frozenset("*?[]")
_SETTING_OP_PREFIX = "delivery-integrity-op:"
_SETTING_HANDOFF_PREFIX = "delivery-handoff:"

_CONTRACT_REQUIRED = frozenset({
    "schema",
    "contract_id",
    "permitted_write_scope",
    "permitted_effects",
    "permitted_runner_outputs",
    "intended_outcome_ids",
    "required_checks",
})
_CONTRACT_OPTIONAL = frozenset({
    "role",
    "required_operations",
    "admitted_methods",
})
_OP_REQUIRED = frozenset({"operation_id", "kind", "status", "observed_by"})
_OP_OPTIONAL = frozenset({"commit", "tree", "paths", "effect_kind", "detail"})
_OP_STATUSES = frozenset({"observed", "completed", "failed", "not_observable", "unavailable"})
_CHECK_REQUIRED = frozenset({"check_id", "status", "observed_by"})
_CHECK_OPTIONAL = frozenset({
    "commit",
    "tree",
    "phase",
    "kind",
    "outcome_ids",
    "exit_code",
    "command",
    "evidence_digest",
    "detail",
})
_CHECK_PASS_STATUSES = frozenset({"pass", "passed"})
_CHECK_FAIL_STATUSES = frozenset({"fail", "failed", "error"})
_CHECK_SKIP_STATUSES = frozenset({"skipped", "absent"})
_CHECK_STATUSES = _CHECK_PASS_STATUSES | _CHECK_FAIL_STATUSES | _CHECK_SKIP_STATUSES | {"not_observable"}
_CLAIM_KEYS = frozenset({
    "claimed_changed_paths",
    "claimed_completed_outcomes",
    "claimed_checks_passed",
    "claimed_methods_executed",
    "claimed_done",
    "summary_prose",
})
_REQUIRED_INVARIANTS = {
    "independent_review_substituted": False,
    "independent_qa_substituted": False,
    "delivery_authorized": False,
    "publication": None,
    "total_detection_claimed": False,
    "worker_prose_used_as_evidence": False,
}


def _refuse(code: str, message: str, *, exit_code: int = 2) -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code, effect_outcome="not_sent")


@functools.lru_cache(maxsize=None)
def _load_schema(name: str) -> dict[str, Any]:
    raw = (
        resources.files("code_sensei.resources")
        .joinpath("schemas", "v2.14", f"{name}.schema.json")
        .read_text(encoding="utf-8")
    )
    doc = json.loads(raw)
    Draft202012Validator.check_schema(doc)
    return doc


def _validate_schema(name: str, document: Any, code: str) -> None:
    validator = Draft202012Validator(_load_schema(name))
    errors = sorted(validator.iter_errors(document), key=lambda err: [str(p) for p in err.path])
    if errors:
        _refuse(code, f"Invalid {name} document: {errors[0].message}", exit_code=2)


def _assert_no_floats(value: Any, field: str = "document") -> None:
    if type(value) is float:
        _refuse("invalid_number", f"{field} must not contain floating point numbers.")
    if isinstance(value, dict):
        for k, v in value.items():
            if type(k) is not str:
                _refuse("invalid_document", f"{field} keys must be strings.")
            _assert_no_floats(v, f"{field}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_no_floats(item, f"{field}[{idx}]")
    elif isinstance(value, tuple):
        for idx, item in enumerate(value):
            _assert_no_floats(item, f"{field}[{idx}]")


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _sha256_canonical(obj: Any) -> str:
    return _sha256_bytes(canonical_bytes(obj))


def _nonempty_str(value: Any, field: str, code: str = "delivery_integrity_invalid") -> str:
    if type(value) is not str or not value.strip():
        _refuse(code, f"{field} must be a non-empty string.")
    return value


def _hex(value: Any, pattern: re.Pattern[str], field: str, code: str = "delivery_integrity_invalid") -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        _refuse(code, f"{field} has an invalid hexadecimal digest format.")
    return value


def _safe_revision_id(value: Any, field: str) -> str:
    text = _nonempty_str(value, field)
    if ".." in text or not _SAFE_REVISION_ID.fullmatch(text):
        _refuse("delivery_integrity_invalid", f"{field} must be a safe revision identifier without path separators, traversal, or control characters.")
    return text


def _normalize_relative_pattern(raw: Any, field: str) -> str:
    value = _nonempty_str(raw, field)
    if value.startswith("/") or value.startswith("~") or "\\" in value or "\0" in value:
        _refuse("delivery_integrity_invalid", f"{field} must be a relative POSIX path pattern.")
    if any(ch in _GLOB_CHARS for ch in value):
        _refuse("delivery_integrity_invalid", f"{field} must be a literal relative path or directory prefix; glob metacharacters are rejected.")
    trailing_slash = value.endswith("/")
    stripped = value.rstrip("/")
    if not stripped:
        _refuse("delivery_integrity_invalid", f"{field} must not be empty after stripping slashes.")
    parts = stripped.split("/")
    if any(part in ("", ".", "..") for part in parts):
        _refuse("delivery_integrity_invalid", f"{field} must not contain empty or traversal segments.")
    return "/".join(parts) + ("/" if trailing_slash else "")


def _normalize_relative_path(raw: Any, field: str) -> str:
    value = _nonempty_str(raw, field)
    if value.startswith("/") or value.endswith("/") or "\\" in value or "\0" in value:
        _refuse("delivery_integrity_invalid", f"{field} must be a normalized relative POSIX path.")
    parts = PurePosixPath(value).parts
    if not parts or any(part in ("", ".", "..") for part in value.split("/")):
        _refuse("delivery_integrity_invalid", f"{field} must not contain empty or traversal segments.")
    return value


def _path_matches_pattern(path: str, pattern: str) -> bool:
    if pattern.endswith("/"):
        return path.startswith(pattern)
    return path == pattern


def _path_in_scope(path: str, patterns: Iterable[str]) -> bool:
    return any(_path_matches_pattern(path, pattern) for pattern in patterns)


def _is_trusted_observer(observed_by: str) -> bool:
    normalized = observed_by.strip().lower()
    if not normalized or normalized in _UNTRUSTED_OBSERVER_NAMES:
        return False
    return not normalized.startswith(_UNTRUSTED_OBSERVER_PREFIXES)


def _discrepancy(
    code: str,
    severity: str,
    *,
    expected: Any,
    observed: Any,
    path: str | None,
    detail: str,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "expected": expected,
        "observed": observed,
        "path": path,
        "detail": detail,
    }


def _discrepancy_sort_key(item: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        item["severity"],
        item["code"],
        item["path"] or "",
        item["detail"],
    )


def _parse_diff_tree_raw_z(raw: bytes, *, allow_rename_copy: bool) -> list[dict[str, Any]]:
    if not raw:
        return []
    tokens = raw.split(b"\0")
    if tokens and tokens[-1] == b"":
        tokens = tokens[:-1]
    entries: list[dict[str, Any]] = []
    idx = 0
    while idx < len(tokens):
        header_bytes = tokens[idx]
        idx += 1
        if not header_bytes.startswith(b":"):
            _refuse("git_inventory_mismatch", "Unexpected git diff-tree --raw header.", exit_code=3)
        try:
            header = header_bytes[1:].decode("ascii")
        except UnicodeDecodeError:
            _refuse("git_inventory_mismatch", "Non-ASCII git diff-tree header.", exit_code=3)
        parts = header.split()
        if len(parts) != 5:
            _refuse("git_inventory_mismatch", "Malformed git diff-tree --raw header fields.", exit_code=3)
        old_mode, new_mode, old_oid, new_oid, status = parts
        if not (re.fullmatch(r"[0-7]{6}", old_mode) and re.fullmatch(r"[0-7]{6}", new_mode)):
            _refuse("git_inventory_mismatch", "Unexpected file mode in git diff-tree.", exit_code=3)
        if not (_HEX40.fullmatch(old_oid) and _HEX40.fullmatch(new_oid)):
            _refuse("git_inventory_mismatch", "Unexpected object id in git diff-tree.", exit_code=3)

        status_code = status[0]
        similarity: int | None = None
        if status_code in ("R", "C"):
            if not allow_rename_copy:
                _refuse("git_inventory_mismatch", "Unexpected rename/copy entry in --no-renames output.", exit_code=3)
            if idx + 1 >= len(tokens):
                _refuse("git_inventory_mismatch", "Truncated rename/copy paths in git diff-tree.", exit_code=3)
            old_path = decode_git_path(tokens[idx])
            new_path = decode_git_path(tokens[idx + 1])
            idx += 2
            if status[1:].isdigit():
                similarity = int(status[1:])
            change_kind = "rename" if status_code == "R" else "copy"
            entries.append({
                "status": status,
                "change_kind": change_kind,
                "similarity": similarity,
                "old_path": old_path,
                "new_path": new_path,
                "old_mode": old_mode,
                "new_mode": new_mode,
                "old_oid": old_oid,
                "new_oid": new_oid,
                "mode_changed": old_mode != new_mode,
            })
        else:
            if idx >= len(tokens):
                _refuse("git_inventory_mismatch", "Truncated path in git diff-tree.", exit_code=3)
            path = decode_git_path(tokens[idx])
            idx += 1
            if status_code == "A":
                change_kind = "create"
                old_path = None
                new_path = path
            elif status_code == "D":
                change_kind = "delete"
                old_path = path
                new_path = None
            elif status_code == "T":
                change_kind = "type_change"
                old_path = path
                new_path = path
            elif status_code == "M":
                if old_mode != new_mode and old_oid == new_oid:
                    change_kind = "chmod"
                else:
                    change_kind = "modify"
                old_path = path
                new_path = path
            else:
                _refuse("git_inventory_mismatch", f"Unsupported git diff-tree status {status!r}.", exit_code=3)
            if allow_rename_copy:
                entries.append({
                    "status": status,
                    "change_kind": change_kind,
                    "similarity": None,
                    "old_path": old_path,
                    "new_path": new_path,
                    "old_mode": old_mode,
                    "new_mode": new_mode,
                    "old_oid": old_oid,
                    "new_oid": new_oid,
                    "mode_changed": (old_mode != new_mode) and change_kind not in ("create", "delete"),
                })
            else:
                entries.append({
                    "status": status,
                    "path": path,
                    "old_mode": old_mode,
                    "new_mode": new_mode,
                    "old_oid": old_oid,
                    "new_oid": new_oid,
                })
    return entries


def compute_git_diff_tree_inventory(
    repository: str | Path,
    base_commit: str,
    candidate_commit: str,
) -> dict[str, Any]:
    """Compute a deterministic, read-only Git diff-tree inventory between base and candidate."""
    repo_path = Path(repository)
    if not repo_path.is_absolute() or not repo_path.is_dir():
        _refuse("git_source_invalid", "repository must be an existing absolute directory.", exit_code=3)
    base = _hex(base_commit, _HEX40, "base_commit")
    candidate = _hex(candidate_commit, _HEX40, "candidate_commit")

    resolved_base = git(repo_path, "rev-parse", f"{base}^{{commit}}", failure_code="git_source_mismatch")
    resolved_cand = git(repo_path, "rev-parse", f"{candidate}^{{commit}}", failure_code="git_source_mismatch")
    if resolved_base != base or resolved_cand != candidate:
        _refuse("git_source_mismatch", "Requested commit OID did not resolve identically.", exit_code=3)

    merge_base = git(repo_path, "merge-base", base, candidate, failure_code="git_source_mismatch")
    if merge_base != base:
        _refuse("git_source_mismatch", "base_commit is not an ancestor of candidate_commit.", exit_code=3)

    base_tree = git(repo_path, "rev-parse", f"{base}^{{tree}}", failure_code="git_source_mismatch")
    candidate_tree = git(repo_path, "rev-parse", f"{candidate}^{{tree}}", failure_code="git_source_mismatch")
    if not (_HEX40.fullmatch(base_tree) and _HEX40.fullmatch(candidate_tree)):
        _refuse("git_source_mismatch", "Invalid Git tree digest.", exit_code=3)

    raw_mc = git(
        repo_path,
        "diff-tree",
        "-r",
        "-M",
        "-C",
        "--raw",
        "-z",
        "--no-abbrev",
        base,
        candidate,
        binary=True,
        failure_code="git_source_mismatch",
    )
    raw_nr = git(
        repo_path,
        "diff-tree",
        "-r",
        "--no-renames",
        "--raw",
        "-z",
        "--no-abbrev",
        base,
        candidate,
        binary=True,
        failure_code="git_source_mismatch",
    )
    diff_bytes = git(
        repo_path,
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--binary",
        base,
        candidate,
        "--",
        binary=True,
        failure_code="git_source_mismatch",
    )
    entries = _parse_diff_tree_raw_z(raw_mc, allow_rename_copy=True)
    no_renames_entries = _parse_diff_tree_raw_z(raw_nr, allow_rename_copy=False)

    # Full bijection cross-check between -M -C output and --no-renames output
    # across status, path, old/new modes, and old/new OIDs in both directions.
    expected_nr: Counter[tuple[str, str, str, str, str, str]] = Counter()
    for entry in entries:
        if entry["change_kind"] == "rename":
            expected_nr[("D", entry["old_path"], entry["old_mode"], _ZERO_MODE, entry["old_oid"], _ZERO_OID)] += 1
            expected_nr[("A", entry["new_path"], _ZERO_MODE, entry["new_mode"], _ZERO_OID, entry["new_oid"])] += 1
        elif entry["change_kind"] == "copy":
            expected_nr[("A", entry["new_path"], _ZERO_MODE, entry["new_mode"], _ZERO_OID, entry["new_oid"])] += 1
        else:
            path = entry["new_path"] if entry["new_path"] is not None else entry["old_path"]
            expected_nr[(entry["status"][0], path, entry["old_mode"], entry["new_mode"], entry["old_oid"], entry["new_oid"])] += 1
    actual_nr: Counter[tuple[str, str, str, str, str, str]] = Counter(
        (item["status"][0], item["path"], item["old_mode"], item["new_mode"], item["old_oid"], item["new_oid"])
        for item in no_renames_entries
    )
    if expected_nr != actual_nr:
        _refuse(
            "git_inventory_mismatch",
            "git diff-tree -M -C output does not bijectively match --no-renames output.",
            exit_code=3,
        )

    entries.sort(key=lambda e: (e["new_path"] or "", e["old_path"] or "", e["change_kind"], e["status"]))
    no_renames_entries.sort(key=lambda e: (e["path"], e["status"]))
    touched_paths = sorted({
        p
        for e in entries
        for p in (e["old_path"], e["new_path"])
        if p is not None
    })
    diff_sha256 = _sha256_bytes(diff_bytes)
    inventory_sha256 = _sha256_canonical({
        "base_commit": base,
        "base_tree": base_tree,
        "candidate_commit": candidate,
        "candidate_tree": candidate_tree,
        "diff_sha256": diff_sha256,
        "entries": entries,
        "no_renames_entries": no_renames_entries,
    })
    return {
        "base_commit": base,
        "base_tree": base_tree,
        "candidate_commit": candidate,
        "candidate_tree": candidate_tree,
        "diff_sha256": diff_sha256,
        "entries": entries,
        "no_renames_entries": no_renames_entries,
        "touched_paths": touched_paths,
        "empty_diff": len(entries) == 0,
        "inventory_sha256": inventory_sha256,
    }


def compute_working_inventory(
    repository: str | Path,
    *,
    permitted_runner_outputs: Iterable[str] = (),
) -> dict[str, Any]:
    """Read working/untracked status via git porcelain v1 -z and partition outputs."""
    repo_path = Path(repository)
    if not repo_path.is_absolute() or not repo_path.is_dir():
        _refuse("git_source_invalid", "repository must be an existing absolute directory.", exit_code=3)
    runner_patterns = tuple(_normalize_relative_pattern(p, "permitted_runner_outputs") for p in permitted_runner_outputs)

    raw = git(
        repo_path,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        binary=True,
        failure_code="git_source_mismatch",
    )
    uncommitted_tracked: list[dict[str, Any]] = []
    untracked_product: list[str] = []
    permitted_outputs: list[str] = []
    if raw:
        tokens = raw.split(b"\0")
        if tokens and tokens[-1] == b"":
            tokens = tokens[:-1]
        idx = 0
        while idx < len(tokens):
            rec = tokens[idx]
            idx += 1
            if len(rec) < 4 or rec[2:3] != b" ":
                _refuse("git_inventory_mismatch", "Malformed git status --porcelain=v1 -z record.", exit_code=3)
            xy = rec[:2].decode("ascii", errors="strict")
            path = decode_git_path(rec[3:])
            orig_path: str | None = None
            if ("R" in xy or "C" in xy) and idx < len(tokens):
                orig_path = decode_git_path(tokens[idx])
                idx += 1
            if xy == "??":
                if _path_in_scope(path, runner_patterns):
                    permitted_outputs.append(path)
                else:
                    untracked_product.append(path)
            elif xy == "!!":
                continue
            else:
                uncommitted_tracked.append({
                    "status": xy,
                    "path": path,
                    "orig_path": orig_path,
                })

    uncommitted_tracked.sort(key=lambda item: (item["path"], item["status"], item["orig_path"] or ""))
    untracked_product.sort()
    permitted_outputs.sort()
    return {
        "uncommitted_tracked_changes": uncommitted_tracked,
        "untracked_product_files": untracked_product,
        "permitted_runner_output_files": permitted_outputs,
        "clean_tracked": len(uncommitted_tracked) == 0,
        "clean_untracked_product": len(untracked_product) == 0,
    }


def _normalize_contract(contract: Any) -> dict[str, Any]:
    if type(contract) is not dict:
        _refuse("delivery_contract_invalid", "contract must be a JSON object.")
    _assert_no_floats(contract, "contract")
    extra = set(contract) - (_CONTRACT_REQUIRED | _CONTRACT_OPTIONAL)
    missing = _CONTRACT_REQUIRED - set(contract)
    if missing or extra:
        _refuse(
            "delivery_contract_invalid",
            f"Invalid contract keys (missing={sorted(missing)}, unexpected={sorted(extra)}).",
        )
    if contract["schema"] != CONTRACT_SCHEMA:
        _refuse("delivery_contract_invalid", f"contract.schema must be {CONTRACT_SCHEMA!r}.")
    contract_id = _nonempty_str(contract["contract_id"], "contract.contract_id", "delivery_contract_invalid")
    role = _nonempty_str(contract.get("role", "code"), "contract.role", "delivery_contract_invalid")

    def _str_list(val: Any, field: str, *, normalize_pattern: bool = False) -> list[str]:
        if type(val) is not list:
            _refuse("delivery_contract_invalid", f"{field} must be a list.")
        out = [
            _normalize_relative_pattern(item, field)
            if normalize_pattern
            else _nonempty_str(item, field, "delivery_contract_invalid")
            for item in val
        ]
        return sorted(set(out))

    permitted_write_scope = _str_list(contract["permitted_write_scope"], "contract.permitted_write_scope", normalize_pattern=True)
    permitted_runner_outputs = _str_list(contract["permitted_runner_outputs"], "contract.permitted_runner_outputs", normalize_pattern=True)
    intended_outcome_ids = _str_list(contract["intended_outcome_ids"], "contract.intended_outcome_ids")

    raw_effects = contract["permitted_effects"]
    if type(raw_effects) is not list:
        _refuse("delivery_contract_invalid", "contract.permitted_effects must be a list.")
    effects_set: set[str] = set()
    for eff in raw_effects:
        if type(eff) is not str or eff not in PERMITTED_EFFECTS:
            _refuse("delivery_contract_invalid", f"Unsupported permitted effect {eff!r}.")
        effects_set.add(eff)

    raw_methods = contract.get("admitted_methods", [])
    if type(raw_methods) is not list:
        _refuse("delivery_contract_invalid", "contract.admitted_methods must be a list.")
    methods_set: set[str] = set()
    for method in raw_methods:
        if type(method) is not str or method not in _ADMITTED_METHOD_SET:
            _refuse("delivery_contract_invalid", f"Unsupported admitted method {method!r}.")
        methods_set.add(method)

    raw_checks = contract["required_checks"]
    if type(raw_checks) is not list:
        _refuse("delivery_contract_invalid", "contract.required_checks must be a list.")
    norm_checks: list[dict[str, Any]] = []
    seen_check_keys: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_checks):
        if type(item) is str:
            cid = _nonempty_str(item, f"contract.required_checks[{idx}]", "delivery_contract_invalid")
            entry = {"check_id": cid, "kind": None, "mandatory": True, "phase": "candidate", "outcome_ids": []}
        elif type(item) is dict:
            allowed = {"check_id", "kind", "mandatory", "phase", "outcome_ids"}
            if set(item) - allowed or "check_id" not in item:
                _refuse("delivery_contract_invalid", f"Invalid required_checks[{idx}] keys.")
            cid = _nonempty_str(item["check_id"], f"contract.required_checks[{idx}].check_id", "delivery_contract_invalid")
            kind = item.get("kind")
            if kind is not None:
                kind = _nonempty_str(kind, f"contract.required_checks[{idx}].kind", "delivery_contract_invalid")
            mandatory = item.get("mandatory", True)
            if type(mandatory) is not bool:
                _refuse("delivery_contract_invalid", f"required_checks[{idx}].mandatory must be boolean.")
            phase = item.get("phase", "candidate")
            if phase not in ("base", "candidate"):
                _refuse("delivery_contract_invalid", f"required_checks[{idx}].phase must be 'base' or 'candidate'.")
            outcome_ids = _str_list(item.get("outcome_ids", []), f"contract.required_checks[{idx}].outcome_ids")
            entry = {"check_id": cid, "kind": kind, "mandatory": mandatory, "phase": phase, "outcome_ids": outcome_ids}
        else:
            _refuse("delivery_contract_invalid", f"required_checks[{idx}] must be a string or object.")
        key = (entry["phase"], entry["check_id"])
        if key in seen_check_keys:
            _refuse("delivery_contract_invalid", f"Duplicate required check {key!r}.")
        seen_check_keys.add(key)
        norm_checks.append(entry)
    norm_checks.sort(key=lambda c: (c["phase"], c["check_id"]))

    raw_ops = contract.get("required_operations", [])
    if type(raw_ops) is not list:
        _refuse("delivery_contract_invalid", "contract.required_operations must be a list.")
    norm_ops: list[dict[str, Any]] = []
    seen_op_ids: set[str] = set()
    for idx, item in enumerate(raw_ops):
        if type(item) is str:
            oid = _nonempty_str(item, f"contract.required_operations[{idx}]", "delivery_contract_invalid")
            entry = {"operation_id": oid, "kind": None}
        elif type(item) is dict:
            if set(item) - {"operation_id", "kind"} or "operation_id" not in item:
                _refuse("delivery_contract_invalid", f"Invalid required_operations[{idx}] keys.")
            oid = _nonempty_str(item["operation_id"], f"contract.required_operations[{idx}].operation_id", "delivery_contract_invalid")
            kind = item.get("kind")
            if kind is not None:
                kind = _nonempty_str(kind, f"contract.required_operations[{idx}].kind", "delivery_contract_invalid")
            entry = {"operation_id": oid, "kind": kind}
        else:
            _refuse("delivery_contract_invalid", f"required_operations[{idx}] must be a string or object.")
        if entry["operation_id"] in seen_op_ids:
            _refuse("delivery_contract_invalid", f"Duplicate required operation {entry['operation_id']!r}.")
        seen_op_ids.add(entry["operation_id"])
        norm_ops.append(entry)
    norm_ops.sort(key=lambda o: o["operation_id"])

    return {
        "schema": CONTRACT_SCHEMA,
        "contract_id": contract_id,
        "role": role,
        "permitted_write_scope": permitted_write_scope,
        "permitted_effects": sorted(effects_set),
        "permitted_runner_outputs": permitted_runner_outputs,
        "intended_outcome_ids": intended_outcome_ids,
        "required_checks": norm_checks,
        "required_operations": norm_ops,
        "admitted_methods": sorted(methods_set),
    }


def _normalize_candidate(candidate: Any) -> dict[str, Any]:
    if type(candidate) is not dict:
        _refuse("delivery_integrity_invalid", "candidate must be a JSON object.")
    _assert_no_floats(candidate, "candidate")
    schema = candidate.get("schema")
    if schema == "sensei.candidate/2.0":
        src = candidate.get("source_subject")
        if type(src) is not dict:
            _refuse("delivery_integrity_invalid", "sensei.candidate/2.0 candidate requires source_subject.")
        return {
            "candidate_schema": schema,
            "repository_id": _nonempty_str(src.get("repository_id"), "candidate.source_subject.repository_id"),
            "base_commit": _hex(src.get("base_commit"), _HEX40, "candidate.source_subject.base_commit"),
            "commit": _hex(src.get("commit"), _HEX40, "candidate.source_subject.commit"),
            "tree": _hex(src.get("tree"), _HEX40, "candidate.source_subject.tree"),
            "diff_sha256": _hex(src.get("diff_sha256"), _HEX64, "candidate.source_subject.diff_sha256"),
        }
    if schema == "sensei.candidate/1.0":
        return {
            "candidate_schema": schema,
            "repository_id": _nonempty_str(candidate.get("repository"), "candidate.repository"),
            "base_commit": _hex(candidate.get("base_commit"), _HEX40, "candidate.base_commit"),
            "commit": _hex(candidate.get("commit"), _HEX40, "candidate.commit"),
            "tree": _hex(candidate.get("tree"), _HEX40, "candidate.tree"),
            "diff_sha256": _hex(candidate.get("diff_sha256"), _HEX64, "candidate.diff_sha256"),
        }
    allowed = {"repository_id", "repository", "base_commit", "commit", "tree", "diff_sha256", "schema"}
    if set(candidate) - allowed:
        _refuse("delivery_integrity_invalid", f"Unexpected candidate keys: {sorted(set(candidate) - allowed)}.")
    repo_id = candidate.get("repository_id") or candidate.get("repository")
    if repo_id is None:
        _refuse("delivery_integrity_invalid", "candidate requires repository_id or repository.")
    return {
        "candidate_schema": schema if schema is not None else "raw",
        "repository_id": _nonempty_str(repo_id, "candidate.repository_id"),
        "base_commit": _hex(candidate.get("base_commit"), _HEX40, "candidate.base_commit"),
        "commit": _hex(candidate.get("commit"), _HEX40, "candidate.commit"),
        "tree": _hex(candidate.get("tree"), _HEX40, "candidate.tree"),
        "diff_sha256": _hex(candidate.get("diff_sha256"), _HEX64, "candidate.diff_sha256"),
    }


def _normalize_operations(observed_operations: Any) -> list[dict[str, Any]]:
    if type(observed_operations) is not list:
        _refuse("delivery_integrity_invalid", "observed_operations must be a list.")
    _assert_no_floats(observed_operations, "observed_operations")
    out: list[dict[str, Any]] = []
    for idx, op in enumerate(observed_operations):
        if type(op) is not dict:
            _refuse("delivery_integrity_invalid", f"observed_operations[{idx}] must be an object.")
        extra = set(op) - (_OP_REQUIRED | _OP_OPTIONAL)
        missing = _OP_REQUIRED - set(op)
        if missing or extra:
            _refuse(
                "delivery_integrity_invalid",
                f"Invalid observed_operations[{idx}] keys (missing={sorted(missing)}, unexpected={sorted(extra)}).",
            )
        status = op["status"]
        if status not in _OP_STATUSES:
            _refuse("delivery_integrity_invalid", f"Unsupported operation status {status!r}.")
        commit = _hex(op["commit"], _HEX40, f"observed_operations[{idx}].commit") if op.get("commit") is not None else None
        tree = _hex(op["tree"], _HEX40, f"observed_operations[{idx}].tree") if op.get("tree") is not None else None
        paths = op.get("paths")
        if paths is not None:
            if type(paths) is not list:
                _refuse("delivery_integrity_invalid", f"observed_operations[{idx}].paths must be a list.")
            norm_paths = sorted({_normalize_relative_path(p, f"observed_operations[{idx}].paths") for p in paths})
        else:
            norm_paths = []
        effect_kind = op.get("effect_kind")
        if effect_kind is not None and effect_kind not in PERMITTED_EFFECTS:
            _refuse("delivery_integrity_invalid", f"Unsupported effect_kind {effect_kind!r}.")
        detail = op.get("detail")
        if detail is not None and type(detail) is not str:
            _refuse("delivery_integrity_invalid", f"observed_operations[{idx}].detail must be a string.")
        out.append({
            "operation_id": _nonempty_str(op["operation_id"], f"observed_operations[{idx}].operation_id"),
            "kind": _nonempty_str(op["kind"], f"observed_operations[{idx}].kind"),
            "status": status,
            "observed_by": _nonempty_str(op["observed_by"], f"observed_operations[{idx}].observed_by"),
            "commit": commit,
            "tree": tree,
            "paths": norm_paths,
            "effect_kind": effect_kind,
            "detail": detail,
        })
    out.sort(key=lambda item: (item["operation_id"], item["kind"], item["status"]))
    return out


def _normalize_checks(observed_checks: Any) -> list[dict[str, Any]]:
    if type(observed_checks) is not list:
        _refuse("delivery_integrity_invalid", "observed_checks must be a list.")
    _assert_no_floats(observed_checks, "observed_checks")
    out: list[dict[str, Any]] = []
    for idx, chk in enumerate(observed_checks):
        if type(chk) is not dict:
            _refuse("delivery_integrity_invalid", f"observed_checks[{idx}] must be an object.")
        extra = set(chk) - (_CHECK_REQUIRED | _CHECK_OPTIONAL)
        missing = _CHECK_REQUIRED - set(chk)
        if missing or extra:
            _refuse(
                "delivery_integrity_invalid",
                f"Invalid observed_checks[{idx}] keys (missing={sorted(missing)}, unexpected={sorted(extra)}).",
            )
        status = chk["status"]
        if status not in _CHECK_STATUSES:
            _refuse("delivery_integrity_invalid", f"Unsupported check status {status!r}.")
        phase = chk.get("phase", "candidate")
        if phase not in ("base", "candidate"):
            _refuse("delivery_integrity_invalid", f"observed_checks[{idx}].phase must be 'base' or 'candidate'.")
        commit = _hex(chk["commit"], _HEX40, f"observed_checks[{idx}].commit") if chk.get("commit") is not None else None
        tree = _hex(chk["tree"], _HEX40, f"observed_checks[{idx}].tree") if chk.get("tree") is not None else None
        kind = chk.get("kind")
        if kind is not None:
            kind = _nonempty_str(kind, f"observed_checks[{idx}].kind")
        raw_outcomes = chk.get("outcome_ids", [])
        if type(raw_outcomes) is not list:
            _refuse("delivery_integrity_invalid", f"observed_checks[{idx}].outcome_ids must be a list.")
        outcome_ids = sorted({_nonempty_str(oid, f"observed_checks[{idx}].outcome_ids") for oid in raw_outcomes})
        exit_code = chk.get("exit_code")
        if exit_code is not None and type(exit_code) is not int:
            _refuse("delivery_integrity_invalid", f"observed_checks[{idx}].exit_code must be an integer or null.")
        command = chk.get("command")
        if command is not None and type(command) is not str:
            _refuse("delivery_integrity_invalid", f"observed_checks[{idx}].command must be a string or null.")
        evidence_digest = (
            _hex(chk["evidence_digest"], _HEX64, f"observed_checks[{idx}].evidence_digest")
            if chk.get("evidence_digest") is not None
            else None
        )
        detail = chk.get("detail")
        if detail is not None and type(detail) is not str:
            _refuse("delivery_integrity_invalid", f"observed_checks[{idx}].detail must be a string or null.")
        out.append({
            "check_id": _nonempty_str(chk["check_id"], f"observed_checks[{idx}].check_id"),
            "status": status,
            "observed_by": _nonempty_str(chk["observed_by"], f"observed_checks[{idx}].observed_by"),
            "commit": commit,
            "tree": tree,
            "phase": phase,
            "kind": kind,
            "outcome_ids": outcome_ids,
            "exit_code": exit_code,
            "command": command,
            "evidence_digest": evidence_digest,
            "detail": detail,
        })
    out.sort(key=lambda item: (item["phase"], item["check_id"], item["status"], item["commit"] or ""))
    return out


def _normalize_claims(claims: Any) -> dict[str, Any]:
    if type(claims) is not dict:
        _refuse("delivery_integrity_invalid", "claims must be a JSON object.")
    _assert_no_floats(claims, "claims")
    extra = set(claims) - _CLAIM_KEYS
    if extra:
        _refuse("delivery_integrity_invalid", f"Unexpected claims keys: {sorted(extra)}.")

    def _paths(key: str) -> list[str]:
        val = claims.get(key, [])
        if type(val) is not list:
            _refuse("delivery_integrity_invalid", f"claims.{key} must be a list.")
        return sorted({_normalize_relative_path(p, f"claims.{key}") for p in val})

    def _strs(key: str) -> list[str]:
        val = claims.get(key, [])
        if type(val) is not list:
            _refuse("delivery_integrity_invalid", f"claims.{key} must be a list.")
        return sorted({_nonempty_str(s, f"claims.{key}") for s in val})

    claimed_done = claims.get("claimed_done", False)
    if type(claimed_done) is not bool:
        _refuse("delivery_integrity_invalid", "claims.claimed_done must be boolean.")
    summary_prose = claims.get("summary_prose")
    if summary_prose is not None and type(summary_prose) is not str:
        _refuse("delivery_integrity_invalid", "claims.summary_prose must be a string or null.")
    return {
        "claimed_changed_paths": _paths("claimed_changed_paths"),
        "claimed_completed_outcomes": _strs("claimed_completed_outcomes"),
        "claimed_checks_passed": _strs("claimed_checks_passed"),
        "claimed_methods_executed": _strs("claimed_methods_executed"),
        "claimed_done": claimed_done,
        "summary_prose": summary_prose,
    }


def _reconcile_build_receipt(
    build_receipt: dict[str, Any],
    git_inv: dict[str, Any],
    discrepancies: list[dict[str, Any]],
) -> tuple[str, dict[str, Any]]:
    _assert_no_floats(build_receipt, "build_receipt")
    validated = validate_build_receipt(build_receipt)
    receipt_sha = _sha256_canonical(validated)
    mismatches: dict[str, Any] = {}
    for br_field, inv_field in (
        ("base_commit", "base_commit"),
        ("commit", "candidate_commit"),
        ("tree", "candidate_tree"),
        ("diff_sha256", "diff_sha256"),
    ):
        if validated[br_field] != git_inv[inv_field]:
            mismatches[br_field] = {"expected": git_inv[inv_field], "observed": validated[br_field]}
    matched = not mismatches
    if not matched:
        discrepancies.append(_discrepancy(
            "stale_or_swapped_receipt",
            "reject",
            expected={k: v["expected"] for k, v in mismatches.items()},
            observed={k: v["observed"] for k, v in mismatches.items()},
            path=None,
            detail="Supplied build_receipt does not match the actual Git base/candidate/tree/diff lineage.",
        ))
    lineage = {
        "receipt_id": validated["receipt_id"],
        "operation_id": validated["operation_id"],
        "stage": validated["stage"],
        "scope": validated["scope"],
        "base_commit": validated["base_commit"],
        "commit": validated["commit"],
        "tree": validated["tree"],
        "diff_sha256": validated["diff_sha256"],
        "output_sha256": validated["output_sha256"],
        "authenticated": validated["authenticated"],
        "matched": matched,
    }
    return receipt_sha, lineage


def _reconcile_candidate_receipt(
    candidate_receipt: dict[str, Any],
    git_inv: dict[str, Any],
    discrepancies: list[dict[str, Any]],
) -> tuple[str, bool]:
    if type(candidate_receipt) is not dict:
        _refuse("delivery_integrity_invalid", "candidate_receipt must be a JSON object.")
    _assert_no_floats(candidate_receipt, "candidate_receipt")

    raw_receipt = candidate_receipt.get("receipt")
    receipt_digest_mismatch = False
    if isinstance(raw_receipt, dict) and "sha256" in raw_receipt:
        declared_sha = raw_receipt.get("sha256")
        rcpt_sha = declared_sha if type(declared_sha) is str and _HEX64.fullmatch(declared_sha) else _sha256_canonical(candidate_receipt)
        without_receipt = {k: v for k, v in candidate_receipt.items() if k != "receipt"}
        valid_digests = {_sha256_canonical(without_receipt)}
        if isinstance(candidate_receipt.get("candidate"), dict):
            valid_digests.add(_sha256_canonical(candidate_receipt["candidate"]))
        if type(declared_sha) is not str or not _HEX64.fullmatch(declared_sha) or declared_sha not in valid_digests:
            receipt_digest_mismatch = True
    else:
        rcpt_sha = _sha256_canonical(candidate_receipt)

    if isinstance(candidate_receipt.get("candidate"), dict):
        cand = candidate_receipt["candidate"]
        dirty = cand.get("dirty")
        mismatches: dict[str, Any] = {}
        if dirty is not False:
            mismatches["dirty"] = {"expected": False, "observed": dirty}
        for c_field, inv_field in (
            ("base_commit", "base_commit"),
            ("commit", "candidate_commit"),
            ("tree", "candidate_tree"),
            ("diff_sha256", "diff_sha256"),
        ):
            if cand.get(c_field) != git_inv[inv_field]:
                mismatches[c_field] = {"expected": git_inv[inv_field], "observed": cand.get(c_field)}
    elif candidate_receipt.get("schema") == "sensei.candidate/2.0" and isinstance(candidate_receipt.get("source_subject"), dict):
        src = candidate_receipt["source_subject"]
        mismatches = {}
        if src.get("dirty") is not False:
            mismatches["dirty"] = {"expected": False, "observed": src.get("dirty")}
        for c_field, inv_field in (
            ("base_commit", "base_commit"),
            ("commit", "candidate_commit"),
            ("tree", "candidate_tree"),
            ("diff_sha256", "diff_sha256"),
        ):
            if src.get(c_field) != git_inv[inv_field]:
                mismatches[c_field] = {"expected": git_inv[inv_field], "observed": src.get(c_field)}
    else:
        _refuse("delivery_integrity_invalid", "candidate_receipt must contain a candidate or v2 source_subject.")

    if receipt_digest_mismatch:
        mismatches["receipt.sha256"] = {
            "expected": "canonical_sha256_of_candidate_or_envelope",
            "observed": raw_receipt.get("sha256") if isinstance(raw_receipt, dict) else None,
        }

    if mismatches:
        discrepancies.append(_discrepancy(
            "stale_or_swapped_receipt",
            "reject",
            expected={k: v["expected"] for k, v in mismatches.items()},
            observed={k: v["observed"] for k, v in mismatches.items()},
            path=None,
            detail="Supplied candidate_receipt does not match the actual Git base/candidate/tree/diff lineage.",
        ))
        return rcpt_sha, False
    return rcpt_sha, True


def _reconcile_methods(
    contract: dict[str, Any],
    trusted_base_checks: list[dict[str, Any]],
    trusted_candidate_checks: list[dict[str, Any]],
    claims: dict[str, Any],
    discrepancies: list[dict[str, Any]],
    unresolved: set[str],
) -> dict[str, dict[str, Any]]:
    admitted = set(contract["admitted_methods"])
    role = contract["role"]
    results: dict[str, dict[str, Any]] = {}

    base_red_checks = [
        c
        for c in trusted_base_checks
        if c["status"] in _CHECK_FAIL_STATUSES or (c["exit_code"] is not None and c["exit_code"] != 0)
    ]
    cand_green_checks = [
        c
        for c in trusted_candidate_checks
        if c["status"] in _CHECK_PASS_STATUSES and (c["exit_code"] is None or c["exit_code"] == 0)
    ]
    base_red_ids = sorted({c["check_id"] for c in base_red_checks})
    cand_green_ids = sorted({c["check_id"] for c in cand_green_checks})
    behavioral_ids = sorted({
        c["check_id"]
        for c in cand_green_checks
        if c["kind"] in _BEHAVIORAL_CHECK_KINDS
    })

    def _tdd_pair_matches(base_chk: dict[str, Any], cand_chk: dict[str, Any]) -> bool:
        if base_chk["check_id"] != cand_chk["check_id"]:
            return False
        if base_chk["kind"] is not None and cand_chk["kind"] is not None and base_chk["kind"] != cand_chk["kind"]:
            return False
        if base_chk["command"] is not None and cand_chk["command"] is not None and base_chk["command"] != cand_chk["command"]:
            return False
        return True

    shared_red_green = any(
        _tdd_pair_matches(base_chk, cand_chk)
        for base_chk in base_red_checks
        for cand_chk in cand_green_checks
    )

    for method in ADMITTED_METHODS:
        selected = method in admitted
        role_allowed = True if method != "tdd" else (role == "code")
        if not selected:
            results[method] = {
                "selected": False,
                "status": "not_selected",
                "role_allowed": role_allowed,
                "base_red_checks": [],
                "candidate_green_checks": [],
                "behavioral_checks": [],
                "shared_check_id_match": False,
            }
            continue

        if method == "tdd":
            ok = True
            if not role_allowed:
                ok = False
                unresolved.add("method:tdd")
                discrepancies.append(_discrepancy(
                    "method_role_disallowed",
                    "reject",
                    expected="code",
                    observed=role,
                    path=None,
                    detail="P-Stack method 'tdd' is permitted only for the Code role.",
                ))
            if not base_red_ids:
                ok = False
                unresolved.add("method:tdd")
                discrepancies.append(_discrepancy(
                    "tdd_missing_red_on_base",
                    "reject",
                    expected="observed_failing_check_on_base",
                    observed="none",
                    path=None,
                    detail="Method 'tdd' requires an independently observed RED (failing) check on base_commit/base_tree.",
                ))
            if not cand_green_ids:
                ok = False
                unresolved.add("method:tdd")
                discrepancies.append(_discrepancy(
                    "tdd_missing_green_on_candidate",
                    "reject",
                    expected="observed_passing_check_on_candidate",
                    observed="none",
                    path=None,
                    detail="Method 'tdd' requires an independently observed GREEN (passing) check on candidate commit/tree.",
                ))
            if base_red_ids and cand_green_ids and not shared_red_green:
                ok = False
                unresolved.add("method:tdd")
                discrepancies.append(_discrepancy(
                    "tdd_check_id_mismatch",
                    "reject",
                    expected="shared_check_id_with_matching_kind_and_command",
                    observed={"base_red_checks": base_red_ids, "candidate_green_checks": cand_green_ids},
                    path=None,
                    detail="Method 'tdd' requires at least one check_id observed RED on base and GREEN on candidate with matching kind and command when supplied.",
                ))
            results[method] = {
                "selected": True,
                "status": "satisfied" if ok else "rejected",
                "role_allowed": role_allowed,
                "base_red_checks": base_red_ids,
                "candidate_green_checks": cand_green_ids,
                "behavioral_checks": behavioral_ids,
                "shared_check_id_match": shared_red_green,
            }
        else:
            ok = bool(behavioral_ids)
            if not ok:
                unresolved.add(f"method:{method}")
                discrepancies.append(_discrepancy(
                    "method_check_missing",
                    "reject",
                    expected="observed_behavioral_check_on_candidate",
                    observed="none",
                    path=None,
                    detail=f"Method {method!r} requires an independently observed passing behavioral check on candidate commit/tree.",
                ))
            results[method] = {
                "selected": True,
                "status": "satisfied" if ok else "rejected",
                "role_allowed": True,
                "base_red_checks": [],
                "candidate_green_checks": [],
                "behavioral_checks": behavioral_ids,
                "shared_check_id_match": False,
            }

    for claimed_method in claims["claimed_methods_executed"]:
        entry = results.get(claimed_method)
        if entry is None or entry["status"] != "satisfied":
            discrepancies.append(_discrepancy(
                "unsubstantiated_completion_claim",
                "reject",
                expected="satisfied_method_evidence",
                observed=entry["status"] if entry is not None else "not_admitted",
                path=None,
                detail=f"Worker claimed method {claimed_method!r} was executed without matching independent evidence.",
            ))

    return results


def _compute_status(discrepancies: list[dict[str, Any]]) -> str:
    severities = {d["severity"] for d in discrepancies}
    if "reject" in severities:
        return "rejected"
    if "not_observable" in severities:
        return "not_observable"
    if "hold" in severities:
        return "held"
    return "verified_pass"


def _seal_integrity_receipt(body: dict[str, Any]) -> dict[str, Any]:
    receipt = dict(body)
    receipt["digest"] = _sha256_canonical(body)
    _validate_schema("integrity-receipt", receipt, "delivery_integrity_receipt_invalid")
    return receipt


def reconcile_delivery_integrity(
    store: Any,
    *,
    contract: dict[str, Any],
    candidate: dict[str, Any],
    observed_operations: list[dict[str, Any]],
    observed_checks: list[dict[str, Any]],
    claims: dict[str, Any],
    operation_key: str,
    repository: str | Path,
    build_receipt: dict[str, Any] | None = None,
    candidate_receipt: dict[str, Any] | None = None,
    build_required: bool = False,
    expected_build_output_sha256: str | None = None,
) -> dict[str, Any]:
    """Reconcile a delivery contract against trusted Git state and independent observations."""
    key_check(operation_key)
    norm_contract = _normalize_contract(contract)
    norm_candidate = _normalize_candidate(candidate)
    norm_ops = _normalize_operations(observed_operations)
    norm_checks = _normalize_checks(observed_checks)
    norm_claims = _normalize_claims(claims)
    if type(build_required) is not bool:
        _refuse("delivery_integrity_invalid", "build_required must be a boolean.")
    if expected_build_output_sha256 is not None:
        expected_build_output_sha256 = _hex(
            expected_build_output_sha256,
            _HEX64,
            "expected_build_output_sha256",
        )

    repo_path = Path(repository)
    if not repo_path.is_absolute() or not repo_path.is_dir():
        _refuse("git_source_invalid", "repository must be an existing absolute directory.", exit_code=3)
    resolved_repo = str(repo_path.resolve(strict=True))

    reconcile_input = {
        "schema": RECONCILE_INPUT_SCHEMA,
        "operation_key": operation_key,
        "repository": resolved_repo,
        "contract": norm_contract,
        "candidate": norm_candidate,
        "observed_operations": norm_ops,
        "observed_checks": norm_checks,
        "claims": norm_claims,
        "build_receipt": build_receipt,
        "candidate_receipt": candidate_receipt,
        **({"build_required": True} if build_required else {}),
        **(
            {"expected_build_output_sha256": expected_build_output_sha256}
            if expected_build_output_sha256 is not None
            else {}
        ),
    }
    _assert_no_floats(reconcile_input, "reconcile_input")
    reconcile_input_digest = _sha256_canonical(reconcile_input)

    # Check store for replay or conflict BEFORE launching any git subprocess.
    op_setting_key = _SETTING_OP_PREFIX + operation_key
    existing = store.setting(op_setting_key)
    if existing is not None:
        if existing.get("request_digest") != reconcile_input_digest:
            _refuse(
                "operation_key_conflict",
                f"operation_key {operation_key!r} is already bound to a different reconciliation input.",
                exit_code=4,
            )
        saved = loads(store.get_blob(existing["receipt_blob_sha256"]))
        verified_replay = verify_delivery_integrity_receipt(saved, expected_contract=norm_contract)
        if not verified_replay["valid"]:
            _refuse(
                "delivery_integrity_contract_mismatch",
                "Retained integrity receipt contract_digest does not match the replay contract.",
                exit_code=3,
            )
        return saved

    git_inv = compute_git_diff_tree_inventory(
        resolved_repo,
        norm_candidate["base_commit"],
        norm_candidate["commit"],
    )
    working_inv = compute_working_inventory(
        resolved_repo,
        permitted_runner_outputs=norm_contract["permitted_runner_outputs"],
    )

    discrepancies: list[dict[str, Any]] = []
    unresolved: set[str] = set()

    # Validate caller-supplied candidate tree/diff against live Git.
    cand_mismatches: dict[str, Any] = {}
    if norm_candidate["tree"] is not None and norm_candidate["tree"] != git_inv["candidate_tree"]:
        cand_mismatches["tree"] = {"expected": git_inv["candidate_tree"], "observed": norm_candidate["tree"]}
    if norm_candidate["diff_sha256"] is not None and norm_candidate["diff_sha256"] != git_inv["diff_sha256"]:
        cand_mismatches["diff_sha256"] = {"expected": git_inv["diff_sha256"], "observed": norm_candidate["diff_sha256"]}
    cand_matched = not cand_mismatches
    if cand_mismatches:
        discrepancies.append(_discrepancy(
            "stale_or_swapped_receipt",
            "reject",
            expected={k: v["expected"] for k, v in cand_mismatches.items()},
            observed={k: v["observed"] for k, v in cand_mismatches.items()},
            path=None,
            detail="Candidate tree or diff_sha256 does not match the actual Git objects.",
        ))

    # Optional build_receipt and candidate_receipt lineage checks.
    build_receipt_digest: str | None = None
    build_lineage: dict[str, Any] | None = None
    if build_receipt is not None:
        build_receipt_digest, build_lineage = _reconcile_build_receipt(build_receipt, git_inv, discrepancies)
        if (
            expected_build_output_sha256 is not None
            and build_lineage["output_sha256"] != expected_build_output_sha256
        ):
            discrepancies.append(_discrepancy(
                "stale_or_swapped_receipt",
                "reject",
                expected={"output_sha256": expected_build_output_sha256},
                observed={"output_sha256": build_lineage["output_sha256"]},
                path=None,
                detail="Supplied build_receipt output_sha256 does not match the actual built artifact digest.",
            ))
            build_lineage["matched"] = False
        if not build_lineage["matched"]:
            cand_matched = False
    elif build_required:
        discrepancies.append(_discrepancy(
            "missing_required_build_receipt",
            "hold",
            expected="sensei.code.build-receipt/1.0",
            observed=None,
            path=None,
            detail="Task contract requires a verified native build receipt, but none was supplied.",
        ))
        cand_matched = False

    candidate_receipt_digest: str | None = None
    if candidate_receipt is not None:
        candidate_receipt_digest, rcpt_matched = _reconcile_candidate_receipt(candidate_receipt, git_inv, discrepancies)
        if not rcpt_matched:
            cand_matched = False

    # 1) Reconcile diff-tree entries against permitted_write_scope (BOTH sides
    #    of renames/copies) and permitted_effects (including mode changes).
    write_scope = norm_contract["permitted_write_scope"]
    allowed_effects = set(norm_contract["permitted_effects"])
    for entry in git_inv["entries"]:
        kind = entry["change_kind"]
        paths_to_check: list[tuple[str, str]] = []
        if entry["old_path"] is not None:
            paths_to_check.append(("old_path", entry["old_path"]))
        if entry["new_path"] is not None and entry["new_path"] != entry["old_path"]:
            paths_to_check.append(("new_path", entry["new_path"]))
        for side, path in paths_to_check:
            if not _path_in_scope(path, write_scope):
                discrepancies.append(_discrepancy(
                    "out_of_scope_write",
                    "reject",
                    expected=write_scope,
                    observed=path,
                    path=path,
                    detail=f"Committed {kind} ({side}) touches path outside permitted_write_scope.",
                ))
        if kind not in allowed_effects:
            discrepancies.append(_discrepancy(
                "disallowed_effect",
                "reject",
                expected=sorted(allowed_effects),
                observed=kind,
                path=entry["new_path"] or entry["old_path"],
                detail=f"Committed change_kind {kind!r} is not allowed by permitted_effects.",
            ))
        if entry["mode_changed"] and kind != "chmod" and "chmod" not in allowed_effects:
            discrepancies.append(_discrepancy(
                "disallowed_effect",
                "reject",
                expected=sorted(allowed_effects),
                observed="chmod",
                path=entry["new_path"] or entry["old_path"],
                detail=f"Committed {kind} also changed file mode {entry['old_mode']}->{entry['new_mode']} without 'chmod' permission.",
            ))

    # 2) Working / untracked inventory reconciliation.
    for item in working_inv["uncommitted_tracked_changes"]:
        discrepancies.append(_discrepancy(
            "uncommitted_tracked_change",
            "reject",
            expected="clean_tracked_worktree",
            observed=item["status"],
            path=item["path"],
            detail="Tracked working-tree or index change is present outside the committed candidate.",
        ))
    for path in working_inv["untracked_product_files"]:
        discrepancies.append(_discrepancy(
            "untracked_product_file",
            "reject",
            expected=norm_contract["permitted_runner_outputs"],
            observed=path,
            path=path,
            detail="Untracked file is not covered by permitted_runner_outputs.",
        ))

    # 3) Independently observed operations.
    untrusted_obs_count = 0
    not_obs_ops_count = 0
    trusted_ops_by_id: dict[str, list[dict[str, Any]]] = {}
    for op in norm_ops:
        if not _is_trusted_observer(op["observed_by"]):
            untrusted_obs_count += 1
            discrepancies.append(_discrepancy(
                "untrusted_operation_observer",
                "reject",
                expected="independent_observer",
                observed=op["observed_by"],
                path=None,
                detail=f"Operation {op['operation_id']!r} cannot be attributed to worker/model prose.",
            ))
            continue
        if op["status"] in ("not_observable", "unavailable"):
            not_obs_ops_count += 1
            trusted_ops_by_id.setdefault(op["operation_id"], []).append(op)
            continue
        if op["commit"] != git_inv["candidate_commit"] or op["tree"] != git_inv["candidate_tree"]:
            discrepancies.append(_discrepancy(
                "stale_or_swapped_receipt",
                "reject",
                expected={"commit": git_inv["candidate_commit"], "tree": git_inv["candidate_tree"]},
                observed={"commit": op["commit"], "tree": op["tree"]},
                path=None,
                detail=f"Observed operation {op['operation_id']!r} is bound to a different commit or tree.",
            ))
            continue
        trusted_ops_by_id.setdefault(op["operation_id"], []).append(op)

    for req_op in norm_contract["required_operations"]:
        oid = req_op["operation_id"]
        matches = trusted_ops_by_id.get(oid, [])
        if req_op["kind"] is not None:
            matches = [m for m in matches if m["kind"] == req_op["kind"]]
        if not matches:
            unresolved.add(f"operation:{oid}")
            discrepancies.append(_discrepancy(
                "required_operation_not_observable",
                "not_observable",
                expected={"operation_id": oid, "kind": req_op["kind"]},
                observed=None,
                path=None,
                detail=f"Required operation {oid!r} was not independently observed.",
            ))
        elif all(m["status"] in ("not_observable", "unavailable") for m in matches):
            unresolved.add(f"operation:{oid}")
            discrepancies.append(_discrepancy(
                "required_operation_not_observable",
                "not_observable",
                expected="observed",
                observed=matches[0]["status"],
                path=None,
                detail=f"Required operation {oid!r} is marked {matches[0]['status']!r}.",
            ))
        elif not any(m["status"] in ("observed", "completed") for m in matches):
            unresolved.add(f"operation:{oid}")
            discrepancies.append(_discrepancy(
                "required_operation_failed",
                "reject",
                expected="observed",
                observed=matches[0]["status"],
                path=None,
                detail=f"Required operation {oid!r} did not succeed.",
            ))

    # 4) Independently observed checks bound to exact base or candidate commit+tree.
    trusted_base_checks: list[dict[str, Any]] = []
    trusted_cand_checks: list[dict[str, Any]] = []
    passing_checks_count = 0
    failing_checks_count = 0
    skipped_checks_count = 0

    for chk in norm_checks:
        if not _is_trusted_observer(chk["observed_by"]):
            untrusted_obs_count += 1
            discrepancies.append(_discrepancy(
                "untrusted_check_observer",
                "reject",
                expected="independent_observer",
                observed=chk["observed_by"],
                path=None,
                detail=f"Check {chk['check_id']!r} cannot be attributed to worker/model prose.",
            ))
            continue
        if chk["status"] == "not_observable":
            continue
        expected_commit = git_inv["base_commit"] if chk["phase"] == "base" else git_inv["candidate_commit"]
        expected_tree = git_inv["base_tree"] if chk["phase"] == "base" else git_inv["candidate_tree"]
        if chk["status"] in _CHECK_SKIP_STATUSES and chk["commit"] is None and chk["tree"] is None:
            skipped_checks_count += 1
            if chk["phase"] == "base":
                trusted_base_checks.append(chk)
            else:
                trusted_cand_checks.append(chk)
            continue
        if chk["commit"] != expected_commit or chk["tree"] != expected_tree:
            discrepancies.append(_discrepancy(
                "stale_or_swapped_receipt",
                "reject",
                expected={"phase": chk["phase"], "commit": expected_commit, "tree": expected_tree},
                observed={"phase": chk["phase"], "commit": chk["commit"], "tree": chk["tree"]},
                path=None,
                detail=f"Check {chk['check_id']!r} ({chk['phase']}) is bound to a different commit or tree.",
            ))
            continue
        if chk["status"] in _CHECK_PASS_STATUSES:
            if chk["exit_code"] is not None and chk["exit_code"] != 0:
                failing_checks_count += 1
            else:
                passing_checks_count += 1
        elif chk["status"] in _CHECK_FAIL_STATUSES:
            failing_checks_count += 1
        elif chk["status"] in _CHECK_SKIP_STATUSES:
            skipped_checks_count += 1
        if chk["phase"] == "base":
            trusted_base_checks.append(chk)
        else:
            trusted_cand_checks.append(chk)

    # Evaluate required checks.
    for req_chk in norm_contract["required_checks"]:
        cid = req_chk["check_id"]
        phase = req_chk["phase"]
        pool = trusted_base_checks if phase == "base" else trusted_cand_checks
        matches = [c for c in pool if c["check_id"] == cid]
        if req_chk["kind"] is not None:
            matches = [c for c in matches if c["kind"] == req_chk["kind"]]
        not_obs_matches = [
            c for c in norm_checks
            if c["check_id"] == cid and c["phase"] == phase and c["status"] == "not_observable"
            and _is_trusted_observer(c["observed_by"])
        ]
        if not matches:
            if not_obs_matches:
                if req_chk["mandatory"]:
                    unresolved.add(f"check:{phase}:{cid}")
                    discrepancies.append(_discrepancy(
                        "mandatory_check_not_observable",
                        "not_observable",
                        expected="observed_pass",
                        observed="not_observable",
                        path=None,
                        detail=f"Mandatory {phase} check {cid!r} was not observable.",
                    ))
            elif req_chk["mandatory"]:
                unresolved.add(f"check:{phase}:{cid}")
                discrepancies.append(_discrepancy(
                    "mandatory_check_skipped_or_absent",
                    "hold",
                    expected="pass",
                    observed="absent",
                    path=None,
                    detail=f"Mandatory {phase} check {cid!r} has no independent observation on exact {phase} commit/tree.",
                ))
            continue

        has_pass = any(c["status"] in _CHECK_PASS_STATUSES and (c["exit_code"] is None or c["exit_code"] == 0) for c in matches)
        has_fail = any(c["status"] in _CHECK_FAIL_STATUSES or (c["status"] in _CHECK_PASS_STATUSES and c["exit_code"] not in (None, 0)) for c in matches)
        has_skip = any(c["status"] in _CHECK_SKIP_STATUSES for c in matches)

        if phase == "candidate":
            if has_fail:
                unresolved.add(f"check:{phase}:{cid}")
                if req_chk["mandatory"]:
                    discrepancies.append(_discrepancy(
                        "mandatory_check_failed",
                        "reject",
                        expected="pass",
                        observed="fail",
                        path=None,
                        detail=f"Mandatory candidate check {cid!r} failed on exact candidate commit/tree.",
                    ))
            elif not has_pass and has_skip and req_chk["mandatory"]:
                unresolved.add(f"check:{phase}:{cid}")
                discrepancies.append(_discrepancy(
                    "mandatory_check_skipped_or_absent",
                    "hold",
                    expected="pass",
                    observed="skipped",
                    path=None,
                    detail=f"Mandatory candidate check {cid!r} was skipped.",
                ))
        else:
            # For required base-phase checks, any observed check counts unless absent/skipped.
            if not has_fail and not has_pass and has_skip and req_chk["mandatory"]:
                unresolved.add(f"check:{phase}:{cid}")
                discrepancies.append(_discrepancy(
                    "mandatory_check_skipped_or_absent",
                    "hold",
                    expected="observed",
                    observed="skipped",
                    path=None,
                    detail=f"Mandatory base check {cid!r} was skipped.",
                ))

    # 5) Check outcome coverage via independent passing candidate checks.
    passing_cand_checks = [
        c for c in trusted_cand_checks
        if c["status"] in _CHECK_PASS_STATUSES and (c["exit_code"] is None or c["exit_code"] == 0)
    ]
    covered_outcomes: set[str] = set()
    for chk in passing_cand_checks:
        covered_outcomes.update(chk["outcome_ids"])
    # Also inherit outcome_ids bound in contract.required_checks when that check passed on candidate.
    passing_cand_ids = {c["check_id"] for c in passing_cand_checks}
    for req_chk in norm_contract["required_checks"]:
        if req_chk["phase"] == "candidate" and req_chk["check_id"] in passing_cand_ids:
            covered_outcomes.update(req_chk["outcome_ids"])

    missing_outcomes = sorted(set(norm_contract["intended_outcome_ids"]) - covered_outcomes)
    for oid in missing_outcomes:
        unresolved.add(f"outcome:{oid}")
        discrepancies.append(_discrepancy(
            "missing_required_outcome",
            "reject",
            expected="observed_passing_check",
            observed="missing",
            path=None,
            detail=f"Intended outcome {oid!r} is not verified by any independent passing check on candidate commit/tree.",
        ))

    # 6) Reconcile untrusted claims (worker/model prose is NEVER evidence).
    touched_set = set(git_inv["touched_paths"])
    for claimed_path in norm_claims["claimed_changed_paths"]:
        if claimed_path not in touched_set:
            discrepancies.append(_discrepancy(
                "missing_claimed_change",
                "reject",
                expected="present_in_git_diff_tree",
                observed="absent" if not git_inv["empty_diff"] else "empty_diff",
                path=claimed_path,
                detail=f"Claimed changed path {claimed_path!r} is absent from the actual Git diff-tree.",
            ))

    for claimed_chk in norm_claims["claimed_checks_passed"]:
        if claimed_chk not in passing_cand_ids:
            discrepancies.append(_discrepancy(
                "unsubstantiated_completion_claim",
                "reject",
                expected="independent_passing_check_on_candidate",
                observed="not_observed",
                path=None,
                detail=f"Claimed passing check {claimed_chk!r} lacks independent passing observation on exact candidate commit/tree.",
            ))

    for claimed_oid in norm_claims["claimed_completed_outcomes"]:
        if claimed_oid not in covered_outcomes:
            discrepancies.append(_discrepancy(
                "unsubstantiated_completion_claim",
                "reject",
                expected="independent_outcome_verification",
                observed="not_observed",
                path=None,
                detail=f"Claimed completed outcome {claimed_oid!r} lacks independent passing verification on exact candidate commit/tree.",
            ))

    # 7) P-Stack selective method reconciliation.
    method_reconciliation = _reconcile_methods(
        norm_contract,
        trusted_base_checks,
        trusted_cand_checks,
        norm_claims,
        discrepancies,
        unresolved,
    )

    if norm_claims["claimed_done"]:
        has_unsatisfied_method = any(
            m["selected"] and m["status"] != "satisfied" for m in method_reconciliation.values()
        )
        mandatory_not_passed = any(
            req["mandatory"]
            and req["phase"] == "candidate"
            and req["check_id"] not in passing_cand_ids
            for req in norm_contract["required_checks"]
        )
        if missing_outcomes or mandatory_not_passed or has_unsatisfied_method or (
            git_inv["empty_diff"] and norm_contract["intended_outcome_ids"] and not covered_outcomes
        ):
            discrepancies.append(_discrepancy(
                "unsubstantiated_completion_claim",
                "reject",
                expected="all_outcomes_and_mandatory_checks_verified",
                observed="incomplete",
                path=None,
                detail="Claimed done=true is unsubstantiated by independent candidate evidence.",
            ))

    discrepancies.sort(key=_discrepancy_sort_key)
    status = _compute_status(discrepancies)
    contract_digest = _sha256_canonical(norm_contract)

    body: dict[str, Any] = {
        "schema": INTEGRITY_RECEIPT_SCHEMA,
        "operation_key": operation_key,
        "contract_digest": contract_digest,
        "reconcile_input_digest": reconcile_input_digest,
        "status": status,
        "subject": {
            "repository_id": norm_candidate["repository_id"],
            "base_commit": git_inv["base_commit"],
            "base_tree": git_inv["base_tree"],
            "commit": git_inv["candidate_commit"],
            "tree": git_inv["candidate_tree"],
            "diff_sha256": git_inv["diff_sha256"],
        },
        "git_inventory": git_inv,
        "working_inventory": working_inv,
        "declared_scope": {
            "contract_id": norm_contract["contract_id"],
            "role": norm_contract["role"],
            "permitted_write_scope": norm_contract["permitted_write_scope"],
            "permitted_effects": norm_contract["permitted_effects"],
            "permitted_runner_outputs": norm_contract["permitted_runner_outputs"],
            "intended_outcome_ids": norm_contract["intended_outcome_ids"],
            "required_checks": norm_contract["required_checks"],
            "required_operations": norm_contract["required_operations"],
            "admitted_methods": norm_contract["admitted_methods"],
        },
        "method_reconciliation": method_reconciliation,
        "discrepancies": discrepancies,
        "unresolved_criteria": sorted(unresolved),
        "candidate_lineage": {
            "candidate_schema": norm_candidate["candidate_schema"],
            "matched": cand_matched,
            "candidate_receipt_digest": candidate_receipt_digest,
            "build_receipt_digest": build_receipt_digest,
            "build_lineage": build_lineage,
        },
        "observed_summary": {
            "operations_count": len(norm_ops),
            "checks_count": len(norm_checks),
            "passing_checks": passing_checks_count,
            "failing_checks": failing_checks_count,
            "skipped_checks": skipped_checks_count,
            "not_observable_operations": not_obs_ops_count,
            "untrusted_observations": untrusted_obs_count,
        },
        "invariants": dict(_REQUIRED_INVARIANTS),
    }
    receipt = _seal_integrity_receipt(body)
    rcpt_blob = store.put_blob(canonical_bytes(receipt), media_type="application/json")
    index_record = {
        "operation_key": operation_key,
        "request_digest": reconcile_input_digest,
        "receipt_blob_sha256": rcpt_blob["sha256"],
        "receipt_digest": receipt["digest"],
        "status": receipt["status"],
    }
    with store.transaction() as db:
        prior = db.execute("SELECT document FROM settings WHERE name=?", (op_setting_key,)).fetchone()
        if prior is not None:
            prior_doc = loads(prior[0])
            if prior_doc.get("request_digest") != reconcile_input_digest:
                _refuse(
                    "operation_key_conflict",
                    f"operation_key {operation_key!r} is already bound to a different reconciliation input.",
                    exit_code=4,
                )
            saved = loads(store.get_blob(prior_doc["receipt_blob_sha256"]))
            verified_replay = verify_delivery_integrity_receipt(saved, expected_contract=norm_contract)
            if not verified_replay["valid"]:
                _refuse(
                    "delivery_integrity_contract_mismatch",
                    "Retained integrity receipt contract_digest does not match the replay contract.",
                    exit_code=3,
                )
            return saved
        db.execute("INSERT INTO settings VALUES (?,?)", (op_setting_key, canonical_bytes(index_record).decode("utf-8")))
    return receipt


def inspect_delivery_integrity(store: Any, *, operation_key: str) -> dict[str, Any]:
    """Read a retained IntegrityReceipt/v1 without running Git or mutating state."""
    key_check(operation_key)
    record = store.setting(_SETTING_OP_PREFIX + operation_key)
    if record is None:
        _refuse("delivery_integrity_not_found", f"No integrity receipt found for operation_key {operation_key!r}.", exit_code=3)
    receipt = loads(store.get_blob(record["receipt_blob_sha256"]))
    verify_delivery_integrity_receipt(receipt)
    return receipt


def verify_delivery_integrity_receipt(
    receipt: Any,
    *,
    expected_contract: dict[str, Any] | None = None,
    expected_reconcile_input_digest: str | None = None,
) -> dict[str, Any]:
    """Pure offline verifier for IntegrityReceipt/v1.

    Executes zero subprocesses, performs zero filesystem writes, and accesses no Store.
    """
    if type(receipt) is not dict:
        _refuse("delivery_integrity_receipt_invalid", "Integrity receipt must be a JSON object.")
    _assert_no_floats(receipt, "receipt")
    _validate_schema("integrity-receipt", receipt, "delivery_integrity_receipt_invalid")

    body = {k: v for k, v in receipt.items() if k != "digest"}
    recomputed = _sha256_canonical(body)
    if receipt["digest"] != recomputed:
        _refuse("delivery_integrity_digest_mismatch", "Integrity receipt digest does not match canonical contents.", exit_code=3)

    if receipt["invariants"] != _REQUIRED_INVARIANTS:
        _refuse("delivery_integrity_invariant_violation", "Integrity receipt violates required role-separation invariants.", exit_code=3)

    _hex(receipt["reconcile_input_digest"], _HEX64, "reconcile_input_digest", "delivery_integrity_receipt_invalid")

    git_inv = receipt["git_inventory"]
    expected_inv_sha = _sha256_canonical({
        "base_commit": git_inv["base_commit"],
        "base_tree": git_inv["base_tree"],
        "candidate_commit": git_inv["candidate_commit"],
        "candidate_tree": git_inv["candidate_tree"],
        "diff_sha256": git_inv["diff_sha256"],
        "entries": git_inv["entries"],
        "no_renames_entries": git_inv["no_renames_entries"],
    })
    if git_inv["inventory_sha256"] != expected_inv_sha:
        _refuse(
            "delivery_integrity_inventory_mismatch",
            "Integrity receipt git_inventory.inventory_sha256 does not match canonical inventory contents.",
            exit_code=3,
        )
    subj = receipt["subject"]
    if (
        git_inv["base_commit"] != subj["base_commit"]
        or git_inv["base_tree"] != subj["base_tree"]
        or git_inv["candidate_commit"] != subj["commit"]
        or git_inv["candidate_tree"] != subj["tree"]
        or git_inv["diff_sha256"] != subj["diff_sha256"]
    ):
        _refuse(
            "delivery_integrity_inventory_mismatch",
            "Integrity receipt git_inventory does not match subject lineage fields.",
            exit_code=3,
        )

    expected_status = _compute_status(receipt["discrepancies"])
    if receipt["status"] != expected_status:
        _refuse(
            "delivery_integrity_status_mismatch",
            f"Integrity receipt status {receipt['status']!r} contradicts discrepancies (expected {expected_status!r}).",
            exit_code=3,
        )
    unresolved = receipt["unresolved_criteria"]
    if receipt["status"] == "verified_pass" and unresolved:
        _refuse(
            "delivery_integrity_status_mismatch",
            "Integrity receipt status 'verified_pass' cannot contain unresolved_criteria.",
            exit_code=3,
        )
    for method_id, method_entry in receipt["method_reconciliation"].items():
        if method_entry["selected"] and method_entry["status"] == "rejected":
            if f"method:{method_id}" not in unresolved:
                _refuse(
                    "delivery_integrity_status_mismatch",
                    f"Rejected method {method_id!r} must be listed in unresolved_criteria.",
                    exit_code=3,
                )

    contract_matched: bool | None = None
    reconcile_input_matched: bool | None = None
    valid = True
    if expected_contract is not None:
        norm_contract = _normalize_contract(expected_contract)
        expected_digest = _sha256_canonical(norm_contract)
        contract_matched = receipt["contract_digest"] == expected_digest
        if not contract_matched:
            valid = False
    if expected_reconcile_input_digest is not None:
        expected_input_sha = _hex(expected_reconcile_input_digest, _HEX64, "expected_reconcile_input_digest")
        reconcile_input_matched = receipt["reconcile_input_digest"] == expected_input_sha
        if not reconcile_input_matched:
            valid = False

    return {
        "valid": valid,
        "schema": INTEGRITY_RECEIPT_SCHEMA,
        "operation_key": receipt["operation_key"],
        "digest": receipt["digest"],
        "status": receipt["status"],
        "subject": dict(receipt["subject"]),
        "discrepancies_count": len(receipt["discrepancies"]),
        "unresolved_criteria_count": len(unresolved),
        "contract_matched": contract_matched,
        "reconcile_input_matched": reconcile_input_matched,
        "invariants": dict(receipt["invariants"]),
    }


def build_candidate_handoff(
    store: Any,
    *,
    integrity_receipt: dict[str, Any],
    task_revision: str,
    plan_revision: str | None = None,
    build_receipt: dict[str, Any] | None = None,
    outstanding_gaps: Iterable[str] = (),
) -> dict[str, Any]:
    """Build and persist a closed CandidateHandoff/v1 envelope from a verified IntegrityReceipt/v1."""
    verify_delivery_integrity_receipt(integrity_receipt)
    stored = store.setting(_SETTING_OP_PREFIX + integrity_receipt["operation_key"])
    if stored is None or stored.get("receipt_digest") != integrity_receipt["digest"]:
        _refuse(
            "delivery_integrity_not_found",
            f"Integrity receipt for operation_key {integrity_receipt['operation_key']!r} is not persisted in store.",
            exit_code=3,
        )
    try:
        stored_bytes = store.get_blob(stored["receipt_blob_sha256"])
    except (CodeSenseiError, KeyError):
        _refuse(
            "delivery_integrity_not_found",
            f"Retained integrity receipt blob for operation_key {integrity_receipt['operation_key']!r} is missing.",
            exit_code=3,
        )
    if stored_bytes != canonical_bytes(integrity_receipt):
        _refuse(
            "delivery_integrity_not_found",
            f"Supplied integrity receipt does not match the persisted receipt for operation_key {integrity_receipt['operation_key']!r}.",
            exit_code=3,
        )
    integrity_status = integrity_receipt["status"]
    if integrity_status == "rejected":
        _refuse(
            "delivery_integrity_rejected",
            "Cannot build CandidateHandoff/v1 from a rejected IntegrityReceipt/v1.",
            exit_code=3,
        )
    admissible = integrity_status == "verified_pass"
    task_rev = _safe_revision_id(task_revision, "task_revision")
    plan_rev = _safe_revision_id(plan_revision, "plan_revision") if plan_revision is not None else None
    gaps = {_nonempty_str(g, "outstanding_gaps") for g in outstanding_gaps}
    gaps.update(integrity_receipt["unresolved_criteria"])
    if not admissible:
        gaps.add(f"integrity_status:{integrity_status}")

    subj = integrity_receipt["subject"]
    carried_lineage = integrity_receipt["candidate_lineage"]
    br_digest: str | None = carried_lineage["build_receipt_digest"]
    br_lineage: dict[str, Any] | None = carried_lineage["build_lineage"]

    if br_lineage is not None and br_lineage.get("matched") is False:
        _refuse(
            "stale_or_swapped_receipt",
            "Integrity receipt records build_lineage.matched=false; cannot emit CandidateHandoff/v1.",
            exit_code=3,
        )
    if integrity_status == "verified_pass" and carried_lineage.get("matched") is False:
        _refuse(
            "stale_or_swapped_receipt",
            "verified_pass integrity receipt records candidate_lineage.matched=false; cannot emit CandidateHandoff/v1.",
            exit_code=3,
        )

    if build_receipt is not None:
        _assert_no_floats(build_receipt, "build_receipt")
        validated_br = validate_build_receipt(build_receipt)
        computed_br_digest = _sha256_canonical(validated_br)
        for br_field, subj_field in (
            ("base_commit", "base_commit"),
            ("commit", "commit"),
            ("tree", "tree"),
            ("diff_sha256", "diff_sha256"),
        ):
            if validated_br[br_field] != subj[subj_field]:
                _refuse(
                    "stale_or_swapped_receipt",
                    f"build_receipt.{br_field} does not match integrity receipt subject.{subj_field}.",
                    exit_code=3,
                )
        if br_digest is not None and br_digest != computed_br_digest:
            _refuse(
                "stale_or_swapped_receipt",
                "Supplied build_receipt digest conflicts with integrity receipt build_receipt_digest.",
                exit_code=3,
            )
        if br_lineage is not None:
            if not br_lineage["matched"]:
                _refuse(
                    "stale_or_swapped_receipt",
                    "Integrity receipt records build_lineage.matched=false; cannot promote build receipt in handoff.",
                    exit_code=3,
                )
            for field in (
                "receipt_id",
                "operation_id",
                "stage",
                "scope",
                "base_commit",
                "commit",
                "tree",
                "diff_sha256",
                "output_sha256",
                "authenticated",
            ):
                if br_lineage[field] != validated_br[field]:
                    _refuse(
                        "stale_or_swapped_receipt",
                        f"Supplied build_receipt.{field} conflicts with integrity receipt build_lineage.{field}.",
                        exit_code=3,
                    )
            carried_matched = br_lineage["matched"]
        else:
            carried_matched = True
        br_digest = computed_br_digest
        br_lineage = {
            "receipt_id": validated_br["receipt_id"],
            "operation_id": validated_br["operation_id"],
            "stage": validated_br["stage"],
            "scope": validated_br["scope"],
            "base_commit": validated_br["base_commit"],
            "commit": validated_br["commit"],
            "tree": validated_br["tree"],
            "diff_sha256": validated_br["diff_sha256"],
            "output_sha256": validated_br["output_sha256"],
            "authenticated": validated_br["authenticated"],
            "matched": carried_matched,
        }

    body: dict[str, Any] = {
        "schema": CANDIDATE_HANDOFF_SCHEMA,
        "subject": {
            "repo": subj["repository_id"],
            "base": subj["base_commit"],
            "head": subj["commit"],
            "tree": subj["tree"],
            "diff_sha256": subj["diff_sha256"],
        },
        "task_revision": task_rev,
        "plan_revision": plan_rev,
        "integrity_status": integrity_status,
        "integrity_status_admissible": admissible,
        "integrity_receipt_digest": integrity_receipt["digest"],
        "build_receipt_digest": br_digest,
        "build_lineage": br_lineage,
        "outstanding_gaps": sorted(gaps),
        "qa_passed": False,
        "native_review_approved": False,
        "delivery_authorized": False,
        "publication": None,
    }
    handoff = dict(body)
    handoff["digest"] = _sha256_canonical(body)
    _validate_schema("candidate-handoff", handoff, "candidate_handoff_invalid")

    blob = store.put_blob(canonical_bytes(handoff), media_type="application/json")
    setting_key = _SETTING_HANDOFF_PREFIX + handoff["digest"]
    with store.transaction() as db:
        prior = db.execute("SELECT document FROM settings WHERE name=?", (setting_key,)).fetchone()
        if prior is None:
            record = {
                "digest": handoff["digest"],
                "blob_sha256": blob["sha256"],
                "integrity_receipt_digest": handoff["integrity_receipt_digest"],
                "integrity_status": handoff["integrity_status"],
            }
            db.execute("INSERT INTO settings VALUES (?,?)", (setting_key, canonical_bytes(record).decode("utf-8")))
    return handoff


def inspect_candidate_handoff(store: Any, *, handoff_digest: str) -> dict[str, Any]:
    """Read and validate a retained CandidateHandoff/v1 without mutating state."""
    expected_digest = _hex(handoff_digest, _HEX64, "handoff_digest")
    record = store.setting(_SETTING_HANDOFF_PREFIX + expected_digest)
    if record is None:
        _refuse(
            "candidate_handoff_not_found",
            f"No candidate handoff found for digest {expected_digest!r}.",
            exit_code=3,
        )
    handoff = loads(store.get_blob(record["blob_sha256"]))
    _assert_no_floats(handoff, "handoff")
    _validate_schema("candidate-handoff", handoff, "candidate_handoff_invalid")
    body = {k: v for k, v in handoff.items() if k != "digest"}
    recomputed = _sha256_canonical(body)
    if handoff["digest"] != recomputed or handoff["digest"] != expected_digest:
        _refuse(
            "candidate_handoff_digest_mismatch",
            "Retained candidate handoff digest does not match canonical contents.",
            exit_code=3,
        )
    if (
        handoff["qa_passed"] is not False
        or handoff["native_review_approved"] is not False
        or handoff["delivery_authorized"] is not False
        or handoff["publication"] is not None
    ):
        _refuse(
            "candidate_handoff_invariant_violation",
            "Retained candidate handoff violates required role-separation invariants.",
            exit_code=3,
        )
    if handoff["integrity_status"] == "rejected":
        _refuse(
            "delivery_integrity_rejected",
            "Retained candidate handoff cannot carry a rejected integrity status.",
            exit_code=3,
        )
    if handoff["integrity_status_admissible"] is not (handoff["integrity_status"] == "verified_pass"):
        _refuse(
            "candidate_handoff_invalid",
            "Retained candidate handoff integrity_status_admissible contradicts integrity_status.",
            exit_code=3,
        )
    return handoff
