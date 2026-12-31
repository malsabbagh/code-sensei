"""Product-local context identities and coverage checks. No execution authority."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from types import MappingProxyType
from typing import Any

from jsonschema import Draft202012Validator

from .errors import CodeSenseiError
from .paths import safe_relative
from .validation import canonical_bytes, digest, loads

REQUEST_SCHEMA = "sensei.code.context-request/1"
MANIFEST_SCHEMA = "sensei.code.selection-manifest/1"


def _refuse(code: str, message: str) -> None:
    raise CodeSenseiError(code, message)


@cache
def _validator(name: str) -> Draft202012Validator:
    resource = files("code_sensei.resources").joinpath("schemas", "context-v1", name + ".schema.json")
    return Draft202012Validator(loads(resource.read_bytes()))


def _closed(name: str, value: dict[str, Any]) -> dict[str, Any]:
    # Strict JSON check, then an independent copy for normalization. Schema
    # errors can contain private values, so only return the fixed error code.
    result = loads(canonical_bytes(value))
    if not _validator(name).is_valid(result):
        _refuse("context_schema_invalid", "The context record violates its closed schema.")
    return result


def _ordered(rows: list[dict], key: str) -> list[dict]:
    if len({row[key] for row in rows}) != len(rows):
        _refuse("context_duplicate", "Context record keys must be distinct.")
    return sorted(rows, key=lambda row: row[key])


def validate_context_path_uniqueness(document: dict[str, Any]) -> None:
    """Check record shape and per-array path uniqueness without a checkout.

    Consumers still need the native readers for identities, permissions and
    coverage. Reject conflicting rows before constructing a path-keyed map.
    """
    schema = document.get("schema") if type(document) is dict else None
    if schema == REQUEST_SCHEMA:
        _ordered(_closed("context-request", document)["edit_targets"], "path")
    elif schema == MANIFEST_SCHEMA:
        _ordered(_closed("selection-manifest", document)["evidence"], "path")
    else:
        _refuse("context_schema_invalid", "Expected a context request or selection manifest.")


def path_in_scope(path: str, scope: str) -> bool:
    """Treat a slash-terminated scope as a directory and others as literal files."""
    return path.startswith(scope) if scope.endswith("/") else path == scope


def _within(path: str, scopes: list[str]) -> bool:
    return any(path_in_scope(path, scope) for scope in scopes)


def _path(path: str, *, directory: bool = False) -> str:
    value = safe_relative(path, allow_directory=directory)
    if value.startswith(("~", "-", ":")) or ":" in value:
        _refuse("invalid_path", "Context paths must be literal repository-relative paths.")
    return value


def _scopes(scopes: list[str]) -> list[str]:
    for scope in scopes:
        _path(scope, directory=True)
    if len({scope.rstrip("/") for scope in scopes}) != len(scopes):
        _refuse("context_duplicate", "A path cannot name both a file and a directory in one scope list.")
    return sorted(scopes)


def _request(document: dict[str, Any], *, seal: bool) -> bytes:
    if seal:
        document = {"schema": REQUEST_SCHEMA, "mode": "full", "index": None, **document,
                    "digest": "0" * 64}
    result = _closed("context-request", document)
    if len(result["base_commit"]) != len(result["base_tree"]):
        _refuse("context_subject_mismatch", "The base commit and tree must use the same Git object format.")
    for key in ("read_scopes", "required_reads", "write_scopes"):
        result[key] = _scopes(result[key])
    for key in ("candidates", "include_hints"):
        result[key] = sorted(_path(path) for path in result[key])
    result["input_refs"] = _ordered(result["input_refs"], "port")
    result["edit_targets"] = _ordered(result["edit_targets"], "path")
    reads, writes = result["read_scopes"], result["write_scopes"]
    candidates = set(result["candidates"])
    targets = {row["path"]: row["operation"] for row in result["edit_targets"]}
    new_files = {path for path, operation in targets.items() if operation == "create"}
    baselines = targets.keys() - new_files
    if any(not _within(scope, reads) for scope in result["required_reads"]):
        _refuse("context_scope_denied", "A required read is outside its authorized scope.")
    if any(not _within(_path(path), writes) for path in targets):
        _refuse("context_scope_denied", "An edit target is outside its authorized write scope.")
    for path in targets:
        parts = path.split("/")
        if any("/".join(parts[:i]) in targets for i in range(1, len(parts))):
            _refuse("context_edit_conflict", "An edit target conflicts with another target's file path.")
    if result["mode"] == "selected":
        if any(not _within(path, reads) and path not in baselines for path in candidates):
            _refuse("context_scope_denied", "A candidate is outside its authorized read or edit scope.")
        if not baselines <= candidates or new_files & candidates:
            _refuse("context_edit_conflict", "Existing edits need candidate baselines, and new files need absence.")
        if not set(result["include_hints"]) <= candidates:
            _refuse("context_scope_denied", "Include hints must stay inside the approved candidates.")
        if any(not any(path_in_scope(path, scope) for path in targets) for scope in writes):
            _refuse("context_edit_conflict", "Each selected-mode write scope needs a concrete target.")
    elif candidates or result["index"] is not None or result["include_hints"] or result["allow_partial"]:
        _refuse("context_policy_conflict", "Full mode cannot request candidate narrowing, snapshots, or partial coverage.")
    return _identity(result, seal=seal)


def _identity(record: dict[str, Any], *, seal: bool) -> bytes:
    expected = digest(record)
    if not seal and record["digest"] != expected:
        _refuse("context_digest_mismatch", "The context digest differs from the canonical record.")
    record["digest"] = expected
    return canonical_bytes(record)


@dataclass(frozen=True, init=False)
class ContextRequest:
    """Validated private request. Construction verifies the supplied digest."""

    _canonical: bytes

    def __init__(self, document: dict[str, Any]):
        object.__setattr__(self, "_canonical", _request(document, seal=False))

    @classmethod
    def seal(cls, document: dict[str, Any]) -> ContextRequest:
        """Seal caller-built input. A supplied digest always has to verify."""
        if not isinstance(document, dict):
            _refuse("context_schema_invalid", "A context request must be a JSON object.")
        if "digest" in document:
            return cls(document)
        result = object.__new__(cls)
        object.__setattr__(result, "_canonical", _request(document, seal=True))
        return result

    def to_document(self) -> dict[str, Any]:
        return loads(self._canonical)


@dataclass(frozen=True)
class PinnedFile:
    """Native observation of a complete regular UTF-8 Git blob."""

    sha256: str
    bytes: int


@dataclass(frozen=True)
class PinnedInventory:
    """Metadata from the caller's pinned base. None denotes an occupied path
    whose complete source has not been verified.
    """

    repo: str
    commit: str
    tree: str
    files: Mapping[str, PinnedFile | None]

    def __post_init__(self) -> None:
        object.__setattr__(self, "files", MappingProxyType(dict(self.files)))


_ORIGIN = {
    "observed": ("pinned_git", "exact"),
    "intended": ("approved_rule", "exact"),
    "advisory": ("advisory_inference", "advisory"),
    "runtime_verified": ("native_verifier", "exact"),
}


def _selection_rows(
    request: dict[str, Any], inventory: PinnedInventory, rows: list[dict[str, Any]], *, seal: bool,
) -> tuple[str, list[str]]:
    if (inventory.repo, inventory.commit, inventory.tree) != (request["repo"], request["base_commit"], request["base_tree"]):
        _refuse("context_subject_mismatch", "The inventory differs from the pinned request subject.")
    files = inventory.files
    targets = {row["path"]: row["operation"] for row in request["edit_targets"]}
    new_files = {path for path, operation in targets.items() if operation == "create"}
    baselines = targets.keys() - new_files
    for path in new_files:
        parts = path.split("/")
        if (path in files or any(name.startswith(path + "/") for name in files)
                or any("/".join(parts[:i]) in files for i in range(1, len(parts)))):
            _refuse("context_false_new_file", "A new-file target conflicts with the pinned inventory.")
    read_scopes = request["required_reads"]
    required = {name for name in files if _within(name, read_scopes)} | {
        scope for scope in read_scopes if not scope.endswith("/")
    } | baselines
    missing_scope = any(scope.endswith("/") and not any(path.startswith(scope) for path in required)
                        for scope in read_scopes)
    full = request["mode"] == "full"
    if full:
        scopes = request["read_scopes"] + request["write_scopes"]
        universe = {path for path in files if _within(path, scopes)} | required
    else:
        universe = set(request["candidates"])
        if not required <= universe:
            _refuse("context_required_source", "The candidate set omits a required read or edit baseline.")
    if {row["path"] for row in rows} != universe:
        _refuse("context_coverage_mismatch", "Evidence rows must account for every permitted candidate.")
    selected, missing, total = set(), set(), 0
    for row in rows:
        path = _path(row["path"])
        source = files.get(path)
        if (row["provenance"], row["confidence"]) != _ORIGIN[row["origin"]] or (
            row["origin"] != "observed" and row["reference_digest"] is None
        ):
            _refuse("context_evidence_conflict", "Evidence provenance and confidence disagree.")
        if row["disposition"] == "selected":
            if source is None or (row["sha256"], row["bytes"]) != (source.sha256, source.bytes):
                _refuse("context_source_mismatch", "Selected evidence differs from the complete pinned source.")
            reason = ("edit_baseline" if path in baselines else "required_read" if path in required else
                      "full_inventory" if full else "selected_for_task")
            if row["reason"] != reason or row["coverage"] != "complete":
                _refuse("context_evidence_conflict", "Selected evidence has inconsistent coverage or reason.")
            selected.add(path)
            total += source.bytes
        else:
            excluded = row["disposition"] == "excluded"
            if (row["sha256"] is not None or row["bytes"] != 0
                    or row["coverage"] != ("omitted" if excluded else "unavailable")
                    or row["reason"] != ("not_selected" if excluded else "source_unavailable")):
                _refuse("context_evidence_conflict", "Unavailable or excluded evidence cannot claim complete source.")
            if excluded and (full or path in required):
                _refuse("context_required_source", "Required or full-mode source cannot be excluded.")
            if not excluded:
                missing.add(path)
        evidence_id = digest({key: value for key, value in row.items() if key != "id"})
        if not seal and evidence_id != row["id"]:
            _refuse("context_digest_mismatch", "An evidence identity differs from its canonical row.")
        row["id"] = evidence_id

    actions = []
    budget = request["budget"]
    if total > budget["max_source_bytes"]:
        actions.append("review_source_budget")
    if len(rows) + len(new_files) > budget["max_evidence_items"]:
        actions.append("review_evidence_budget")
    blocked = bool(actions)
    missing_required = missing_scope or bool(required - selected)
    if missing_required:
        actions.append("supply_required_source")
    if missing - required:
        actions.append("supply_candidate_source")
    if blocked:
        outcome = "blocked"
    elif missing_required:
        outcome = "needs_evidence"
    elif missing:
        outcome = "partial" if selected and request["allow_partial"] else "needs_evidence"
    else:
        outcome = "ready"
    return outcome, sorted(actions)


def _manifest(document: dict, request: ContextRequest, inventory: PinnedInventory, *, seal: bool) -> bytes:
    result = _closed("selection-manifest", document)
    subject = request.to_document()
    if result["request_digest"] != subject["digest"]:
        _refuse("context_subject_mismatch", "The selection manifest belongs to a different request.")
    rows = _ordered(result["evidence"], "path")
    outcome, actions = _selection_rows(subject, inventory, rows, seal=seal)
    if not seal and (result["outcome"] != outcome or sorted(result["remediation"]) != actions):
        _refuse("context_coverage_mismatch", "The reported outcome differs from independently checked coverage.")
    result.update(evidence=sorted(rows, key=lambda row: row["id"]), outcome=outcome, remediation=actions)
    return _identity(result, seal=seal)


@dataclass(frozen=True, init=False)
class SelectionManifest:
    """Validate complete-file identities and derive coverage against native pins."""

    _canonical: bytes

    def __init__(self, document: dict[str, Any], *, request: ContextRequest, inventory: PinnedInventory):
        object.__setattr__(self, "_canonical", _manifest(document, request, inventory, seal=False))

    @classmethod
    def seal(
        cls, evidence: list[dict[str, Any]], *, request: ContextRequest, inventory: PinnedInventory,
    ) -> SelectionManifest:
        if not isinstance(evidence, list) or any(type(row) is not dict or "id" in row for row in evidence):
            _refuse("context_schema_invalid", "Sealing requires an array of evidence rows without IDs.")
        document = {
            "schema": MANIFEST_SCHEMA, "request_digest": request.to_document()["digest"], "outcome": "ready",
            "remediation": [], "evidence": [{"id": "0" * 64, **row} for row in evidence], "digest": "0" * 64,
        }
        result = object.__new__(cls)
        object.__setattr__(result, "_canonical", _manifest(document, request, inventory, seal=True))
        return result

    def to_document(self) -> dict[str, Any]:
        return loads(self._canonical)

    def require_ready(self) -> None:
        """Require complete local coverage before the host checks normal admission."""
        result = self.to_document()
        if result["outcome"] != "ready":
            raise CodeSenseiError(
                "context_not_ready", "Context coverage is insufficient for ordinary admission.",
                recovery=[{"action": action} for action in result["remediation"]],
            )

    def redacted(self) -> dict[str, Any]:
        result = self.to_document()
        counts = Counter(row["disposition"] for row in result["evidence"])
        return {
            "outcome": result["outcome"], "remediation": result["remediation"],
            "counts": {key: counts[key] for key in ("selected", "excluded", "missing")},
        }
