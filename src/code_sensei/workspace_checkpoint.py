"""CodeSensei binding for the normative Sensei Durable Workspace v1 contract (#139).

Implements ManagerSensei #124 contract v1.0.0 (layout version 1) using
vendored JSON Schema Draft 2020-12 definitions and zero peer runtime
dependencies. CodeSensei retains sole ownership of its private SQLite store
(``user_version=13``), blobs, worktree leases, keyed attempts, build receipts,
and #135 delivery-integrity / CandidateHandoff/v1 records.

Three-tier authority model:
- Tier 1: Private Code ``state.sqlite3`` + ``blobs/`` + Git worktree lease.
- Tier 2: Immutable redacted exports (``manifest.json``, ``artifacts/sha256/``,
  ``checkpoints/*.checkpoint.json``, ``events/*.jsonl``, ``design/``,
  ``stories/``, ``tickets/``). Never grants approval or dispatch authority.
- Tier 3: Disposable derived views (``status/derived-status.json``,
  ``status/timeline.md``). Always ``authoritative: false``, ``disposable: true``,
  ``dispatch_authority: false``.
"""
from __future__ import annotations

from collections import defaultdict
import functools
import hashlib
import heapq
from importlib import resources
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import tempfile
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from . import __version__
from .errors import CodeSenseiError
from .validation import canonical_bytes, loads

CONTRACT_VERSION = "1.0.0"
WORKSPACE_LAYOUT_VERSION = 1
PRODUCT = "code-sensei"
PRODUCTS = ("manager-sensei", "code-sensei", "review-sensei", "qa-sensei")
PRODUCT_SET = frozenset(PRODUCTS)

MANAGER_124_COMMIT_PIN = "9757423e44ee26c6edcd0157bd8a5be270d3611a"
MANAGER_124_FIXTURE_MANIFEST_SHA256 = "5af54ac7cc1795439a9379892eb1add813ba78fc6784bcf37a017dd4b5ebb3dd"

SCHEMA_ROOT = "sensei.workspace.root/1.0"
SCHEMA_RUN_MANIFEST = "sensei.workspace.run-manifest/1.0"
SCHEMA_ARTIFACT_REF = "sensei.workspace.artifact-ref/1.0"
SCHEMA_CHECKPOINT = "sensei.workspace.checkpoint/1.0"
SCHEMA_EVENT = "sensei.workspace.event/1.0"
SCHEMA_CAPABILITIES = "sensei.workspace.capabilities/1.0"
SCHEMA_DERIVED_STATUS = "sensei.workspace.derived-status/1.0"
SCHEMA_DESIGN = "sensei.workspace.design/1.0"
SCHEMA_STORY = "sensei.workspace.story/1.0"
SCHEMA_TICKET = "sensei.workspace.ticket/1.0"

WORKSPACE_ROOT_FILENAME = "workspace.v1.json"
RUN_MANIFEST_FILENAME = "manifest.json"
DERIVED_STATUS_FILENAME = "derived-status.json"
TIMELINE_MARKDOWN_FILENAME = "timeline.md"
CODE_EVENTS_FILENAME = "code-sensei.jsonl"
NATIVE_STATE_SUBDIR = "native-state"

AUTHORITY_MODES = frozenset({
    "native_authoritative",
    "adopted_native",
    "projected_from_remote",
    "read_only_replica",
})
WRITER_ELIGIBILITIES = frozenset({
    "eligible_native_owner",
    "inspect_only",
    "held_requires_reconcile",
})
EXECUTION_STATES = frozenset({
    "not_started",
    "running",
    "completed",
    "failed",
    "cancelled",
    "unknown",
})
EFFECT_CERTAINTIES = frozenset({
    "not_requested",
    "not_sent",
    "pending",
    "confirmed",
    "unknown",
})
ACKNOWLEDGMENT_STATES = frozenset({
    "not_started",
    "intent_committed",
    "dispatched_unacknowledged",
    "receipt_staged",
    "acknowledged",
    "not_sent",
    "unknown",
    "superseded",
})
NEXT_SAFE_ACTIONS = frozenset({
    "inspect",
    "reconcile",
    "resume",
    "replay",
    "hold",
    "unsupported",
})
FRESHNESS_MODES = frozenset({
    "fresh_readback",
    "last_seen_export",
    "offline_archive",
})
STORAGE_BACKEND_KINDS = frozenset({
    "local_private_fs",
    "hosted_durable_private",
    "unavailable",
})
FORBIDDEN_AUTHORITATIVE_BACKENDS = frozenset({
    "actions_cache",
    "shared_network_sqlite",
})
NATIVE_STORE_KINDS = frozenset({
    "sqlite_v2",
    "sqlite_v1",
    "sqlite_private",
    "frozen_bundle",
    "remote_pr_ledger",
    "planner_draft",
})
ARTIFACT_CLASSIFICATIONS = frozenset({
    "redacted_export",
    "immutable_snapshot",
    "native_receipt_export",
    "evidence_bundle_ref",
    "derived_view",
})
CAPABILITY_LEVELS = frozenset({"supported", "unsupported", "conditional"})
PRESENCE_STATES = frozenset({"present", "absent", "stale", "corrupt", "incompatible_version"})
SNAPSHOT_SCHEMAS = frozenset({SCHEMA_DESIGN, SCHEMA_STORY, SCHEMA_TICKET})
RUN_SUBDIRS = ("design", "stories", "tickets", "checkpoints", "artifacts", "events", "status")

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
WORKSPACE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
RUN_NAMESPACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}--[0-9a-f]{12}$")
SANITIZE_RUN_RE = re.compile(r"[^A-Za-z0-9._-]+")
MEDIA_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$", re.IGNORECASE)
RELATIVE_ARTIFACT_RE = re.compile(r"^artifacts/sha256/([0-9a-f]{64})$")

# Bounded high-confidence secret detector matching Manager #124.
_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{20,}"),
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)^(?:api_key|access_token|refresh_token|private_key|client_secret|password|authorization|raw_prompt)$"
)
_SCHEMA_FILES = (
    "artifact-ref.schema.json",
    "capability-matrix.schema.json",
    "checkpoint.schema.json",
    "derived-status.schema.json",
    "event.schema.json",
    "run-manifest.schema.json",
    "snapshot-records.schema.json",
    "workspace-root.schema.json",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _refuse(code: str, message: str, *, exit_code: int = 3) -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code)


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _canonical_json(value: Any) -> bytes:
    return canonical_bytes(value)


def _parse_strict_json(raw: bytes, code: str = "invalid_workspace_contract") -> Any:
    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise ValueError(f"Non-finite JSON constant: {token!r}")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_dups, parse_constant=_reject_const)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        raise CodeSenseiError(code, f"Invalid strict JSON payload: {exc}", exit_code=3) from exc


def _check_closed(doc: Any, required: set[str], optional: set[str], where: str) -> None:
    if type(doc) is not dict:
        _refuse("invalid_workspace_contract", f"{where} must be a JSON object.", exit_code=2)
    missing = required - set(doc.keys())
    if missing:
        _refuse("invalid_workspace_contract", f"{where} missing required field(s): {', '.join(sorted(missing))}.", exit_code=2)
    extra = set(doc.keys()) - (required | optional)
    if extra:
        _refuse("invalid_workspace_contract", f"{where} contains unexpected field(s): {', '.join(sorted(extra))}.", exit_code=2)


def _require_hex64(value: Any, where: str, code: str = "invalid_workspace_contract") -> str:
    if type(value) is not str or not _HEX64.fullmatch(value):
        _refuse(code, f"{where} must be 64 lowercase hex characters.", exit_code=2)
    return value


def _require_nonempty_str(value: Any, where: str, *, max_len: int = 256, code: str = "invalid_workspace_contract") -> str:
    if type(value) is not str or not (1 <= len(value) <= max_len) or not value.strip() or "\x00" in value:
        _refuse(code, f"{where} must be a nonempty string (<= {max_len}) without NUL bytes.", exit_code=2)
    return value


def _require_bounded_str(value: Any, where: str, *, max_len: int = 512) -> str:
    if type(value) is not str or len(value) > max_len or "\x00" in value:
        _refuse("invalid_workspace_contract", f"{where} must be a string (<= {max_len}) without NUL bytes.", exit_code=2)
    return value


def _require_int_ge(value: Any, minimum: int, where: str) -> int:
    if type(value) is not int or value < minimum:
        _refuse("invalid_workspace_contract", f"{where} must be an integer >= {minimum}.", exit_code=2)
    return value


def _scan_no_secrets(value: Any, where: str) -> None:
    """Fail closed if shared redacted export fields contain obvious secrets or raw prompts."""
    if isinstance(value, str):
        for pat in _SECRET_PATTERNS:
            if pat.search(value):
                _refuse("secret_leak_detected", f"Potential secret material detected in {where}.", exit_code=3)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and _SENSITIVE_KEY_RE.fullmatch(key) and item not in (None, "", False):
                _refuse("secret_leak_detected", f"Forbidden sensitive field '{key}' in {where}.", exit_code=3)
            _scan_no_secrets(item, f"{where}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _scan_no_secrets(item, f"{where}[{idx}]")


def _require_regular_non_symlink_path(
    path: Path,
    *,
    allow_missing: bool = False,
    expect_dir: bool = False,
) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        if allow_missing:
            return None
        _refuse("invalid_workspace_root", f"Path does not exist: {path}.", exit_code=3)
    if stat.S_ISLNK(info.st_mode):
        _refuse("unsafe_workspace_path", f"Symlink path is refused: {path}.", exit_code=3)
    if expect_dir and not stat.S_ISDIR(info.st_mode):
        _refuse("unsafe_workspace_path", f"Expected directory path: {path}.", exit_code=3)
    if not expect_dir and not stat.S_ISREG(info.st_mode):
        _refuse("unsafe_workspace_path", f"Expected regular file path: {path}.", exit_code=3)
    return info


def _load_json_no_symlink(path: Path, *, max_bytes: int = 16 * 1024 * 1024) -> Any:
    info = _require_regular_non_symlink_path(path, allow_missing=False, expect_dir=False)
    assert info is not None
    if info.st_size > max_bytes:
        _refuse("invalid_workspace_contract", f"File exceeds byte limit: {path.name}.", exit_code=2)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise CodeSenseiError("unsafe_workspace_path", f"Cannot safely read {path.name}.", exit_code=3) from exc
    return _parse_strict_json(raw)


def _read_regular_bytes_no_symlink(
    path: Path,
    *,
    max_bytes: int = 16 * 1024 * 1024,
    code: str = "unsafe_workspace_path",
) -> bytes:
    info = _require_regular_non_symlink_path(path, allow_missing=False, expect_dir=False)
    assert info is not None
    if info.st_size > max_bytes:
        _refuse(code, f"File exceeds byte limit ({max_bytes}): {path.name}.", exit_code=3)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as exc:
        raise CodeSenseiError(code, f"Cannot safely read {path.name}: {exc}", exit_code=3) from exc
    if len(data) > max_bytes:
        _refuse(code, f"File exceeds byte limit ({max_bytes}): {path.name}.", exit_code=3)
    return data


def _read_regular_text_no_symlink(
    path: Path,
    *,
    max_bytes: int = 16 * 1024 * 1024,
    code: str = "corrupt_event_log",
) -> str:
    raw = _read_regular_bytes_no_symlink(path, max_bytes=max_bytes, code=code)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CodeSenseiError(code, f"Invalid UTF-8 in {path.name}: {exc}", exit_code=3) from exc


def _copy_private_tree_no_symlinks(
    src_dir: Path,
    dst_dir: Path,
    *,
    max_total_bytes: int = 64 * 1024 * 1024,
    max_file_bytes: int = 16 * 1024 * 1024,
) -> int:
    """Copy directory tree strictly rejecting symlinks/special files and enforcing byte caps."""
    _require_regular_non_symlink_path(src_dir, allow_missing=False, expect_dir=True)
    _ensure_private_dir(dst_dir)
    total = 0
    for entry in sorted(src_dir.iterdir(), key=lambda p: p.name):
        info = _require_regular_non_symlink_path(entry, allow_missing=False, expect_dir=entry.is_dir() and not entry.is_symlink())
        assert info is not None
        if stat.S_ISDIR(info.st_mode):
            total += _copy_private_tree_no_symlinks(
                entry,
                dst_dir / entry.name,
                max_total_bytes=max_total_bytes - total,
                max_file_bytes=max_file_bytes,
            )
        else:
            raw = _read_regular_bytes_no_symlink(entry, max_bytes=min(max_file_bytes, max_total_bytes - total), code="unsafe_workspace_path")
            total += len(raw)
            if total > max_total_bytes:
                _refuse("invalid_workspace_contract", f"Copied workspace tree exceeds {max_total_bytes} byte limit.", exit_code=3)
            _atomic_write_private(dst_dir / entry.name, raw)
    return total


def _resolve_run_state_dir(rdir: Path, manifest: dict[str, Any]) -> str:
    """Only honor adopted_from when authority_mode is explicitly adopted_native."""
    if manifest["authority_mode"] == "adopted_native":
        adopted = manifest["native_store"].get("adopted_from")
        if not isinstance(adopted, str) or not os.path.isabs(adopted):
            _refuse("invalid_workspace_contract", "adopted_native run manifest requires absolute adopted_from.", exit_code=2)
        return adopted
    return str(rdir / "checkpoints" / NATIVE_STATE_SUBDIR)


def _atomic_write_private(path: Path, raw: bytes, *, immutable: bool = False) -> None:
    """Atomically write private bytes (0o600) using descriptor-relative checks and link-no-overwrite for immutable files."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _require_regular_non_symlink_path(path.parent, allow_missing=False, expect_dir=True)
    use_dir_fd = (
        os.name == "posix"
        and hasattr(os, "O_DIRECTORY")
        and os.replace in os.supports_dir_fd
        and os.lstat in os.supports_dir_fd
    )
    if use_dir_fd:
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        parent_fd = os.open(path.parent, dir_flags)
        tmp_name: str | None = None
        try:
            try:
                info = os.lstat(path.name, dir_fd=parent_fd)
            except FileNotFoundError:
                info = None
            if info is not None:
                if stat.S_ISLNK(info.st_mode):
                    _refuse("unsafe_workspace_path", f"Symlink path is refused: {path}.", exit_code=3)
                if not stat.S_ISREG(info.st_mode):
                    _refuse("unsafe_workspace_path", f"Expected regular file path: {path}.", exit_code=3)
                if immutable:
                    rfd = os.open(path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
                    with os.fdopen(rfd, "rb") as rfh:
                        existing = rfh.read()
                    if existing == raw:
                        return
                    _refuse("workspace_artifact_conflict", f"Immutable workspace file already exists with different content: {path.name}.", exit_code=4)
            fd, tmp_name = tempfile.mkstemp(prefix=".ws-", dir=path.parent)
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            if immutable and os.link in os.supports_dir_fd:
                try:
                    os.link(Path(tmp_name).name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                except FileExistsError:
                    rfd = os.open(path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
                    with os.fdopen(rfd, "rb") as rfh:
                        if not stat.S_ISREG(os.fstat(rfh.fileno()).st_mode):
                            _refuse("unsafe_workspace_path", f"Expected regular file path: {path}.", exit_code=3)
                        existing = rfh.read()
                    if existing == raw:
                        return
                    _refuse("workspace_artifact_conflict", f"Immutable workspace file already exists with different content: {path.name}.", exit_code=4)
                else:
                    os.unlink(tmp_name)
                    tmp_name = None
            else:
                os.replace(Path(tmp_name).name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                tmp_name = None
        except OSError as exc:
            raise CodeSenseiError("unsafe_workspace_path", f"Cannot safely write {path.name}: {exc}", exit_code=3) from exc
        finally:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            os.close(parent_fd)
        return

    if path.exists() or path.is_symlink():
        _require_regular_non_symlink_path(path, allow_missing=False, expect_dir=False)
        if immutable:
            existing = _read_regular_bytes_no_symlink(path, code="unsafe_workspace_path")
            if existing == raw:
                return
            _refuse("workspace_artifact_conflict", f"Immutable workspace file already exists with different content: {path.name}.", exit_code=4)
    fd, tmp_name = tempfile.mkstemp(prefix=".ws-", dir=path.parent)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        if immutable and os.name == "posix":
            try:
                os.link(tmp_name, path)
            except FileExistsError:
                existing = _read_regular_bytes_no_symlink(path, code="unsafe_workspace_path")
                if existing == raw:
                    return
                _refuse("workspace_artifact_conflict", f"Immutable workspace file already exists with different content: {path.name}.", exit_code=4)
            os.unlink(tmp_name)
        else:
            os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _ensure_private_dir(path: Path) -> Path:
    if path.exists() or path.is_symlink():
        _require_regular_non_symlink_path(path, allow_missing=False, expect_dir=True)
    else:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_regular_non_symlink_path(path, allow_missing=False, expect_dir=True)
    return path


@functools.lru_cache(maxsize=1)
def _schema_registry() -> tuple[dict[str, dict[str, Any]], Registry]:
    base = resources.files("code_sensei.resources").joinpath("schemas", "workspace-v1")
    schemas: dict[str, dict[str, Any]] = {}
    registry = Registry()
    for fname in _SCHEMA_FILES:
        doc = json.loads(base.joinpath(fname).read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(doc)
        schemas[fname] = doc
        registry = registry.with_resource(doc["$id"], Resource.from_contents(doc))
        registry = registry.with_resource(fname, Resource.from_contents(doc))
    return schemas, registry


def validate_against_schema(filename: str, doc: Any) -> None:
    """Validate ``doc`` against a vendored workspace-v1 Draft 2020-12 schema."""
    schemas, registry = _schema_registry()
    if filename not in schemas:
        _refuse("unsupported_schema_version", f"Unknown workspace-v1 schema file: {filename!r}.", exit_code=3)
    validator = Draft202012Validator(schemas[filename], registry=registry)
    errors = sorted(validator.iter_errors(doc), key=lambda err: list(err.path))
    if errors:
        first = errors[0]
        where = ".".join(str(p) for p in first.path) or "$"
        _refuse("invalid_workspace_contract", f"Schema {filename} rejected {where}: {first.message}", exit_code=2)


def _check_schema_version(doc: Any, expected: str, where: str) -> None:
    if type(doc) is not dict:
        _refuse("invalid_workspace_contract", f"{where} must be a JSON object.", exit_code=2)
    schema = doc.get("schema")
    if type(schema) is not str or schema != expected:
        _refuse(
            "unsupported_schema_version",
            f"{where} schema {schema!r} is unsupported; expected {expected!r}.",
            exit_code=3,
        )


def _check_storage_backend(backend: Any, where: str) -> dict[str, Any]:
    _check_closed(
        backend,
        {"kind", "durable_across_job_loss", "single_writer_fenced", "authoritative_eligible"},
        {"backend_ref"},
        where,
    )
    kind = backend["kind"]
    if kind in FORBIDDEN_AUTHORITATIVE_BACKENDS:
        _refuse(
            "unsupported_storage_backend",
            f"{where}.kind {kind!r} is forbidden as a Sensei durable workspace backend.",
            exit_code=3,
        )
    if kind not in STORAGE_BACKEND_KINDS:
        _refuse("unsupported_storage_backend", f"{where}.kind {kind!r} is unsupported.", exit_code=3)
    for flag in ("durable_across_job_loss", "single_writer_fenced", "authoritative_eligible"):
        if type(backend[flag]) is not bool:
            _refuse("invalid_workspace_contract", f"{where}.{flag} must be boolean.", exit_code=2)
    if "backend_ref" in backend and backend["backend_ref"] is not None:
        _require_nonempty_str(backend["backend_ref"], f"{where}.backend_ref", max_len=256)
    if kind == "unavailable":
        if backend["authoritative_eligible"] or backend["durable_across_job_loss"]:
            _refuse(
                "unsupported_storage_backend",
                f"{where}: unavailable backend cannot be authoritative_eligible or durable_across_job_loss.",
                exit_code=3,
            )
    if kind == "hosted_durable_private" and backend["authoritative_eligible"]:
        if not (backend["durable_across_job_loss"] and backend["single_writer_fenced"]):
            _refuse(
                "unsupported_storage_backend",
                f"{where}: authoritative hosted backend must be durable_across_job_loss and single_writer_fenced.",
                exit_code=3,
            )
    return dict(backend)


def _check_freshness(freshness: Any, where: str) -> None:
    _check_closed(freshness, {"mode", "observed_at"}, set(), where)
    if freshness["mode"] not in FRESHNESS_MODES:
        _refuse("invalid_workspace_contract", f"{where}.mode is invalid.", exit_code=2)
    _require_nonempty_str(freshness["observed_at"], f"{where}.observed_at", max_len=64)


def _check_root_value(raw: Any, source: str) -> str:
    if type(raw) is not str or "\x00" in raw or not raw.strip():
        _refuse(
            "invalid_workspace_root",
            f"Workspace root from {source} must be a nonempty string without NUL bytes.",
            exit_code=2,
        )
    return raw


def _validate_resolved_root_path(path: Path) -> Path:
    if path.exists() or path.is_symlink():
        _require_regular_non_symlink_path(path, allow_missing=False, expect_dir=True)
    return path.resolve(strict=False)


def resolve_sensei_root(
    *,
    cli_sensei_dir: str | None = None,
    cli_state_dir: str | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | Path | None = None,
    config_data: Mapping[str, Any] | None = None,
    explicit_roots: Sequence[str] | None = None,
    check_filesystem: bool = True,
) -> dict[str, Any]:
    """Resolve the opt-in Sensei workspace root following normative precedence.

    Precedence: ``--sensei-dir PATH`` > ``SENSEI_DIR`` > project config
    ``workspace.root`` (relative to config file parent dir) > unset.
    Conflicting explicit roots (including combining ``--state-dir`` with
    ``--sensei-dir``) and invalid explicit settings fail closed.
    """
    env_map = os.environ if env is None else env

    cli_candidates: list[str] = []
    if explicit_roots is not None:
        for val in explicit_roots:
            cli_candidates.append(_check_root_value(val, "--sensei-dir"))
    if cli_sensei_dir is not None:
        cli_candidates.append(_check_root_value(cli_sensei_dir, "--sensei-dir"))

    if cli_state_dir is not None and cli_candidates:
        _refuse(
            "conflicting_workspace_root",
            "Cannot combine --state-dir with --sensei-dir; choose one explicit root.",
            exit_code=2,
        )

    if cli_candidates:
        normalized = [os.path.normpath(os.path.abspath(os.path.expanduser(c))) for c in cli_candidates]
        if len(set(normalized)) > 1:
            _refuse(
                "conflicting_workspace_root",
                "Conflicting explicit --sensei-dir values were provided.",
                exit_code=2,
            )
        raw_path = Path(os.path.expanduser(cli_candidates[0]))
        candidate = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
        resolved = _validate_resolved_root_path(candidate) if check_filesystem else Path(os.path.normpath(str(candidate)))
        return {
            "configured": True,
            "root": str(resolved),
            "source": "cli",
            "config_anchor": None,
        }

    if "SENSEI_DIR" in env_map:
        checked = _check_root_value(env_map.get("SENSEI_DIR"), "SENSEI_DIR")
        raw_path = Path(os.path.expanduser(checked))
        candidate = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
        resolved = _validate_resolved_root_path(candidate) if check_filesystem else Path(os.path.normpath(str(candidate)))
        return {
            "configured": True,
            "root": str(resolved),
            "source": "env",
            "config_anchor": None,
        }

    cfg_obj: Mapping[str, Any] | None = config_data
    cfg_anchor: Path | None = None
    if config_path is not None:
        cfg_file = Path(config_path)
        cfg_anchor = cfg_file.parent.resolve(strict=False)
        if cfg_obj is None:
            loaded = _load_json_no_symlink(cfg_file)
            if type(loaded) is not dict:
                _refuse("invalid_workspace_root", "Project config must be a JSON object.", exit_code=2)
            cfg_obj = loaded

    if cfg_obj is not None:
        workspace_section = cfg_obj.get("workspace")
        if workspace_section is not None:
            if type(workspace_section) is not dict:
                _refuse("invalid_workspace_root", "Config field 'workspace' must be an object.", exit_code=2)
            if "root" in workspace_section and workspace_section["root"] is not None:
                checked = _check_root_value(workspace_section["root"], "config.workspace.root")
                raw_path = Path(os.path.expanduser(checked))
                if not raw_path.is_absolute():
                    if cfg_anchor is None:
                        _refuse(
                            "invalid_workspace_root",
                            "Relative config workspace.root requires config_path anchor.",
                            exit_code=2,
                        )
                    assert cfg_anchor is not None
                    candidate = cfg_anchor / raw_path
                else:
                    candidate = raw_path
                resolved = _validate_resolved_root_path(candidate) if check_filesystem else Path(os.path.normpath(str(candidate)))
                return {
                    "configured": True,
                    "root": str(resolved),
                    "source": "config",
                    "config_anchor": str(cfg_anchor) if cfg_anchor is not None else None,
                }

    return {
        "configured": False,
        "root": None,
        "source": "unset",
        "config_anchor": str(cfg_anchor) if cfg_anchor is not None else None,
    }


def validate_run_namespace(namespace: Any) -> str:
    if type(namespace) is not str:
        _refuse("invalid_run_namespace", "run_namespace must be a string.", exit_code=2)
    if "\x00" in namespace or "/" in namespace or "\\" in namespace or ".." in namespace:
        _refuse("invalid_run_namespace", "run_namespace contains forbidden path characters.", exit_code=2)
    if namespace.startswith(".") or not RUN_NAMESPACE_RE.fullmatch(namespace):
        _refuse("invalid_run_namespace", f"run_namespace {namespace!r} does not match normative pattern.", exit_code=2)
    return namespace


def derive_run_namespace(
    native_run_id: str,
    repository_id: str,
    *,
    explicit_namespace: str | None = None,
) -> str:
    """Derive a collision-free namespace bound to ``(repository_id, native_run_id)``."""
    rid = _require_nonempty_str(native_run_id, "native_run_id", max_len=128, code="invalid_run_namespace")
    repo = _require_nonempty_str(repository_id, "repository_id", max_len=256, code="invalid_run_namespace")
    digest12 = hashlib.sha256(f"{repo}\0{rid}".encode("utf-8")).hexdigest()[:12]
    if explicit_namespace is not None:
        ns = validate_run_namespace(explicit_namespace)
        if not ns.endswith(f"--{digest12}"):
            _refuse(
                "run_namespace_collision",
                f"Explicit run_namespace {ns!r} hash suffix does not match ({repo!r}, {rid!r}).",
                exit_code=3,
            )
        return ns
    prefix = SANITIZE_RUN_RE.sub("-", rid).strip("._-") or "run"
    prefix = prefix[:48].rstrip("._-") or "run"
    return validate_run_namespace(f"{prefix}--{digest12}")


def run_directory(sensei_root: str | Path, product: str, run_namespace: str) -> Path:
    if product not in PRODUCT_SET:
        _refuse("invalid_workspace_contract", f"Unknown product {product!r}.", exit_code=2)
    ns = validate_run_namespace(run_namespace)
    return Path(sensei_root) / product / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs" / ns


def validate_workspace_root_manifest(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_ROOT, "workspace_root")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "layout_version",
            "workspace_id",
            "created_at",
            "authority_model",
            "storage_backend",
            "privacy_policy",
            "retention_policy",
        },
        set(),
        "workspace_root",
    )
    if doc["contract_version"] != CONTRACT_VERSION:
        _refuse("unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.", exit_code=3)
    if type(doc["layout_version"]) is not int or doc["layout_version"] != WORKSPACE_LAYOUT_VERSION:
        _refuse("unsupported_layout_version", f"Unsupported layout_version {doc['layout_version']!r}.", exit_code=3)
    if type(doc["workspace_id"]) is not str or not WORKSPACE_ID_RE.fullmatch(doc["workspace_id"]):
        _refuse("invalid_workspace_contract", "Invalid workspace_id.", exit_code=2)
    _require_nonempty_str(doc["created_at"], "workspace_root.created_at", max_len=64)
    if doc["authority_model"] != "per_product_native_owner":
        _refuse("invalid_workspace_contract", "authority_model must be 'per_product_native_owner'.", exit_code=2)
    _check_storage_backend(doc["storage_backend"], "workspace_root.storage_backend")
    priv = doc["privacy_policy"]
    _check_closed(priv, {"shared_exports_redacted", "forbid_secrets", "forbid_raw_prompts", "allow_private_logs"}, set(), "workspace_root.privacy_policy")
    if not (priv["shared_exports_redacted"] is True and priv["forbid_secrets"] is True and priv["forbid_raw_prompts"] is True and priv["allow_private_logs"] is False):
        _refuse("invalid_workspace_contract", "privacy_policy violates normative redaction rules.", exit_code=2)
    ret = doc["retention_policy"]
    _check_closed(ret, {"keep_all_originals", "retain_unknown_effects", "retain_pending_operations", "retain_allowances", "min_retention_days"}, set(), "workspace_root.retention_policy")
    if not (ret["keep_all_originals"] is True and ret["retain_unknown_effects"] is True and ret["retain_pending_operations"] is True and ret["retain_allowances"] is True):
        _refuse("invalid_workspace_contract", "retention_policy must preserve originals, unknown effects, pending ops, and allowances.", exit_code=2)
    _require_int_ge(ret["min_retention_days"], 1, "workspace_root.retention_policy.min_retention_days")
    _scan_no_secrets(doc, "workspace_root")
    validate_against_schema("workspace-root.schema.json", doc)
    return doc


def validate_artifact_ref(
    doc: Any,
    *,
    run_dir: str | Path | None = None,
    verify_bytes: bool = False,
) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_ARTIFACT_REF, "artifact_ref")
    _check_closed(
        doc,
        {
            "schema",
            "sha256",
            "bytes",
            "media_type",
            "relative_path",
            "kind",
            "producer",
            "producer_run_id",
            "schema_version",
            "subject_ref",
            "classification",
            "provenance",
            "contains_secrets",
            "contains_raw_prompt",
        },
        set(),
        "artifact_ref",
    )
    sha = _require_hex64(doc["sha256"], "artifact_ref.sha256")
    size = _require_int_ge(doc["bytes"], 0, "artifact_ref.bytes")
    media_type = _require_nonempty_str(doc["media_type"], "artifact_ref.media_type", max_len=128)
    if not MEDIA_TYPE_RE.fullmatch(media_type):
        _refuse("artifact_media_type_mismatch", f"Invalid media_type {media_type!r}.", exit_code=3)
    rel = _require_nonempty_str(doc["relative_path"], "artifact_ref.relative_path", max_len=128)
    match = RELATIVE_ARTIFACT_RE.fullmatch(rel)
    if match is None or match.group(1) != sha:
        _refuse("invalid_workspace_contract", "artifact_ref.relative_path must be artifacts/sha256/<sha256>.", exit_code=2)
    _require_nonempty_str(doc["kind"], "artifact_ref.kind", max_len=64)
    if doc["producer"] not in PRODUCT_SET:
        _refuse("invalid_workspace_contract", f"Invalid producer {doc['producer']!r}.", exit_code=2)
    _require_nonempty_str(doc["producer_run_id"], "artifact_ref.producer_run_id", max_len=128)
    _require_nonempty_str(doc["schema_version"], "artifact_ref.schema_version", max_len=128)
    _require_hex64(doc["subject_ref"], "artifact_ref.subject_ref")
    if doc["classification"] not in ARTIFACT_CLASSIFICATIONS:
        _refuse("invalid_workspace_contract", f"Invalid classification {doc['classification']!r}.", exit_code=2)
    _require_nonempty_str(doc["provenance"], "artifact_ref.provenance", max_len=128)
    if doc["contains_secrets"] is not False or doc["contains_raw_prompt"] is not False:
        _refuse("secret_leak_detected", "artifact_ref must declare contains_secrets=false and contains_raw_prompt=false.", exit_code=3)
    _scan_no_secrets(doc, "artifact_ref")
    validate_against_schema("artifact-ref.schema.json", doc)

    if verify_bytes:
        if run_dir is None:
            _refuse("artifact_missing", "run_dir is required when verify_bytes=True.", exit_code=3)
        assert run_dir is not None
        blob_path = Path(run_dir) / rel
        if not blob_path.exists() and not blob_path.is_symlink():
            _refuse("artifact_missing", f"Artifact blob missing: {rel}.", exit_code=3)
        _require_regular_non_symlink_path(blob_path, allow_missing=False, expect_dir=False)
        raw = blob_path.read_bytes()
        if len(raw) != size:
            _refuse("artifact_size_mismatch", f"Artifact size mismatch for {sha}: expected {size}, got {len(raw)}.", exit_code=3)
        actual_sha = _sha256_bytes(raw)
        if actual_sha != sha:
            _refuse("artifact_digest_mismatch", f"Artifact SHA-256 mismatch: expected {sha}, got {actual_sha}.", exit_code=3)
        if media_type.lower() == "application/json":
            try:
                _parse_strict_json(raw, code="artifact_media_type_mismatch")
            except CodeSenseiError as exc:
                raise CodeSenseiError("artifact_media_type_mismatch", f"Artifact declared application/json is not valid JSON: {sha}.", exit_code=3) from exc
    return doc


def validate_run_manifest(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_RUN_MANIFEST, "run_manifest")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "layout_version",
            "workspace_id",
            "product",
            "repository_id",
            "native_run_id",
            "run_namespace",
            "subject_ref",
            "admitted_revision",
            "authority_mode",
            "writer_eligibility",
            "freshness",
            "storage_backend",
            "native_store",
            "schema_versions",
            "created_at",
            "updated_at",
            "record_authority",
            "contains_secrets",
            "contains_raw_prompt",
        },
        {"story_id", "initiative_id", "ticket_refs"},
        "run_manifest",
    )
    if doc["contract_version"] != CONTRACT_VERSION:
        _refuse("unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.", exit_code=3)
    if type(doc["layout_version"]) is not int or doc["layout_version"] != WORKSPACE_LAYOUT_VERSION:
        _refuse("unsupported_layout_version", f"Unsupported layout_version {doc['layout_version']!r}.", exit_code=3)
    if type(doc["workspace_id"]) is not str or not WORKSPACE_ID_RE.fullmatch(doc["workspace_id"]):
        _refuse("invalid_workspace_contract", "Invalid workspace_id.", exit_code=2)
    if doc["product"] not in PRODUCT_SET:
        _refuse("invalid_workspace_contract", f"Invalid product {doc['product']!r}.", exit_code=2)
    repo_id = _require_nonempty_str(doc["repository_id"], "run_manifest.repository_id", max_len=256)
    run_id = _require_nonempty_str(doc["native_run_id"], "run_manifest.native_run_id", max_len=128)
    ns = validate_run_namespace(doc["run_namespace"])
    expected_suffix = hashlib.sha256(f"{repo_id}\0{run_id}".encode("utf-8")).hexdigest()[:12]
    if not ns.endswith(f"--{expected_suffix}"):
        _refuse("run_namespace_collision", "run_namespace does not bind repository_id and native_run_id.", exit_code=3)
    _require_hex64(doc["subject_ref"], "run_manifest.subject_ref")
    _require_int_ge(doc["admitted_revision"], 0, "run_manifest.admitted_revision")
    if doc["authority_mode"] not in AUTHORITY_MODES:
        _refuse("invalid_workspace_contract", "Invalid authority_mode.", exit_code=2)
    if doc["writer_eligibility"] not in WRITER_ELIGIBILITIES:
        _refuse("invalid_workspace_contract", "Invalid writer_eligibility.", exit_code=2)
    if doc["authority_mode"] == "read_only_replica" and doc["writer_eligibility"] == "eligible_native_owner":
        _refuse("readonly_copy_cannot_write", "A read_only_replica cannot claim eligible_native_owner writer_eligibility.", exit_code=3)
    _check_freshness(doc["freshness"], "run_manifest.freshness")
    backend = _check_storage_backend(doc["storage_backend"], "run_manifest.storage_backend")
    if (backend["kind"] == "unavailable" or not backend["authoritative_eligible"]) and doc["writer_eligibility"] == "eligible_native_owner":
        _refuse("unsupported_storage_backend", "Unavailable or non-authoritative storage backend cannot be eligible_native_owner.", exit_code=3)
    ns_store = doc["native_store"]
    _check_closed(
        ns_store,
        {"kind", "locator", "native_schema_version", "identity_sha256"},
        {"inode", "device", "adopted_from"},
        "run_manifest.native_store",
    )
    if ns_store["kind"] not in NATIVE_STORE_KINDS:
        _refuse("invalid_workspace_contract", "Invalid native_store.kind.", exit_code=2)
    _require_nonempty_str(ns_store["locator"], "run_manifest.native_store.locator", max_len=512)
    _require_nonempty_str(ns_store["native_schema_version"], "run_manifest.native_store.native_schema_version", max_len=128)
    _require_hex64(ns_store["identity_sha256"], "run_manifest.native_store.identity_sha256")
    for int_opt in ("inode", "device"):
        if int_opt in ns_store and ns_store[int_opt] is not None:
            _require_int_ge(ns_store[int_opt], 0, f"run_manifest.native_store.{int_opt}")
    adopted_val = ns_store.get("adopted_from")
    if doc["authority_mode"] != "adopted_native" and adopted_val is not None:
        _refuse(
            "invalid_workspace_contract",
            "native_store.adopted_from may only be set when authority_mode is 'adopted_native'.",
            exit_code=2,
        )
    if doc["authority_mode"] == "adopted_native" and (not isinstance(adopted_val, str) or not os.path.isabs(adopted_val)):
        _refuse(
            "invalid_workspace_contract",
            "adopted_native run manifest requires an absolute native_store.adopted_from path.",
            exit_code=2,
        )
    sv = doc["schema_versions"]
    _check_closed(sv, {"checkpoint", "event", "artifact_ref"}, {"native_receipt"}, "run_manifest.schema_versions")
    if sv["checkpoint"] != SCHEMA_CHECKPOINT or sv["event"] != SCHEMA_EVENT or sv["artifact_ref"] != SCHEMA_ARTIFACT_REF:
        _refuse("unsupported_schema_version", "Unsupported nested schema version in run_manifest.schema_versions.", exit_code=3)
    if doc["record_authority"] != "immutable_export":
        _refuse("authority_escalation_refused", "run_manifest.record_authority must be 'immutable_export'.", exit_code=3)
    if doc["contains_secrets"] is not False or doc["contains_raw_prompt"] is not False:
        _refuse("secret_leak_detected", "run_manifest must not contain secrets or raw prompts.", exit_code=3)
    _scan_no_secrets(doc, "run_manifest")
    validate_against_schema("run-manifest.schema.json", doc)
    return doc


def validate_checkpoint(
    doc: Any,
    *,
    run_dir: str | Path | None = None,
    verify_bytes: bool = False,
) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_CHECKPOINT, "checkpoint")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "product",
            "repository_id",
            "run_id",
            "run_namespace",
            "stage_id",
            "revision",
            "subject_ref",
            "input_refs",
            "output_refs",
            "native_operation_id",
            "native_sequence",
            "correlation_id",
            "execution_state",
            "effect_certainty",
            "acknowledgment_state",
            "next_safe_action",
            "authority_mode",
            "writer_eligibility",
            "freshness",
            "record_authority",
            "redacted_reason",
            "contains_secrets",
            "contains_raw_prompt",
            "recorded_at",
        },
        {"story_id"},
        "checkpoint",
    )
    if doc["contract_version"] != CONTRACT_VERSION:
        _refuse("unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.", exit_code=3)
    if type(doc["workspace_id"]) is not str or not WORKSPACE_ID_RE.fullmatch(doc["workspace_id"]):
        _refuse("invalid_workspace_contract", "Invalid workspace_id.", exit_code=2)
    if doc["product"] not in PRODUCT_SET:
        _refuse("invalid_workspace_contract", f"Invalid product {doc['product']!r}.", exit_code=2)
    repo_id = _require_nonempty_str(doc["repository_id"], "checkpoint.repository_id", max_len=256)
    run_id = _require_nonempty_str(doc["run_id"], "checkpoint.run_id", max_len=128)
    ns = validate_run_namespace(doc["run_namespace"])
    expected_suffix = hashlib.sha256(f"{repo_id}\0{run_id}".encode("utf-8")).hexdigest()[:12]
    if not ns.endswith(f"--{expected_suffix}"):
        _refuse("run_namespace_collision", "checkpoint.run_namespace does not bind repository_id and run_id.", exit_code=3)
    _require_nonempty_str(doc["stage_id"], "checkpoint.stage_id", max_len=128)
    if "story_id" in doc and doc["story_id"] is not None:
        _require_nonempty_str(doc["story_id"], "checkpoint.story_id", max_len=128)
    _require_int_ge(doc["revision"], 0, "checkpoint.revision")
    _require_hex64(doc["subject_ref"], "checkpoint.subject_ref")
    for list_key in ("input_refs", "output_refs"):
        if type(doc[list_key]) is not list:
            _refuse("invalid_workspace_contract", f"checkpoint.{list_key} must be a list.", exit_code=2)
        for ref in doc[list_key]:
            validate_artifact_ref(ref, run_dir=run_dir, verify_bytes=verify_bytes)
    if doc["native_operation_id"] is not None:
        _require_nonempty_str(doc["native_operation_id"], "checkpoint.native_operation_id", max_len=128)
    _require_int_ge(doc["native_sequence"], 0, "checkpoint.native_sequence")
    _require_nonempty_str(doc["correlation_id"], "checkpoint.correlation_id", max_len=128)
    if doc["execution_state"] not in EXECUTION_STATES:
        _refuse("invalid_workspace_contract", "Invalid execution_state.", exit_code=2)
    if doc["effect_certainty"] not in EFFECT_CERTAINTIES:
        _refuse("invalid_workspace_contract", "Invalid effect_certainty.", exit_code=2)
    if doc["acknowledgment_state"] not in ACKNOWLEDGMENT_STATES:
        _refuse("invalid_workspace_contract", "Invalid acknowledgment_state.", exit_code=2)
    if doc["next_safe_action"] not in NEXT_SAFE_ACTIONS:
        _refuse("unsafe_next_action", f"Invalid next_safe_action {doc['next_safe_action']!r}.", exit_code=3)
    if doc["authority_mode"] not in AUTHORITY_MODES:
        _refuse("invalid_workspace_contract", "Invalid authority_mode.", exit_code=2)
    if doc["writer_eligibility"] not in WRITER_ELIGIBILITIES:
        _refuse("invalid_workspace_contract", "Invalid writer_eligibility.", exit_code=2)
    if doc["authority_mode"] == "read_only_replica":
        if doc["writer_eligibility"] == "eligible_native_owner":
            _refuse("readonly_copy_cannot_write", "read_only_replica checkpoint cannot claim eligible_native_owner.", exit_code=3)
        if doc["next_safe_action"] == "resume":
            _refuse("readonly_copy_cannot_write", "read_only_replica checkpoint cannot declare next_safe_action='resume'.", exit_code=3)
    if doc["acknowledgment_state"] in {"unknown", "dispatched_unacknowledged"} or doc["effect_certainty"] == "unknown":
        if doc["next_safe_action"] not in {"hold", "reconcile", "inspect"}:
            _refuse("unsafe_next_action", "Unknown or unacknowledged state cannot declare resume or replay.", exit_code=3)
    _check_freshness(doc["freshness"], "checkpoint.freshness")
    if doc["record_authority"] != "immutable_export":
        _refuse("authority_escalation_refused", "checkpoint.record_authority must be 'immutable_export'.", exit_code=3)
    _require_bounded_str(doc["redacted_reason"], "checkpoint.redacted_reason", max_len=512)
    if doc["contains_secrets"] is not False or doc["contains_raw_prompt"] is not False:
        _refuse("secret_leak_detected", "checkpoint must not contain secrets or raw prompts.", exit_code=3)
    _require_nonempty_str(doc["recorded_at"], "checkpoint.recorded_at", max_len=64)
    _scan_no_secrets(doc, "checkpoint")
    validate_against_schema("checkpoint.schema.json", doc)
    return doc


def validate_event(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_EVENT, "event")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "product",
            "run_id",
            "run_namespace",
            "event_id",
            "native_sequence",
            "event_kind",
            "stage_id",
            "revision",
            "subject_ref",
            "correlation_id",
            "causal_parent_event_ids",
            "native_operation_id",
            "artifact_refs",
            "acknowledgment_state",
            "next_safe_action",
            "summary",
            "emitted_at",
            "record_authority",
            "contains_secrets",
            "contains_raw_prompt",
        },
        set(),
        "event",
    )
    if doc["contract_version"] != CONTRACT_VERSION:
        _refuse("unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.", exit_code=3)
    if doc["record_authority"] != "immutable_export":
        _refuse("authority_escalation_refused", "event.record_authority must be 'immutable_export'.", exit_code=3)
    if doc["contains_secrets"] is not False or doc["contains_raw_prompt"] is not False:
        _refuse("secret_leak_detected", "event must not contain secrets or raw prompts.", exit_code=3)
    validate_run_namespace(doc["run_namespace"])
    _require_hex64(doc["subject_ref"], "event.subject_ref")
    _require_int_ge(doc["native_sequence"], 0, "event.native_sequence")
    _require_int_ge(doc["revision"], 0, "event.revision")
    for idx, aref in enumerate(doc["artifact_refs"]):
        _require_hex64(aref, f"event.artifact_refs[{idx}]")
    if doc["acknowledgment_state"] not in ACKNOWLEDGMENT_STATES:
        _refuse("invalid_workspace_contract", "Invalid acknowledgment_state.", exit_code=2)
    if doc["next_safe_action"] not in NEXT_SAFE_ACTIONS:
        _refuse("unsafe_next_action", "Invalid next_safe_action.", exit_code=3)
    _scan_no_secrets(doc, "event")
    validate_against_schema("event.schema.json", doc)
    return doc


def validate_capability_matrix(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_CAPABILITIES, "capability_matrix")
    if doc.get("contract_version") != CONTRACT_VERSION:
        _refuse("unsupported_schema_version", f"Unsupported contract_version {doc.get('contract_version')!r}.", exit_code=3)
    stages = doc.get("stages")
    if type(stages) is list:
        seen: set[str] = set()
        for idx, st in enumerate(stages):
            if type(st) is not dict:
                _refuse("invalid_workspace_contract", f"stages[{idx}] must be an object.", exit_code=2)
            sid = st.get("stage_id")
            if sid in seen:
                _refuse("invalid_workspace_contract", f"Duplicate stage_id {sid!r} in capability matrix.", exit_code=2)
            if type(sid) is str:
                seen.add(sid)
            if st.get("read_only_copy_resumable") is not False:
                _refuse("readonly_copy_cannot_write", f"Stage {sid} must declare read_only_copy_resumable=false.", exit_code=3)
    _scan_no_secrets(doc, "capability_matrix")
    validate_against_schema("capability-matrix.schema.json", doc)
    return doc


def validate_snapshot_record(
    doc: Any,
    *,
    run_dir: str | Path | None = None,
    verify_bytes: bool = False,
) -> dict[str, Any]:
    if type(doc) is not dict or doc.get("schema") not in SNAPSHOT_SCHEMAS:
        _refuse("unsupported_schema_version", f"Unsupported snapshot schema {doc.get('schema') if isinstance(doc, dict) else None!r}.", exit_code=3)
    if doc.get("mutates_native_authority") is not False:
        _refuse("authority_escalation_refused", "Snapshot cannot mutate native authority.", exit_code=3)
    if doc.get("redacted") is not True:
        _refuse("secret_leak_detected", "Snapshot must be redacted.", exit_code=3)
    _scan_no_secrets(doc, "snapshot")
    validate_against_schema("snapshot-records.schema.json", doc)
    validate_artifact_ref(doc["artifact_ref"], run_dir=run_dir, verify_bytes=verify_bytes)
    return doc


def validate_derived_status(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_DERIVED_STATUS, "derived_status")
    if doc.get("contract_version") != CONTRACT_VERSION:
        _refuse("unsupported_schema_version", f"Unsupported contract_version {doc.get('contract_version')!r}.", exit_code=3)
    if doc.get("authoritative") is not False:
        _refuse("authority_escalation_refused", "derived_status.authoritative must be false.", exit_code=3)
    if doc.get("dispatch_authority") is not False:
        _refuse("authority_escalation_refused", "derived_status.dispatch_authority must be false.", exit_code=3)
    if doc.get("disposable") is not True:
        _refuse("invalid_workspace_contract", "derived_status.disposable must be true.", exit_code=2)
    prods = doc.get("products")
    if type(prods) is dict:
        for p in PRODUCTS:
            ps = prods.get(p)
            if type(ps) is dict:
                if ps.get("presence") == "absent" and ps.get("failed_gate") is not False:
                    _refuse("invalid_workspace_contract", f"Absent peer {p} must not be marked failed_gate=true.", exit_code=2)
                if type(ps.get("runs")) is list and ps.get("run_count") != len(ps["runs"]):
                    _refuse("invalid_workspace_contract", f"{p}.run_count must match runs length.", exit_code=2)
    _scan_no_secrets(doc, "derived_status")
    validate_against_schema("derived-status.schema.json", doc)
    return doc


def code_capability_matrix() -> dict[str, Any]:
    """Return CodeSensei's normative ``sensei.workspace.capabilities/1.0`` matrix."""
    doc = {
        "schema": SCHEMA_CAPABILITIES,
        "contract_version": CONTRACT_VERSION,
        "product": PRODUCT,
        "product_version": __version__,
        "authoritative_store": "code state.sqlite3 (v13) + blobs + worktree lease",
        "supports_standalone_without_peers": True,
        "stages": [
            {
                "stage_id": "code:prepare",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "supported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Idempotent admission and PreparedTask/v1 binding; changed base/config/overlay/authority holds.",
            },
            {
                "stage_id": "code:advisory",
                "inspect": "supported",
                "reconcile": "conditional",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Pre-launch eligible; post-launch uncertain holds unless original status probe resolves.",
            },
            {
                "stage_id": "code:plan",
                "inspect": "supported",
                "reconcile": "conditional",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "ImplementationPlanner stage; post-launch uncertain holds without blind redispatch.",
            },
            {
                "stage_id": "code:attempt",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Requires original store_uuid, non-retired live worktree lease, and resolved original operation; unknown provider status holds.",
            },
            {
                "stage_id": "code:self-review",
                "inspect": "supported",
                "reconcile": "conditional",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Internal SelfReviewer guidance only; never substitutes for independent ReviewSensei.",
            },
            {
                "stage_id": "code:checks",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Reuses verified candidate-bound check observations without rerunning completed checks.",
            },
            {
                "stage_id": "code:candidate-freeze",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Reconciles candidate.freeze intent against exact base/head/tree/diff without duplicate commits.",
            },
            {
                "stage_id": "code:build-receipt",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Idempotent native build receipt lookup by operation_id/receipt_id; mismatched artifact holds.",
            },
            {
                "stage_id": "code:handoff",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "unsupported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Terminal #135 integrity receipt and CandidateHandoff/v1; claims_are_evidence is always false.",
            },
            {
                "stage_id": "code:publish",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Reconciles push_branch/create_draft_pr via reconcile_only; requires separate publish authorization.",
            },
        ],
        "unsupported_lanes": [
            "mid_provider_call_resume",
            "retired_worktree_resume",
            "actions_cache_as_hosted_authority",
            "shared_network_sqlite_as_authority",
            "read_only_replica_writer_resume",
            "cross_tool_peer_dispatch",
            "blind_post_launch_retry",
        ],
    }
    return validate_capability_matrix(doc)


def _default_storage_backend() -> dict[str, Any]:
    return {
        "kind": "local_private_fs",
        "durable_across_job_loss": False,
        "single_writer_fenced": True,
        "authoritative_eligible": True,
        "backend_ref": "local:private-dir",
    }


def _default_privacy_policy() -> dict[str, bool]:
    return {
        "shared_exports_redacted": True,
        "forbid_secrets": True,
        "forbid_raw_prompts": True,
        "allow_private_logs": False,
    }


def _default_retention_policy() -> dict[str, Any]:
    return {
        "keep_all_originals": True,
        "retain_unknown_effects": True,
        "retain_pending_operations": True,
        "retain_allowances": True,
        "min_retention_days": 30,
    }


def init_workspace_root(
    sensei_root: str | Path,
    *,
    workspace_id: str | None = None,
    storage_backend: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Initialize or validate ``<sensei-root>/workspace.v1.json``."""
    root = _ensure_private_dir(Path(sensei_root).absolute())
    manifest_path = root / WORKSPACE_ROOT_FILENAME
    if manifest_path.exists() or manifest_path.is_symlink():
        existing = validate_workspace_root_manifest(_load_json_no_symlink(manifest_path))
        if workspace_id is not None and existing["workspace_id"] != workspace_id:
            _refuse("workspace_id_mismatch", f"Existing workspace_id {existing['workspace_id']!r} != {workspace_id!r}.", exit_code=4)
        return existing
    ws_id = workspace_id or f"ws-{hashlib.sha256(str(root).encode('utf-8')).hexdigest()[:12]}"
    backend = _check_storage_backend(storage_backend or _default_storage_backend(), "workspace_root.storage_backend")
    doc = {
        "schema": SCHEMA_ROOT,
        "contract_version": CONTRACT_VERSION,
        "layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_id": ws_id,
        "created_at": _now(),
        "authority_model": "per_product_native_owner",
        "storage_backend": backend,
        "privacy_policy": _default_privacy_policy(),
        "retention_policy": _default_retention_policy(),
    }
    validate_workspace_root_manifest(doc)
    _atomic_write_private(manifest_path, _canonical_json(doc), immutable=True)
    return doc


def _write_artifact_bytes(
    run_dir: Path,
    data: bytes,
    *,
    kind: str,
    producer_run_id: str,
    schema_version: str,
    subject_ref: str,
    classification: str,
    provenance: str,
    media_type: str = "application/json",
) -> dict[str, Any]:
    if media_type.lower() == "application/json":
        parsed = _parse_strict_json(data)
        _scan_no_secrets(parsed, f"artifact:{kind}")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = ""
        if text:
            _scan_no_secrets(text, f"artifact:{kind}")
    sha = _sha256_bytes(data)
    rel = f"artifacts/sha256/{sha}"
    target = run_dir / rel
    _atomic_write_private(target, data, immutable=True)
    ref = {
        "schema": SCHEMA_ARTIFACT_REF,
        "sha256": sha,
        "bytes": len(data),
        "media_type": media_type,
        "relative_path": rel,
        "kind": kind,
        "producer": PRODUCT,
        "producer_run_id": producer_run_id,
        "schema_version": schema_version,
        "subject_ref": subject_ref,
        "classification": classification,
        "provenance": provenance,
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    return validate_artifact_ref(ref, run_dir=run_dir, verify_bytes=True)


def init_code_run_workspace(
    sensei_root: str | Path,
    *,
    repository_id: str,
    native_run_id: str,
    subject_ref: str,
    admitted_revision: int = 1,
    story_id: str | None = None,
    initiative_id: str | None = None,
    ticket_refs: Sequence[str] = (),
    workspace_id: str | None = None,
    storage_backend: dict[str, Any] | None = None,
    adopt_state_dir: str | Path | None = None,
    explicit_namespace: str | None = None,
) -> dict[str, Any]:
    """Create or non-destructively adopt a CodeSensei run workspace under ``sensei_root``."""
    from .store import Store

    root_doc = init_workspace_root(sensei_root, workspace_id=workspace_id, storage_backend=storage_backend)
    ws_id = root_doc["workspace_id"]
    backend = _check_storage_backend(storage_backend or root_doc["storage_backend"], "run_manifest.storage_backend")
    _require_hex64(subject_ref, "subject_ref")
    run_ns = derive_run_namespace(native_run_id, repository_id, explicit_namespace=explicit_namespace)
    rdir = run_directory(sensei_root, PRODUCT, run_ns)
    manifest_path = rdir / RUN_MANIFEST_FILENAME

    if manifest_path.exists() or manifest_path.is_symlink():
        existing = validate_run_manifest(_load_json_no_symlink(manifest_path))
        if (
            existing["product"] != PRODUCT
            or existing["repository_id"] != repository_id
            or existing["native_run_id"] != native_run_id
            or existing["run_namespace"] != run_ns
        ):
            _refuse(
                "run_namespace_collision",
                f"Run namespace {run_ns!r} already binds a different run.",
                exit_code=3,
            )
        return {
            "workspace_root": str(Path(sensei_root).resolve(strict=False)),
            "run_dir": str(rdir),
            "run_namespace": run_ns,
            "state_dir": existing["native_store"]["adopted_from"] or str(rdir / "checkpoints" / NATIVE_STATE_SUBDIR),
            "manifest": existing,
            "adopted": existing["authority_mode"] == "adopted_native",
        }

    for sub in RUN_SUBDIRS:
        _ensure_private_dir(rdir / sub)
    _ensure_private_dir(rdir / "artifacts" / "sha256")

    adopted_from: str | None = None
    inode: int | None = None
    device: int | None = None

    if adopt_state_dir is not None:
        adopt_path = Path(adopt_state_dir).absolute()
        _require_regular_non_symlink_path(adopt_path, allow_missing=False, expect_dir=True)
        with Store(adopt_path, _lookup_only=True) as existing_store:
            store_uuid = existing_store.store_uuid
            format_version = existing_store.format_version
            db_stat = existing_store.db_path.lstat()
            inode = int(db_stat.st_ino)
            device = int(db_stat.st_dev)
            state_dir = adopt_path
            locator = str(existing_store.db_path)
            adopted_from = str(adopt_path)
            authority_mode = "adopted_native"
    else:
        state_dir = _ensure_private_dir(rdir / "checkpoints" / NATIVE_STATE_SUBDIR)
        with Store(state_dir) as new_store:
            store_uuid = new_store.store_uuid
            format_version = new_store.format_version
            db_stat = new_store.db_path.lstat()
            inode = int(db_stat.st_ino)
            device = int(db_stat.st_dev)
            # RS-415D24: Bind authoritative subject_ref inside the private native store
            # so workspace-only reconciliation never trusts caller-writable manifest.json alone.
            new_store.set_setting(
                f"workspace-bound-subject:{native_run_id}",
                {"run_id": native_run_id, "subject_ref": subject_ref, "bound_at": _now()},
            )
        locator = f"checkpoints/{NATIVE_STATE_SUBDIR}/state.sqlite3"
        authority_mode = "native_authoritative"

    if backend["kind"] == "unavailable" or not backend["authoritative_eligible"]:
        writer_eligibility = "held_requires_reconcile"
    else:
        writer_eligibility = "eligible_native_owner"

    now_ts = _now()
    manifest = {
        "schema": SCHEMA_RUN_MANIFEST,
        "contract_version": CONTRACT_VERSION,
        "layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT,
        "repository_id": repository_id,
        "native_run_id": native_run_id,
        "run_namespace": run_ns,
        "story_id": story_id,
        "initiative_id": initiative_id,
        "ticket_refs": list(ticket_refs),
        "subject_ref": subject_ref,
        "admitted_revision": admitted_revision,
        "authority_mode": authority_mode,
        "writer_eligibility": writer_eligibility,
        "freshness": {"mode": "fresh_readback", "observed_at": now_ts},
        "storage_backend": backend,
        "native_store": {
            "kind": "sqlite_private",
            "locator": locator,
            "native_schema_version": f"code.store/v{format_version}",
            "identity_sha256": _sha256_text(store_uuid),
            "inode": inode,
            "device": device,
            "adopted_from": adopted_from,
        },
        "schema_versions": {
            "checkpoint": SCHEMA_CHECKPOINT,
            "event": SCHEMA_EVENT,
            "artifact_ref": SCHEMA_ARTIFACT_REF,
            "native_receipt": "sensei.code.integrity-receipt/1.0",
        },
        "created_at": now_ts,
        "updated_at": now_ts,
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    validate_run_manifest(manifest)
    _atomic_write_private(manifest_path, _canonical_json(manifest), immutable=True)
    return {
        "workspace_root": str(Path(sensei_root).resolve(strict=False)),
        "run_dir": str(rdir),
        "run_namespace": run_ns,
        "state_dir": str(state_dir),
        "manifest": manifest,
        "adopted": adopted_from is not None,
    }


def rollback_code_adoption(sensei_root: str | Path, *, run_namespace: str) -> dict[str, Any]:
    """Remove only workspace projection files for an adopted run; never touch native DB."""
    rdir = run_directory(sensei_root, PRODUCT, run_namespace)
    _require_regular_non_symlink_path(rdir, allow_missing=False, expect_dir=True)
    runs_root = Path(sensei_root).resolve(strict=True) / PRODUCT / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
    resolved_rdir = rdir.resolve(strict=True)
    if resolved_rdir == runs_root or not resolved_rdir.is_relative_to(runs_root):
        _refuse("unsafe_workspace_path", "Refusing to remove directory outside Code runs root.", exit_code=3)
    manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
    if manifest["authority_mode"] != "adopted_native":
        _refuse(
            "rollback_not_adopted",
            "Only adopted_native workspace projections may be rolled back; native_authoritative stores are preserved.",
            exit_code=3,
        )
    adopted_from = manifest["native_store"].get("adopted_from")
    shutil.rmtree(rdir)
    return {
        "rolled_back": True,
        "run_namespace": run_namespace,
        "removed_projection_dir": str(rdir),
        "preserved_native_state_dir": adopted_from,
        "native_store_mutated": False,
    }


def record_snapshot(
    run_dir: str | Path,
    *,
    kind: str,
    record_id: str,
    revision: int,
    payload: dict[str, Any],
    provenance: str,
    title: str | None = None,
    external_ref: str | None = None,
) -> dict[str, Any]:
    """Persist an immutable redacted design, story, or ticket snapshot."""
    rdir = Path(run_dir)
    manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
    kind_map = {
        "design": (SCHEMA_DESIGN, "design", "design_doc"),
        "story": (SCHEMA_STORY, "stories", "story_definition"),
        "ticket": (SCHEMA_TICKET, "tickets", "ticket_ref"),
    }
    if kind not in kind_map:
        _refuse("invalid_workspace_contract", f"Unsupported snapshot kind {kind!r}.", exit_code=2)
    schema_id, subdir, artifact_kind = kind_map[kind]
    _scan_no_secrets(payload, f"snapshot:{kind}")
    _scan_no_secrets(
        {"record_id": record_id, "provenance": provenance, "title": title, "external_ref": external_ref},
        f"snapshot:{kind}:metadata",
    )
    art_ref = _write_artifact_bytes(
        rdir,
        _canonical_json(payload),
        kind=artifact_kind,
        producer_run_id=manifest["native_run_id"],
        schema_version=schema_id,
        subject_ref=manifest["subject_ref"],
        classification="immutable_snapshot",
        provenance=provenance,
    )
    record = {
        "schema": schema_id,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": manifest["workspace_id"],
        "product": PRODUCT,
        "run_namespace": manifest["run_namespace"],
        "record_id": record_id,
        "revision": revision,
        "subject_ref": manifest["subject_ref"],
        "provenance": provenance,
        "title": title,
        "external_ref": external_ref,
        "artifact_ref": art_ref,
        "mutates_native_authority": False,
        "redacted": True,
        "recorded_at": _now(),
    }
    validate_snapshot_record(record, run_dir=rdir, verify_bytes=True)
    safe_id = SANITIZE_RUN_RE.sub("-", record_id).strip("._-") or "record"
    dest = _ensure_private_dir(rdir / subdir) / f"{safe_id}.rev{revision}.{art_ref['sha256'][:12]}.json"
    _atomic_write_private(dest, _canonical_json(record), immutable=True)
    return {"snapshot": record, "path": str(dest)}


def _sanitize_reason(text: str) -> str:
    cleaned = " ".join(str(text).replace("\x00", "").split())
    for pat in _SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned[:512]


def _append_unique_events(
    events_path: Path,
    new_events: Sequence[dict[str, Any]],
    *,
    projected_time_keys: frozenset[str] = frozenset(),
) -> int:
    _ensure_private_dir(events_path.parent)
    lock_fd = None
    if os.name == "posix":
        import fcntl
        lock_path = events_path.parent / ".events.lock"
        if lock_path.exists() or lock_path.is_symlink():
            _require_regular_non_symlink_path(lock_path, allow_missing=False, expect_dir=False)
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
    try:
        existing_by_key: dict[str, str] = {}
        prior_projection_times: dict[str, str] = {}
        lines: list[str] = []
        if events_path.exists() or events_path.is_symlink():
            for raw_line in _read_regular_text_no_symlink(events_path, max_bytes=16 * 1024 * 1024, code="corrupt_event_log").splitlines():
                if not raw_line.strip():
                    continue
                obj = _parse_strict_json(raw_line.encode("utf-8"), code="corrupt_event_log")
                validate_event(obj)
                key = _event_key(obj)
                digest_hex = _sha256_bytes(_canonical_json(obj))
                existing_by_key[key] = digest_hex
                if key in projected_time_keys:
                    prior_projection_times[key] = obj["emitted_at"]
                lines.append(_canonical_json(obj).decode("utf-8"))
        added = 0
        for ev in new_events:
            validate_event(ev)
            key = _event_key(ev)
            if key in prior_projection_times:
                # The first export supplies the emission time when the native
                # record has none. Preserve it on replay; every other field
                # still participates in the immutable event comparison.
                ev = {**ev, "emitted_at": prior_projection_times[key]}
            raw = _canonical_json(ev)
            digest_hex = _sha256_bytes(raw)
            if key in existing_by_key:
                if existing_by_key[key] != digest_hex:
                    _refuse("corrupt_event_log", f"Conflicting event payload for {key}.", exit_code=3)
                continue
            existing_by_key[key] = digest_hex
            lines.append(raw.decode("utf-8"))
            added += 1
        body = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
        if len(body) > 16 * 1024 * 1024:
            _refuse("corrupt_event_log", "Event log exceeds 16 MiB bound.", exit_code=3)
        _atomic_write_private(events_path, body)
        return added
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


def _safe_stage_filename(stage_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", stage_id).strip("_") or "stage"


def _write_checkpoint_export(run_dir: Path, checkpoint: dict[str, Any]) -> Path:
    validate_checkpoint(checkpoint, run_dir=run_dir, verify_bytes=True)
    name = f"{_safe_stage_filename(checkpoint['stage_id'])}.checkpoint.json"
    dest = _ensure_private_dir(run_dir / "checkpoints") / name
    if dest.exists() or dest.is_symlink():
        existing = _load_json_no_symlink(dest)
        if isinstance(existing, dict):
            def _strip_ts(doc: dict[str, Any]) -> dict[str, Any]:
                out = {k: v for k, v in doc.items() if k != "recorded_at"}
                if isinstance(out.get("freshness"), dict):
                    out["freshness"] = {k: v for k, v in out["freshness"].items() if k != "observed_at"}
                return out
            if _strip_ts(existing) == _strip_ts(checkpoint):
                return dest
    _atomic_write_private(dest, _canonical_json(checkpoint))
    return dest


def _redact_stage_projection(raw: dict[str, Any]) -> dict[str, Any]:
    """Allowlist-only redacted summary suitable for shared immutable exports."""
    allowed_keys = (
        "run_id",
        "operation_key",
        "attempt_id",
        "provider_run_id",
        "stage_id",
        "stage",
        "status",
        "state",
        "revision",
        "repo",
        "base_commit",
        "candidate_commit",
        "candidate_tree",
        "diff_sha256",
        "effective_workflow_digest",
        "overlay_sha256",
        "build_receipt_id",
        "build_receipt_artifact_match",
        "build_lineage_status",
        "integrity_receipt_digest",
        "handoff_digest",
        "lease_generation",
        "claims_are_evidence",
        "independent_review_substituted",
        "independent_qa_substituted",
        "delivery_authorized",
        "publication",
        "verified_pass",
        "acknowledgment_state",
        "execution_state",
        "effect_certainty",
        "next_safe_action",
        "counters",
        "store_uuid_sha256",
        "reason",
    )
    out: dict[str, Any] = {}
    for key in allowed_keys:
        if key not in raw:
            continue
        val = raw[key]
        if isinstance(val, (bool, int, type(None))):
            out[key] = val
        elif isinstance(val, str):
            out[key] = _sanitize_reason(val)
        elif key == "counters" and isinstance(val, dict):
            out[key] = {str(k): int(v) for k, v in val.items() if type(v) is int}
    return out


def _map_staged_export(
    store: Any,
    manifest: dict[str, Any],
    rdir: Path,
    *,
    run_id: str,
    correlation_id: str,
    projected_time_keys: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    ckpt_journal = store.setting("staged-workflow-checkpoint:" + run_id)
    live_record = store.setting("staged-workflow-live-run:" + run_id)
    if ckpt_journal is None and live_record is None:
        return [], []

    ws_id = manifest["workspace_id"]
    repo_id = manifest["repository_id"]
    run_ns = manifest["run_namespace"]
    subject_ref = manifest["subject_ref"]
    authority_mode = manifest["authority_mode"]
    writer_eligibility = manifest["writer_eligibility"]
    freshness = {"mode": "fresh_readback", "observed_at": _now()}
    if authority_mode == "read_only_replica":
        writer_eligibility = "inspect_only"
        freshness["mode"] = "offline_archive"

    checkpoints: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    seq_base = 1

    if isinstance(ckpt_journal, dict):
        stages_map = ckpt_journal.get("stages") or {}
        counters = ckpt_journal.get("counters") or {}
        last_event_id: str | None = None
        ordered_stages = sorted(
            stages_map.items(),
            key=lambda kv: int((kv[1] or {}).get("sequence", 0)),
        )
        for idx, (stage_key, entry) in enumerate(ordered_stages, start=1):
            ack = entry.get("acknowledgment_state", "unknown")
            exec_state = entry.get("execution_state", "unknown")
            eff_cert = entry.get("effect_certainty", "unknown")
            next_action = entry.get("next_safe_action", "hold")
            if authority_mode == "read_only_replica" and next_action == "resume":
                next_action = "inspect"
            if ack in {"unknown", "dispatched_unacknowledged"} and next_action in {"resume", "replay"}:
                next_action = "hold"
            stage_id = entry.get("workspace_stage_id") or f"code:{stage_key}"
            op_id = entry.get("native_operation_id")
            seq = int(entry.get("sequence", idx))
            native_time = entry.get("at")
            summary_payload = _redact_stage_projection({
                "run_id": run_id,
                "operation_key": ckpt_journal.get("operation_key"),
                "stage_id": stage_id,
                "acknowledgment_state": ack,
                "execution_state": exec_state,
                "effect_certainty": eff_cert,
                "next_safe_action": next_action,
                "base_commit": ckpt_journal.get("base_commit"),
                "candidate_commit": entry.get("candidate_commit"),
                "candidate_tree": entry.get("candidate_tree"),
                "build_receipt_id": entry.get("build_receipt_id"),
                "integrity_receipt_digest": entry.get("integrity_receipt_digest"),
                "handoff_digest": entry.get("handoff_digest"),
                "effective_workflow_digest": ckpt_journal.get("effective_workflow_digest"),
                "counters": counters,
                "claims_are_evidence": False,
                "independent_review_substituted": False,
                "independent_qa_substituted": False,
                "delivery_authorized": False,
                "publication": None,
                "store_uuid_sha256": _sha256_text(store.store_uuid),
                "reason": entry.get("reason") or "",
            })
            art_ref = _write_artifact_bytes(
                rdir,
                _canonical_json(summary_payload),
                kind="stage_checkpoint_summary",
                producer_run_id=run_id,
                schema_version="sensei.code.checkpoint-summary/1.0",
                subject_ref=subject_ref,
                classification="redacted_export",
                provenance="code_sensei_native_store",
            )
            ckpt = {
                "schema": SCHEMA_CHECKPOINT,
                "contract_version": CONTRACT_VERSION,
                "workspace_id": ws_id,
                "product": PRODUCT,
                "repository_id": repo_id,
                "run_id": run_id,
                "run_namespace": run_ns,
                "stage_id": stage_id,
                "story_id": manifest.get("story_id"),
                "revision": int(manifest["admitted_revision"]),
                "subject_ref": subject_ref,
                "input_refs": [],
                "output_refs": [art_ref],
                "native_operation_id": str(op_id)[:128] if op_id is not None else None,
                "native_sequence": seq,
                "correlation_id": correlation_id,
                "execution_state": exec_state,
                "effect_certainty": eff_cert,
                "acknowledgment_state": ack,
                "next_safe_action": next_action,
                "authority_mode": authority_mode,
                "writer_eligibility": writer_eligibility,
                "freshness": freshness,
                "record_authority": "immutable_export",
                "redacted_reason": _sanitize_reason(entry.get("reason") or f"code-sensei stage {stage_id} state={ack}"),
                "contains_secrets": False,
                "contains_raw_prompt": False,
                "recorded_at": native_time or _now(),
            }
            checkpoints.append(ckpt)
            ev_id = f"ev-code-{seq}-{_safe_stage_filename(stage_id)}"
            ev = {
                "schema": SCHEMA_EVENT,
                "contract_version": CONTRACT_VERSION,
                "workspace_id": ws_id,
                "product": PRODUCT,
                "run_id": run_id,
                "run_namespace": run_ns,
                "event_id": ev_id,
                "native_sequence": seq,
                "event_kind": f"code.{_safe_stage_filename(stage_id)}.{ack}.v1",
                "stage_id": stage_id,
                "revision": int(manifest["admitted_revision"]),
                "subject_ref": subject_ref,
                "correlation_id": correlation_id,
                "causal_parent_event_ids": [last_event_id] if last_event_id else [],
                "native_operation_id": str(op_id)[:128] if op_id is not None else None,
                "artifact_refs": [art_ref["sha256"]],
                "acknowledgment_state": ack,
                "next_safe_action": next_action,
                "summary": _sanitize_reason(f"code-sensei {stage_id} ack={ack} exec={exec_state} next={next_action}"),
                "emitted_at": native_time or _now(),
                "record_authority": "immutable_export",
                "contains_secrets": False,
                "contains_raw_prompt": False,
            }
            events.append(ev)
            if projected_time_keys is not None and not native_time:
                projected_time_keys.add(_event_key(ev))
            last_event_id = ev_id
            seq_base = max(seq_base, seq + 1)

    if isinstance(live_record, dict) and not any(c["stage_id"] == "code:handoff" for c in checkpoints):
        # Project terminal frozen staged run even if checkpoint journal was absent.
        handoff_digest = live_record.get("handoff_digest")
        summary_payload = _redact_stage_projection({
            "run_id": run_id,
            "operation_key": live_record.get("operation_key"),
            "stage_id": "code:handoff",
            "base_commit": live_record.get("base_commit"),
            "candidate_commit": live_record.get("candidate_commit"),
            "handoff_digest": handoff_digest,
            "verified_pass": bool(live_record.get("verified_pass")),
            "claims_are_evidence": False,
            "independent_review_substituted": False,
            "independent_qa_substituted": False,
            "delivery_authorized": False,
            "publication": None,
            "store_uuid_sha256": _sha256_text(store.store_uuid),
        })
        art_ref = _write_artifact_bytes(
            rdir,
            _canonical_json(summary_payload),
            kind="candidate_handoff_summary",
            producer_run_id=run_id,
            schema_version="sensei.code.candidate-handoff/1.0",
            subject_ref=subject_ref,
            classification="native_receipt_export",
            provenance="code_sensei_native_store",
        )
        ack = "acknowledged"
        exec_state = "completed" if live_record.get("verified_pass") else "failed"
        eff_cert = "confirmed"
        next_action = "inspect" if authority_mode == "read_only_replica" else "replay"
        ckpt = {
            "schema": SCHEMA_CHECKPOINT,
            "contract_version": CONTRACT_VERSION,
            "workspace_id": ws_id,
            "product": PRODUCT,
            "repository_id": repo_id,
            "run_id": run_id,
            "run_namespace": run_ns,
            "stage_id": "code:handoff",
            "story_id": manifest.get("story_id"),
            "revision": int(manifest["admitted_revision"]),
            "subject_ref": subject_ref,
            "input_refs": [],
            "output_refs": [art_ref],
            "native_operation_id": str(handoff_digest or live_record.get("operation_key"))[:128],
            "native_sequence": seq_base,
            "correlation_id": correlation_id,
            "execution_state": exec_state,
            "effect_certainty": eff_cert,
            "acknowledgment_state": ack,
            "next_safe_action": next_action,
            "authority_mode": authority_mode,
            "writer_eligibility": writer_eligibility,
            "freshness": freshness,
            "record_authority": "immutable_export",
            "redacted_reason": _sanitize_reason(f"code-sensei frozen staged run verified_pass={bool(live_record.get('verified_pass'))}"),
            "contains_secrets": False,
            "contains_raw_prompt": False,
            "recorded_at": _now(),
        }
        checkpoints.append(ckpt)
        ev = {
            "schema": SCHEMA_EVENT,
            "contract_version": CONTRACT_VERSION,
            "workspace_id": ws_id,
            "product": PRODUCT,
            "run_id": run_id,
            "run_namespace": run_ns,
            "event_id": f"ev-code-{seq_base}-handoff",
            "native_sequence": seq_base,
            "event_kind": "code.handoff.acknowledged.v1",
            "stage_id": "code:handoff",
            "revision": int(manifest["admitted_revision"]),
            "subject_ref": subject_ref,
            "correlation_id": correlation_id,
            "causal_parent_event_ids": [events[-1]["event_id"]] if events else [],
            "native_operation_id": str(handoff_digest or live_record.get("operation_key"))[:128],
            "artifact_refs": [art_ref["sha256"]],
            "acknowledgment_state": ack,
            "next_safe_action": next_action,
            "summary": _sanitize_reason(f"code-sensei handoff frozen verified_pass={bool(live_record.get('verified_pass'))}"),
            "emitted_at": _now(),
            "record_authority": "immutable_export",
            "contains_secrets": False,
            "contains_raw_prompt": False,
        }
        events.append(ev)
        # This handoff event is synthesized from the frozen run, not a native
        # checkpoint event with its own timestamp.
        if projected_time_keys is not None:
            projected_time_keys.add(_event_key(ev))

    return checkpoints, events


def _map_core_workflow_export(
    store: Any,
    manifest: dict[str, Any],
    rdir: Path,
    *,
    run_id: str,
    correlation_id: str,
    projected_time_keys: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    try:
        run = store.run(run_id)
    except CodeSenseiError:
        return [], []

    ws_id = manifest["workspace_id"]
    repo_id = manifest["repository_id"]
    run_ns = manifest["run_namespace"]
    subject_ref = manifest["subject_ref"]
    authority_mode = manifest["authority_mode"]
    writer_eligibility = manifest["writer_eligibility"]
    freshness = {"mode": "fresh_readback", "observed_at": _now()}
    if authority_mode == "read_only_replica":
        writer_eligibility = "inspect_only"
        freshness["mode"] = "offline_archive"

    retired = "code-sensei:workspace_retirement" in run.get("extensions", {})
    if retired:
        writer_eligibility = "inspect_only"

    lease_state = None
    if run.get("repository_registration_id"):
        try:
            lease_state = store.lease(run).get("state")
        except CodeSenseiError:
            lease_state = None
    quarantined = lease_state == "quarantined"

    native_events = store.events(run_id, after_seq=0, limit=1000)
    last_seq = native_events[-1]["seq"] if native_events else int(run.get("revision", 0))
    state = run.get("state", "unknown")
    pending = bool(run.get("pending_effect_ids"))
    active_attempt = run.get("active_attempt_id")
    blockers = run.get("blockers") or []
    has_uncertain_blocker = any(
        b.get("effect_outcome") == "uncertain" or b.get("code") in {"start_unreconciled", "effect_unreconciled"}
        for b in blockers
    )
    reconciled_event = next(
        (
            nev for nev in reversed(native_events)
            if nev.get("type") == "effect.observed" and (nev.get("payload") or {}).get("kind") == "held_operation_reconciled"
        ),
        None,
    )
    reconciled_outcome = (reconciled_event.get("payload") or {}).get("outcome") if reconciled_event else None

    if pending or quarantined or (state == "blocked" and has_uncertain_blocker):
        ack, exec_state, eff_cert, next_action = "unknown", "unknown", "unknown", "hold"
        if authority_mode != "read_only_replica" and not retired:
            writer_eligibility = "held_requires_reconcile"
    elif retired:
        ack, exec_state, eff_cert, next_action = "acknowledged", "completed" if state in {"accepted", "draft_published"} else state if state in {"failed", "cancelled"} else "unknown", "confirmed", "inspect"
    elif state in {"accepted", "draft_published"}:
        ack, exec_state, eff_cert, next_action = "acknowledged", "completed", "confirmed", "inspect" if authority_mode == "read_only_replica" else "replay"
    elif state == "blocked":
        all_known = bool(blockers) and all(b.get("effect_outcome") == "known" for b in blockers)
        can_resume = (
            authority_mode != "read_only_replica"
            and (
                any(
                    (rec or {}).get("action") in {"resume_explicit_mode", "resume"}
                    for b in blockers
                    for rec in (b.get("recovery") or ())
                )
                or reconciled_outcome in {"observed", "completed"}
            )
        )
        if all_known and can_resume:
            ack = "acknowledged"
            exec_state = "completed" if (run.get("attempts") and run["attempts"][-1].get("status") == "completed") else "failed"
            eff_cert = "confirmed"
            next_action = "resume"
        elif all_known:
            ack = "acknowledged"
            exec_state = "completed" if (run.get("attempts") and run["attempts"][-1].get("status") == "completed") else "failed"
            eff_cert = "confirmed"
            next_action = "inspect"
        else:
            ack, exec_state, eff_cert, next_action = "unknown", "unknown", "unknown", "hold"
    elif state in {"failed", "cancelled"}:
        ack = "acknowledged"
        exec_state = state
        eff_cert = "confirmed" if reconciled_outcome in {"failed", "cancelled", "observed"} else "not_sent"
        next_action = "inspect"
    elif active_attempt:
        ack, exec_state, eff_cert, next_action = "dispatched_unacknowledged", "running", "pending", "reconcile"
    else:
        ack, exec_state, eff_cert, next_action = "not_started", "not_started", "not_sent", "inspect" if authority_mode == "read_only_replica" else "resume"

    summary_payload = _redact_stage_projection({
        "run_id": run_id,
        "attempt_id": active_attempt or (run["attempts"][-1]["attempt_id"] if run.get("attempts") else None),
        "stage_id": "code:attempt",
        "state": state,
        "revision": run.get("revision"),
        "lease_generation": run.get("lease_generation"),
        "candidate_commit": (run.get("candidate") or {}).get("commit"),
        "candidate_tree": (run.get("candidate") or {}).get("tree"),
        "claims_are_evidence": False,
        "independent_review_substituted": False,
        "independent_qa_substituted": False,
        "delivery_authorized": False,
        "publication": run.get("publication"),
        "store_uuid_sha256": _sha256_text(store.store_uuid),
        "reason": "retired_worktree_inspect_only" if retired else f"workflow state={state}",
    })
    art_ref = _write_artifact_bytes(
        rdir,
        _canonical_json(summary_payload),
        kind="workflow_run_summary",
        producer_run_id=run_id,
        schema_version="sensei.code.workflow-summary/1.0",
        subject_ref=subject_ref,
        classification="native_receipt_export",
        provenance="code_sensei_native_store",
    )
    ckpt = {
        "schema": SCHEMA_CHECKPOINT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT,
        "repository_id": repo_id,
        "run_id": run_id,
        "run_namespace": run_ns,
        "stage_id": "code:attempt",
        "story_id": manifest.get("story_id"),
        "revision": int(manifest["admitted_revision"]),
        "subject_ref": subject_ref,
        "input_refs": [],
        "output_refs": [art_ref],
        "native_operation_id": str(active_attempt or run_id)[:128],
        "native_sequence": last_seq,
        "correlation_id": correlation_id,
        "execution_state": exec_state,
        "effect_certainty": eff_cert,
        "acknowledgment_state": ack,
        "next_safe_action": next_action,
        "authority_mode": authority_mode,
        "writer_eligibility": writer_eligibility,
        "freshness": freshness,
        "record_authority": "immutable_export",
        "redacted_reason": _sanitize_reason("retired worktree; inspect-only" if retired else f"code-sensei workflow state={state}"),
        "contains_secrets": False,
        "contains_raw_prompt": False,
        "recorded_at": run.get("updated_at") or _now(),
    }
    events: list[dict[str, Any]] = []
    prev_ev_id: str | None = None
    for nev in native_events:
        ev_id = str(nev["event_id"])[:128]
        ev_type = nev["type"]
        native_time = nev.get("at")
        if ev_type == "effect.unknown":
            ev_ack = "unknown"
        elif ev_type in {"attempt.started", "attempt.dispatched", "effect.dispatched"}:
            ev_ack = "dispatched_unacknowledged"
        elif ev_type in {"run.created", "attempt.planned", "attempt.prepared", "intent.committed", "effect.prepared"}:
            ev_ack = "intent_committed"
        elif ev_type in {
            "run.accepted", "candidate.accepted", "candidate.frozen", "check.passed", "check.failed",
            "run.completed", "run.failed", "run.cancelled", "cancel.confirmed", "effect.observed",
        }:
            ev_ack = "acknowledged"
        elif ev_type in {"run.blocked", "recovery.blocked"}:
            ev_ack = "unknown"
        else:
            ev_ack = "unknown"
        if ev_ack == "unknown":
            ev_next = "hold"
        elif ev_type in {"run.created", "attempt.planned", "attempt.prepared", "effect.prepared"}:
            ev_next = "inspect"
        elif ev_ack in {"dispatched_unacknowledged", "intent_committed", "receipt_staged"}:
            ev_next = "inspect" if authority_mode == "read_only_replica" else "reconcile"
        elif ev_type in {"run.accepted", "candidate.accepted", "candidate.frozen", "check.passed", "check.failed", "run.completed"}:
            ev_next = "inspect" if authority_mode == "read_only_replica" else "replay"
        else:
            ev_next = "inspect"
        ev = {
            "schema": SCHEMA_EVENT,
            "contract_version": CONTRACT_VERSION,
            "workspace_id": ws_id,
            "product": PRODUCT,
            "run_id": run_id,
            "run_namespace": run_ns,
            "event_id": ev_id,
            "native_sequence": int(nev["seq"]),
            "event_kind": f"code.workflow.{nev['type']}"[:128],
            "stage_id": "code:attempt",
            "revision": int(manifest["admitted_revision"]),
            "subject_ref": subject_ref,
            "correlation_id": correlation_id,
            "causal_parent_event_ids": [prev_ev_id] if prev_ev_id else [],
            "native_operation_id": str(nev.get("operation_key") or nev.get("attempt_id") or run_id)[:128],
            "artifact_refs": [],
            "acknowledgment_state": ev_ack,
            "next_safe_action": ev_next,
            "summary": _sanitize_reason(f"native workflow event {nev['type']} (seq={nev['seq']})"),
            "emitted_at": native_time or _now(),
            "record_authority": "immutable_export",
            "contains_secrets": False,
            "contains_raw_prompt": False,
        }
        events.append(ev)
        if projected_time_keys is not None and not native_time:
            projected_time_keys.add(_event_key(ev))
        prev_ev_id = ev_id
    return [ckpt], events


def _map_provider_run_export(
    store: Any,
    manifest: dict[str, Any],
    rdir: Path,
    *,
    run_id: str,
    correlation_id: str,
    projected_time_keys: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    record = store.setting("provider-run:" + run_id)
    if type(record) is not dict:
        return [], []
    ws_id = manifest["workspace_id"]
    repo_id = manifest["repository_id"]
    run_ns = manifest["run_namespace"]
    subject_ref = manifest["subject_ref"]
    authority_mode = manifest["authority_mode"]
    writer_eligibility = manifest["writer_eligibility"]
    freshness = {"mode": "fresh_readback", "observed_at": _now()}
    if authority_mode == "read_only_replica":
        writer_eligibility = "inspect_only"
        freshness["mode"] = "offline_archive"

    state = record.get("state", "unknown")
    native_time = record.get("at")
    if state == "proposal_ready":
        ack, exec_state, eff_cert, next_action = "acknowledged", "completed", "confirmed", "inspect" if authority_mode == "read_only_replica" else "replay"
    elif state in {"failed", "blocked"}:
        ack, exec_state, eff_cert, next_action = "unknown", "failed" if state == "failed" else "unknown", "unknown", "hold"
    else:
        ack, exec_state, eff_cert, next_action = "dispatched_unacknowledged", "unknown", "unknown", "hold"

    summary_payload = _redact_stage_projection({
        "run_id": run_id,
        "provider_run_id": run_id,
        "stage_id": "code:attempt",
        "state": state,
        "revision": record.get("revision"),
        "claims_are_evidence": False,
        "independent_review_substituted": False,
        "independent_qa_substituted": False,
        "delivery_authorized": False,
        "publication": None,
        "store_uuid_sha256": _sha256_text(store.store_uuid),
        "reason": f"provider_run state={state}",
    })
    art_ref = _write_artifact_bytes(
        rdir,
        _canonical_json(summary_payload),
        kind="provider_run_summary",
        producer_run_id=run_id,
        schema_version="configured-provider-run/1",
        subject_ref=subject_ref,
        classification="native_receipt_export",
        provenance="code_sensei_native_store",
    )
    seq = int(record.get("revision", 1))
    ckpt = {
        "schema": SCHEMA_CHECKPOINT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT,
        "repository_id": repo_id,
        "run_id": run_id,
        "run_namespace": run_ns,
        "stage_id": "code:attempt",
        "story_id": manifest.get("story_id"),
        "revision": int(manifest["admitted_revision"]),
        "subject_ref": subject_ref,
        "input_refs": [],
        "output_refs": [art_ref],
        "native_operation_id": run_id[:128],
        "native_sequence": seq,
        "correlation_id": correlation_id,
        "execution_state": exec_state,
        "effect_certainty": eff_cert,
        "acknowledgment_state": ack,
        "next_safe_action": next_action,
        "authority_mode": authority_mode,
        "writer_eligibility": writer_eligibility,
        "freshness": freshness,
        "record_authority": "immutable_export",
        "redacted_reason": _sanitize_reason(f"configured provider run state={state}"),
        "contains_secrets": False,
        "contains_raw_prompt": False,
        "recorded_at": native_time or _now(),
    }
    ev = {
        "schema": SCHEMA_EVENT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT,
        "run_id": run_id,
        "run_namespace": run_ns,
        "event_id": f"ev-provider-{seq}",
        "native_sequence": seq,
        "event_kind": f"code.provider_run.{state}.v1"[:128],
        "stage_id": "code:attempt",
        "revision": int(manifest["admitted_revision"]),
        "subject_ref": subject_ref,
        "correlation_id": correlation_id,
        "causal_parent_event_ids": [],
        "native_operation_id": run_id[:128],
        "artifact_refs": [art_ref["sha256"]],
        "acknowledgment_state": ack,
        "next_safe_action": next_action,
        "summary": _sanitize_reason(f"configured provider run state={state}"),
        "emitted_at": native_time or _now(),
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    if projected_time_keys is not None and not native_time:
        projected_time_keys.add(_event_key(ev))
    return [ckpt], [ev]


def _pending_reconcile_operation_key(store: Any, run_id: str, *, allow_operation_key: str | None = None) -> str | None:
    prefix = f"workspace-reconcile-held:{run_id}:"
    allow_name = (prefix + allow_operation_key) if allow_operation_key is not None else None
    rows = store.db.execute(
        "SELECT name, document FROM settings WHERE name LIKE ?",
        (prefix + "%",),
    ).fetchall()
    for rname, rdoc_raw in rows:
        if rname == allow_name:
            continue
        try:
            rdoc = _parse_strict_json(rdoc_raw.encode("utf-8"))
        except CodeSenseiError:
            return rname[len(prefix):]
        if isinstance(rdoc, dict) and rdoc.get("status") == "pending_manifest_restore":
            return rname[len(prefix):]
    return None


def export_code_run_to_workspace(
    sensei_root: str | Path,
    *,
    run_namespace: str,
    store: Any | None = None,
    correlation_id: str | None = None,
    rebuild_status: bool = True,
    _allow_held_manifest: bool = False,
    _finalize_operation_key: str | None = None,
) -> dict[str, Any]:
    """Export redacted immutable checkpoints, artifacts, and events from Code's native Store."""
    from .outbound_privacy import refuse_opaque_outbound
    from .staged_runner import _privacy_run_key
    from .store import Store

    refuse_opaque_outbound()
    rdir = run_directory(sensei_root, PRODUCT, run_namespace)
    if _allow_held_manifest or _finalize_operation_key is not None:
        manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
        if manifest["authority_mode"] == "read_only_replica":
            _refuse("readonly_copy_cannot_write", "Read-only replica is inspect-only and cannot export.", exit_code=3)
        backend = _check_storage_backend(manifest["storage_backend"], "run_manifest.storage_backend")
        if backend["kind"] == "unavailable" or not backend["authoritative_eligible"]:
            _refuse("unsupported_storage_backend", "Durable authoritative storage backend is unavailable; run is held.", exit_code=3)
        if manifest["writer_eligibility"] == "inspect_only":
            _refuse("writer_not_eligible", "inspect_only workspace run cannot export.", exit_code=3)
    else:
        manifest = require_writer_eligible(sensei_root, run_namespace=run_namespace)
    native_run_id = manifest["native_run_id"]
    corr_id = correlation_id or f"CORR-{run_namespace}"

    own_store = None
    if store is None:
        state_dir = _resolve_run_state_dir(rdir, manifest)
        own_store = Store(state_dir, _lookup_only=True)
        store = own_store
    try:
        if store.setting(_privacy_run_key(native_run_id)) is not None:
            _refuse("outbound_privacy_unsupported", "Protected runs cannot export through this workspace route.", exit_code=3)
        # RS-B0ECEB: Refuse unrelated exports while any reconciliation finalization is pending.
        pending_op = _pending_reconcile_operation_key(store, native_run_id, allow_operation_key=_finalize_operation_key)
        if pending_op is not None:
            _refuse("reconcile_in_progress", "A reconciliation operation is still pending finalization for this run.", exit_code=4)
        projected_time_keys: set[str] = set()
        ckpts, events = _map_staged_export(
            store, manifest, rdir, run_id=native_run_id, correlation_id=corr_id,
            projected_time_keys=projected_time_keys,
        )
        if not ckpts:
            ckpts, events = _map_core_workflow_export(
                store, manifest, rdir, run_id=native_run_id, correlation_id=corr_id,
                projected_time_keys=projected_time_keys,
            )
        if not ckpts:
            ckpts, events = _map_provider_run_export(
                store, manifest, rdir, run_id=native_run_id, correlation_id=corr_id,
                projected_time_keys=projected_time_keys,
            )
        if not ckpts:
            summary_payload = _redact_stage_projection({
                "run_id": native_run_id,
                "stage_id": "code:prepare",
                "state": "not_started",
                "claims_are_evidence": False,
                "independent_review_substituted": False,
                "independent_qa_substituted": False,
                "delivery_authorized": False,
                "publication": None,
                "store_uuid_sha256": _sha256_text(store.store_uuid),
            })
            art_ref = _write_artifact_bytes(
                rdir,
                _canonical_json(summary_payload),
                kind="prepare_placeholder",
                producer_run_id=native_run_id,
                schema_version="sensei.code.prepare/1.0",
                subject_ref=manifest["subject_ref"],
                classification="redacted_export",
                provenance="code_sensei_native_store",
            )
            fresh_mode = "offline_archive" if manifest["authority_mode"] == "read_only_replica" else "fresh_readback"
            w_elig = "inspect_only" if manifest["authority_mode"] == "read_only_replica" else manifest["writer_eligibility"]
            ckpts = [{
                "schema": SCHEMA_CHECKPOINT,
                "contract_version": CONTRACT_VERSION,
                "workspace_id": manifest["workspace_id"],
                "product": PRODUCT,
                "repository_id": manifest["repository_id"],
                "run_id": native_run_id,
                "run_namespace": run_namespace,
                "stage_id": "code:prepare",
                "story_id": manifest.get("story_id"),
                "revision": int(manifest["admitted_revision"]),
                "subject_ref": manifest["subject_ref"],
                "input_refs": [],
                "output_refs": [art_ref],
                "native_operation_id": None,
                "native_sequence": 0,
                "correlation_id": corr_id,
                "execution_state": "not_started",
                "effect_certainty": "not_sent",
                "acknowledgment_state": "not_started",
                "next_safe_action": "inspect" if w_elig != "eligible_native_owner" else "resume",
                "authority_mode": manifest["authority_mode"],
                "writer_eligibility": w_elig,
                "freshness": {"mode": fresh_mode, "observed_at": _now()},
                "record_authority": "immutable_export",
                "redacted_reason": "code-sensei workspace initialized; no stage executed yet",
                "contains_secrets": False,
                "contains_raw_prompt": False,
                "recorded_at": _now(),
            }]
    finally:
        if own_store is not None:
            own_store.close()

    ckpt_paths = [str(_write_checkpoint_export(rdir, ckpt)) for ckpt in ckpts]
    events_added = _append_unique_events(
        rdir / "events" / CODE_EVENTS_FILENAME, events, projected_time_keys=frozenset(projected_time_keys),
    )
    status = None
    if rebuild_status:
        status = rebuild_code_derived_status(sensei_root, write_to_run_dir=rdir)
    return {
        "run_namespace": run_namespace,
        "run_dir": str(rdir),
        "checkpoints_written": len(ckpt_paths),
        "checkpoint_paths": ckpt_paths,
        "events_added": events_added,
        "derived_status": status,
    }


def _event_key(ev: dict[str, Any]) -> str:
    return f"{ev['product']}/{ev['run_id']}/{ev['event_id']}"


def order_events_causally(raw_events: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Deduplicate, verify monotonic sequences, and compute causal order without wall clocks."""
    deduped: dict[str, dict[str, Any]] = {}
    key_to_digest: dict[str, str] = {}
    event_id_to_keys: dict[str, list[str]] = defaultdict(list)
    by_producer: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for ev in raw_events:
        validate_event(ev)
        key = _event_key(ev)
        ev_digest = _sha256_bytes(_canonical_json(ev))
        if key in deduped:
            if key_to_digest[key] != ev_digest:
                _refuse("corrupt_event_log", f"Conflicting duplicate event payload for {key}.", exit_code=3)
            continue
        deduped[key] = ev
        key_to_digest[key] = ev_digest
        event_id_to_keys[ev["event_id"]].append(key)
        by_producer[(ev["product"], ev["run_id"])].append(ev)

    if not deduped:
        return {"events": [], "causal_order_status": "empty", "unrelated_pairs": [], "deduped_duplicates": 0}

    edges: dict[str, set[str]] = {k: set() for k in deduped}
    indegree: dict[str, int] = {k: 0 for k in deduped}
    for (prod, rid), evs in by_producer.items():
        evs.sort(key=lambda e: e["native_sequence"])
        seen_seqs: set[int] = set()
        for idx, ev in enumerate(evs):
            seq = ev["native_sequence"]
            if seq in seen_seqs:
                _refuse("corrupt_event_log", f"Duplicate native_sequence {seq} for {prod}/{rid}.", exit_code=3)
            seen_seqs.add(seq)
            if idx > 0:
                prev_key = _event_key(evs[idx - 1])
                curr_key = _event_key(ev)
                if curr_key not in edges[prev_key]:
                    edges[prev_key].add(curr_key)
                    indegree[curr_key] += 1

    for key, ev in deduped.items():
        for parent_ref in ev["causal_parent_event_ids"]:
            if parent_ref in deduped:
                parent_key = parent_ref
            else:
                matches = event_id_to_keys.get(parent_ref, [])
                if len(matches) != 1:
                    continue
                parent_key = matches[0]
            if parent_key == key:
                _refuse("corrupt_event_log", f"Event {key} references itself as causal parent.", exit_code=3)
            pev = deduped[parent_key]
            if (pev["product"], pev["run_id"]) == (ev["product"], ev["run_id"]) and pev["native_sequence"] >= ev["native_sequence"]:
                _refuse(
                    "corrupt_event_log",
                    f"Causal sequence regression in {ev['product']}/{ev['run_id']}.",
                    exit_code=3,
                )
            if key not in edges[parent_key]:
                edges[parent_key].add(key)
                indegree[key] += 1

    heap: list[str] = [k for k, deg in indegree.items() if deg == 0]
    heapq.heapify(heap)
    ordered_keys: list[str] = []
    while heap:
        cur = heapq.heappop(heap)
        ordered_keys.append(cur)
        for nxt in sorted(edges[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                heapq.heappush(heap, nxt)
    if len(ordered_keys) != len(deduped):
        _refuse("corrupt_event_log", "Cycle detected in causal event graph.", exit_code=3)

    reachable: dict[str, set[str]] = {k: set() for k in ordered_keys}
    for k in reversed(ordered_keys):
        for nxt in edges[k]:
            reachable[k].add(nxt)
            reachable[k].update(reachable[nxt])

    unrelated_pairs: list[list[str]] = []
    sorted_keys = sorted(deduped.keys())
    for i in range(len(sorted_keys)):
        for j in range(i + 1, len(sorted_keys)):
            a, b = sorted_keys[i], sorted_keys[j]
            if b not in reachable[a] and a not in reachable[b]:
                unrelated_pairs.append([a, b])

    timeline = [
        {
            "product": deduped[k]["product"],
            "run_id": deduped[k]["run_id"],
            "run_namespace": deduped[k]["run_namespace"],
            "event_id": deduped[k]["event_id"],
            "native_sequence": deduped[k]["native_sequence"],
            "event_kind": deduped[k]["event_kind"],
            "stage_id": deduped[k]["stage_id"],
            "revision": deduped[k]["revision"],
            "subject_ref": deduped[k]["subject_ref"],
            "correlation_id": deduped[k]["correlation_id"],
            "causal_parent_event_ids": list(deduped[k]["causal_parent_event_ids"]),
            "acknowledgment_state": deduped[k]["acknowledgment_state"],
            "next_safe_action": deduped[k]["next_safe_action"],
            "summary": deduped[k]["summary"],
        }
        for k in ordered_keys
    ]
    return {
        "events": timeline,
        "causal_order_status": "partial_order_unknown_concurrent" if unrelated_pairs else "total_causal_order",
        "unrelated_pairs": unrelated_pairs,
        "deduped_duplicates": len(raw_events) - len(deduped),
    }


def _read_jsonl_events(events_dir: Path) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    if not events_dir.exists():
        return collected
    _require_regular_non_symlink_path(events_dir, allow_missing=False, expect_dir=True)
    for entry in sorted(events_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        _require_regular_non_symlink_path(entry, allow_missing=False, expect_dir=False)
        if entry.suffix == ".jsonl":
            for raw_line in _read_regular_text_no_symlink(entry, max_bytes=16 * 1024 * 1024, code="corrupt_event_log").splitlines():
                if not raw_line.strip():
                    continue
                obj = _parse_strict_json(raw_line.encode("utf-8"), code="corrupt_event_log")
                if type(obj) is not dict:
                    _refuse("corrupt_event_log", f"{entry.name} line must be a JSON object.", exit_code=3)
                collected.append(obj)
        else:
            _refuse("corrupt_event_log", f"Unexpected non-JSONL entry {entry.name!r} in events directory.", exit_code=3)
    return collected


def render_timeline_markdown(derived_status: dict[str, Any]) -> str:
    """Render deterministic Markdown summary of disposable derived status."""
    validate_derived_status(derived_status)
    lines = [
        f"# Sensei Workspace Timeline ({derived_status['workspace_id']})",
        "",
        "> Derived, disposable read-only view (`authoritative: false`, `dispatch_authority: false`).",
        f"> Causal order status: `{derived_status['causal_order_status']}`",
        "",
        "## Products",
        "",
        "| Product | Presence | Runs | Last Stage | Freshness | Writer Eligibility | Next Safe Action |",
        "| --- | --- | ---: | --- | --- | --- | --- |",
    ]
    for product in PRODUCTS:
        ps = derived_status["products"][product]
        if not ps["runs"]:
            lines.append(f"| `{product}` | `{ps['presence']}` | 0 | - | - | - | - |")
            continue
        for run in ps["runs"]:
            lines.append(
                f"| `{product}` | `{run['presence']}` | {ps['run_count']} | "
                f"`{run['last_stage_id'] or '-'}` | `{run['freshness_mode'] or '-'}` | "
                f"`{run['writer_eligibility'] or '-'}` | `{run['last_safe_action']}` |"
            )
    lines.extend(["", "## Causal Event Timeline", ""])
    if not derived_status["timeline"]:
        lines.append("_No events exported._")
    else:
        for ev in derived_status["timeline"]:
            parents = ", ".join(ev["causal_parent_event_ids"]) or "root"
            lines.append(
                f"- `{ev['product']}` / `{ev['event_id']}` (seq `{ev['native_sequence']}`, "
                f"stage `{ev['stage_id']}`, rev `{ev['revision']}`, ack `{ev['acknowledgment_state']}`, "
                f"next `{ev['next_safe_action']}`, parents: `{parents}`): {ev['summary']}"
            )
    if derived_status["unrelated_pairs"]:
        lines.extend(["", "## Unknown Concurrent Order Pairs", ""])
        for a, b in derived_status["unrelated_pairs"]:
            lines.append(f"- `{a}` || `{b}` (no causal link; wall clock ignored)")
    if derived_status["issues"]:
        lines.extend(["", "## Issues", ""])
        for iss in derived_status["issues"]:
            lines.append(f"- `{iss['code']}` ({iss['product'] or 'workspace'}/{iss['run_namespace'] or '-'}): {iss['message']}")
    lines.append("")
    return "\n".join(lines)


def rebuild_code_derived_status(
    sensei_root: str | Path,
    *,
    write_to_run_dir: str | Path | None = None,
    verify_artifacts: bool = True,
) -> dict[str, Any]:
    """Rebuild disposable ``derived-status.json`` and ``timeline.md`` from verified exports."""
    root = Path(sensei_root)
    _require_regular_non_symlink_path(root, allow_missing=False, expect_dir=True)
    root_manifest = validate_workspace_root_manifest(_load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME))
    ws_id = root_manifest["workspace_id"]

    products_summary: dict[str, dict[str, Any]] = {}
    all_events: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []

    for product in PRODUCTS:
        runs_dir = root / product / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
        if not runs_dir.exists() and not runs_dir.is_symlink():
            prod_dir = root / product
            incompat = False
            if prod_dir.exists() and not prod_dir.is_symlink() and prod_dir.is_dir():
                for child in sorted(prod_dir.iterdir(), key=lambda p: p.name):
                    if child.name.startswith("v") and child.name != f"v{WORKSPACE_LAYOUT_VERSION}":
                        incompat = True
                        issues.append({
                            "code": "unsupported_layout_version",
                            "product": product,
                            "run_namespace": None,
                            "message": f"Found unsupported layout directory {product}/{child.name}.",
                        })
            products_summary[product] = {
                "presence": "incompatible_version" if incompat else "absent",
                "failed_gate": False,
                "run_count": 0,
                "runs": [],
            }
            continue

        _require_regular_non_symlink_path(runs_dir, allow_missing=False, expect_dir=True)
        run_entries = [p for p in sorted(runs_dir.iterdir(), key=lambda p: p.name) if not p.name.startswith(".")]
        if not run_entries:
            products_summary[product] = {"presence": "absent", "failed_gate": False, "run_count": 0, "runs": []}
            continue

        run_summaries: list[dict[str, Any]] = []
        prod_presence = "present"
        for rdir in run_entries:
            if not rdir.is_dir() or rdir.is_symlink():
                prod_presence = "corrupt"
                issues.append({"code": "unsafe_workspace_path", "product": product, "run_namespace": rdir.name, "message": "Run directory is not a regular directory."})
                run_summaries.append({
                    "run_namespace": rdir.name,
                    "native_run_id": None,
                    "repository_id": None,
                    "subject_ref": None,
                    "admitted_revision": None,
                    "authority_mode": None,
                    "writer_eligibility": None,
                    "freshness_mode": None,
                    "presence": "corrupt",
                    "last_stage_id": None,
                    "last_safe_action": "hold",
                    "event_count": 0,
                    "verified_artifact_count": 0,
                    "missing_or_corrupt_artifacts": 0,
                })
                continue

            try:
                manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
                if manifest["workspace_id"] != ws_id:
                    _refuse("workspace_id_mismatch", "Run manifest workspace_id does not match root.", exit_code=3)
                if manifest["product"] != product or manifest["run_namespace"] != rdir.name:
                    _refuse("run_namespace_collision", "Run manifest identity does not match directory.", exit_code=3)
            except CodeSenseiError as exc:
                rp = "incompatible_version" if exc.code in {"unsupported_schema_version", "unsupported_layout_version"} else "corrupt"
                if prod_presence == "present":
                    prod_presence = rp
                issues.append({"code": exc.code, "product": product, "run_namespace": rdir.name, "message": exc.message[:512]})
                run_summaries.append({
                    "run_namespace": rdir.name,
                    "native_run_id": None,
                    "repository_id": None,
                    "subject_ref": None,
                    "admitted_revision": None,
                    "authority_mode": None,
                    "writer_eligibility": None,
                    "freshness_mode": None,
                    "presence": rp,
                    "last_stage_id": None,
                    "last_safe_action": "unsupported" if rp == "incompatible_version" else "hold",
                    "event_count": 0,
                    "verified_artifact_count": 0,
                    "missing_or_corrupt_artifacts": 0,
                })
                continue

            run_presence = "present"
            verified_artifacts = 0
            bad_artifacts = 0
            seen_digests: set[str] = set()
            last_stage_id: str | None = None
            last_safe_action = "inspect"
            last_seq = -1

            ckpt_dir = rdir / "checkpoints"
            if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
                for cfile in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
                    if not cfile.name.endswith(".checkpoint.json"):
                        continue
                    try:
                        ckpt = validate_checkpoint(_load_json_no_symlink(cfile), run_dir=rdir, verify_bytes=False)
                        if ckpt["native_sequence"] >= last_seq:
                            last_seq = ckpt["native_sequence"]
                            last_stage_id = ckpt["stage_id"]
                            last_safe_action = ckpt["next_safe_action"]
                        if verify_artifacts:
                            for ref in (*ckpt["input_refs"], *ckpt["output_refs"]):
                                if ref["sha256"] in seen_digests:
                                    continue
                                seen_digests.add(ref["sha256"])
                                try:
                                    validate_artifact_ref(ref, run_dir=rdir, verify_bytes=True)
                                    verified_artifacts += 1
                                except CodeSenseiError as exc:
                                    bad_artifacts += 1
                                    run_presence = "corrupt"
                                    last_safe_action = "hold"
                                    issues.append({"code": exc.code, "product": product, "run_namespace": rdir.name, "message": exc.message[:512]})
                    except CodeSenseiError as exc:
                        run_presence = "corrupt"
                        last_safe_action = "hold"
                        issues.append({"code": exc.code, "product": product, "run_namespace": rdir.name, "message": exc.message[:512]})

            if manifest["freshness"]["mode"] in {"last_seen_export", "offline_archive"} and run_presence == "present":
                run_presence = "stale"

            run_events: list[dict[str, Any]] = []
            try:
                run_events = _read_jsonl_events(rdir / "events")
                for ev in run_events:
                    if ev["workspace_id"] != ws_id or ev["product"] != product or ev["run_namespace"] != rdir.name:
                        _refuse("corrupt_event_log", "Event identity does not match run manifest.", exit_code=3)
                    all_events.append(ev)
            except CodeSenseiError as exc:
                run_presence = "corrupt"
                last_safe_action = "hold"
                issues.append({"code": exc.code, "product": product, "run_namespace": rdir.name, "message": exc.message[:512]})

            if run_presence == "corrupt":
                prod_presence = "corrupt"
            elif run_presence == "stale" and prod_presence == "present":
                prod_presence = "stale"

            run_summaries.append({
                "run_namespace": rdir.name,
                "native_run_id": manifest["native_run_id"],
                "repository_id": manifest["repository_id"],
                "subject_ref": manifest["subject_ref"],
                "admitted_revision": manifest["admitted_revision"],
                "authority_mode": manifest["authority_mode"],
                "writer_eligibility": manifest["writer_eligibility"],
                "freshness_mode": manifest["freshness"]["mode"],
                "presence": run_presence,
                "last_stage_id": last_stage_id,
                "last_safe_action": last_safe_action,
                "event_count": len(run_events),
                "verified_artifact_count": verified_artifacts,
                "missing_or_corrupt_artifacts": bad_artifacts,
            })

        products_summary[product] = {
            "presence": prod_presence,
            "failed_gate": False,
            "run_count": len(run_summaries),
            "runs": run_summaries,
        }

    try:
        ordered = order_events_causally(all_events)
    except CodeSenseiError as exc:
        ordered = {"events": [], "causal_order_status": "empty", "unrelated_pairs": []}
        issues.append({"code": exc.code, "product": None, "run_namespace": None, "message": exc.message[:512]})

    derived = validate_derived_status({
        "schema": SCHEMA_DERIVED_STATUS,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "authoritative": False,
        "disposable": True,
        "dispatch_authority": False,
        "causal_order_status": ordered["causal_order_status"],
        "products": products_summary,
        "timeline": ordered["events"],
        "unrelated_pairs": ordered["unrelated_pairs"],
        "issues": issues,
    })

    if write_to_run_dir is not None:
        sdir = _ensure_private_dir(Path(write_to_run_dir) / "status")
        _atomic_write_private(sdir / DERIVED_STATUS_FILENAME, _canonical_json(derived))
        _atomic_write_private(sdir / TIMELINE_MARKDOWN_FILENAME, render_timeline_markdown(derived).encode("utf-8"))
    return derived


def backup_code_workspace_run(
    sensei_root: str | Path,
    *,
    run_namespace: str,
    destination: str | Path,
) -> dict[str, Any]:
    """Create a consistent quiescent native SQLite + workspace-exports backup."""
    from .maintenance import create_backup
    from .store import Store

    rdir = run_directory(sensei_root, PRODUCT, run_namespace)
    manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
    state_dir = _resolve_run_state_dir(rdir, manifest)
    dest = Path(destination).absolute()
    if dest.exists() or dest.is_symlink():
        _refuse("backup_exists", "Backup destination must be a new directory.", exit_code=4)
    _ensure_private_dir(dest)

    store_backup_dir = dest / "native-store-backup"
    with Store.maintenance(state_dir) as maint_store:
        receipt = create_backup(maint_store, store_backup_dir)
        store_uuid = maint_store.store_uuid

    # Verify zero live WAL/SHM/journal sidecars exist in the captured backup dir.
    sidecars = [
        p.name
        for p in store_backup_dir.rglob("*")
        if p.name.endswith(("-wal", "-shm", "-journal"))
    ]
    if sidecars:
        _refuse("backup_not_quiescent", f"Backup contains live SQLite sidecars: {sidecars}.", exit_code=3)

    exports_dir = _ensure_private_dir(dest / "exports")
    _atomic_write_private(
        exports_dir / RUN_MANIFEST_FILENAME,
        _read_regular_bytes_no_symlink(rdir / RUN_MANIFEST_FILENAME, code="unsafe_workspace_path"),
    )
    for sub in ("design", "stories", "tickets", "artifacts", "events"):
        src_sub = rdir / sub
        if src_sub.exists() or src_sub.is_symlink():
            _copy_private_tree_no_symlinks(src_sub, exports_dir / sub)
    ckpt_src = rdir / "checkpoints"
    ckpt_dst = _ensure_private_dir(exports_dir / "checkpoints")
    if ckpt_src.exists() or ckpt_src.is_symlink():
        _require_regular_non_symlink_path(ckpt_src, allow_missing=False, expect_dir=True)
        for entry in sorted(ckpt_src.iterdir(), key=lambda p: p.name):
            if entry.name.endswith(".checkpoint.json"):
                _atomic_write_private(
                    ckpt_dst / entry.name,
                    _read_regular_bytes_no_symlink(entry, code="unsafe_workspace_path"),
                )

    backup_meta = {
        "schema": "sensei.code.workspace-backup/1.0",
        "contract_version": CONTRACT_VERSION,
        "workspace_id": manifest["workspace_id"],
        "run_namespace": run_namespace,
        "native_run_id": manifest["native_run_id"],
        "repository_id": manifest["repository_id"],
        "subject_ref": manifest["subject_ref"],
        "store_uuid_sha256": _sha256_text(store_uuid),
        "native_backup_digest": receipt["digest"],
        "sidecars_present": sidecars,
        "created_at": _now(),
    }
    _atomic_write_private(dest / "backup-manifest.json", _canonical_json(backup_meta), immutable=True)
    return backup_meta


def import_readonly_code_replica(
    backup_dir: str | Path,
    target_sensei_root: str | Path,
    *,
    expected_backup_digest: str | None = None,
) -> dict[str, Any]:
    """Restore a quiescent backup strictly as a ``read_only_replica`` (``inspect_only``)."""
    from .maintenance import restore_backup, verify_backup

    bdir = Path(backup_dir).absolute()
    backup_meta = _load_json_no_symlink(bdir / "backup-manifest.json")
    native_digest = expected_backup_digest or backup_meta["native_backup_digest"]
    if expected_backup_digest is not None and expected_backup_digest != backup_meta["native_backup_digest"]:
        _refuse("backup_integrity", "Backup digest does not match expected_backup_digest.", exit_code=3)
    verify_backup(bdir / "native-store-backup", expected_digest=native_digest)

    exports_dir = bdir / "exports"
    _require_regular_non_symlink_path(exports_dir, allow_missing=False, expect_dir=True)
    orig_manifest = validate_run_manifest(_load_json_no_symlink(exports_dir / RUN_MANIFEST_FILENAME))

    root_doc = init_workspace_root(target_sensei_root, workspace_id=backup_meta["workspace_id"])
    run_ns = backup_meta["run_namespace"]
    rdir = run_directory(target_sensei_root, PRODUCT, run_ns)
    if rdir.exists() or rdir.is_symlink():
        _refuse("run_namespace_collision", f"Target replica run dir already exists: {rdir}.", exit_code=4)
    for sub in RUN_SUBDIRS:
        _ensure_private_dir(rdir / sub)
    _ensure_private_dir(rdir / "artifacts" / "sha256")

    restored_state = rdir / "checkpoints" / NATIVE_STATE_SUBDIR
    restore_backup(bdir / "native-store-backup", restored_state, expected_digest=native_digest)

    for sub in ("design", "stories", "tickets", "artifacts", "events"):
        src_sub = exports_dir / sub
        if src_sub.exists() or src_sub.is_symlink():
            _copy_private_tree_no_symlinks(src_sub, rdir / sub)

    now_ts = _now()
    replica_manifest = {
        **orig_manifest,
        "workspace_id": root_doc["workspace_id"],
        "authority_mode": "read_only_replica",
        "writer_eligibility": "inspect_only",
        "freshness": {"mode": "offline_archive", "observed_at": now_ts},
        "native_store": {
            **orig_manifest["native_store"],
            "locator": f"checkpoints/{NATIVE_STATE_SUBDIR}/state.sqlite3",
            "adopted_from": None,
        },
        "updated_at": now_ts,
    }
    validate_run_manifest(replica_manifest)
    _atomic_write_private(rdir / RUN_MANIFEST_FILENAME, _canonical_json(replica_manifest), immutable=True)

    # Re-project checkpoints downgraded to inspect_only / non-resumable.
    ckpt_src = exports_dir / "checkpoints"
    if ckpt_src.exists() and not ckpt_src.is_symlink():
        for entry in sorted(ckpt_src.iterdir(), key=lambda p: p.name):
            if not entry.name.endswith(".checkpoint.json"):
                continue
            ckpt = _load_json_no_symlink(entry)
            ckpt["authority_mode"] = "read_only_replica"
            ckpt["writer_eligibility"] = "inspect_only"
            ckpt["freshness"] = {"mode": "offline_archive", "observed_at": now_ts}
            if ckpt["next_safe_action"] == "resume":
                ckpt["next_safe_action"] = "inspect"
            validate_checkpoint(ckpt, run_dir=rdir, verify_bytes=True)
            _atomic_write_private(rdir / "checkpoints" / entry.name, _canonical_json(ckpt))

    status = rebuild_code_derived_status(target_sensei_root, write_to_run_dir=rdir)
    return {
        "run_namespace": run_ns,
        "run_dir": str(rdir),
        "state_dir": str(restored_state),
        "authority_mode": "read_only_replica",
        "writer_eligibility": "inspect_only",
        "native_backup_digest": native_digest,
        "manifest": replica_manifest,
        "derived_status": status,
    }


def require_writer_eligible(sensei_root: str | Path, *, run_namespace: str) -> dict[str, Any]:
    """Fail closed if a workspace run is read-only or held (cannot resume writes)."""
    rdir = run_directory(sensei_root, PRODUCT, run_namespace)
    manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
    if manifest["authority_mode"] == "read_only_replica":
        _refuse("readonly_copy_cannot_write", "Read-only replica is inspect-only and cannot resume a writer.", exit_code=3)
    backend = _check_storage_backend(manifest["storage_backend"], "run_manifest.storage_backend")
    if backend["kind"] == "unavailable" or not backend["authoritative_eligible"]:
        _refuse("unsupported_storage_backend", "Durable authoritative storage backend is unavailable; run is held.", exit_code=3)
    if manifest["writer_eligibility"] != "eligible_native_owner":
        _refuse("writer_not_eligible", f"Run writer_eligibility is {manifest['writer_eligibility']!r}; reconcile or inspect only.", exit_code=3)
    # RS-B0ECEB: Even if manifest.json was flipped to eligible_native_owner, fail closed while
    # a pending_manifest_restore reconciliation receipt has not been marked completed.
    state_dir = _resolve_run_state_dir(rdir, manifest)
    if (Path(state_dir) / "state.sqlite3").is_file():
        from .store import Store
        with Store(state_dir, _lookup_only=True) as ro_store:
            pending_op = _pending_reconcile_operation_key(ro_store, manifest["native_run_id"])
            if pending_op is not None:
                _refuse("reconcile_in_progress", "A reconciliation operation is still pending finalization for this run.", exit_code=4)
    return manifest


def reconcile_held_workspace_run(
    sensei_root: str | Path,
    *,
    run_namespace: str,
    operation_key: str,
    evidence: dict[str, Any],
    expected_revision: int | None = None,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    """Reconcile a held workspace run/operation when definitive evidence arrives.

    Strictly verifies ``run_id``, ``attempt_id``, ``operation_key``, ``subject_ref``,
    ``store_uuid_sha256``, ``lease_generation``, ``termination_confirmed=true``,
    and process/effect receipts WITHOUT redispatching any attempt, model call,
    commit, or publication. Never promotes a read-only replica or unavailable backend.
    """
    from .process import receipt_is_alive
    from .store import Store, key_check
    from .validation import digest
    from .workflow import TERMINAL, Workflow, verify_reconcile_evidence

    rdir = run_directory(sensei_root, PRODUCT, run_namespace)
    manifest_path = rdir / RUN_MANIFEST_FILENAME
    manifest = validate_run_manifest(_load_json_no_symlink(manifest_path))
    if manifest["authority_mode"] == "read_only_replica":
        _refuse("readonly_copy_cannot_write", "Read-only replica cannot be reconciled as a writer.", exit_code=3)
    backend = _check_storage_backend(manifest["storage_backend"], "run_manifest.storage_backend")
    if backend["kind"] == "unavailable" or not backend["authoritative_eligible"]:
        _refuse("unsupported_storage_backend", "Durable authoritative storage backend is unavailable; hold preserved.", exit_code=3)
    if manifest["writer_eligibility"] == "inspect_only":
        _refuse("writer_not_eligible", "inspect_only workspace run cannot be reconciled as a writer.", exit_code=3)

    key_check(operation_key)
    native_run_id = manifest["native_run_id"]
    state_dir = _resolve_run_state_dir(rdir, manifest)
    receipt_prefix = f"workspace-reconcile-held:{native_run_id}:"
    receipt_key = receipt_prefix + operation_key

    with Store(state_dir, _existing_only=True) as native_store:
        # RS-6FF65D: Verify store-private HMAC-SHA256 authentication on the evidence envelope FIRST.
        ev_body = verify_reconcile_evidence(native_store.root, evidence)
        ev_digest = digest(evidence)
        if ev_body["run_id"] != native_run_id:
            _refuse("reconcile_identity_mismatch", "Evidence run_id does not match workspace manifest native_run_id.", exit_code=4)
        actual_uuid_sha = _sha256_text(native_store.store_uuid)
        if actual_uuid_sha != manifest["native_store"]["identity_sha256"] or ev_body["store_uuid_sha256"] != actual_uuid_sha:
            _refuse("store_identity_mismatch", "Evidence store_uuid_sha256 does not match the owning store.", exit_code=4)

        def _finalize_manifest_and_export(base_result: dict[str, Any], *, do_export: bool) -> dict[str, Any]:
            # RS-9B23D6: Export FIRST while manifest.json remains held_requires_reconcile,
            # then rewrite manifest.json to eligible_native_owner, refresh export, then mark receipt completed.
            result = dict(base_result)
            if do_export:
                corr_id = correlation_id or f"CORR-{run_namespace}"
                export_result = export_code_run_to_workspace(
                    sensei_root,
                    run_namespace=run_namespace,
                    store=native_store,
                    correlation_id=corr_id,
                    rebuild_status=True,
                    _allow_held_manifest=True,
                    _finalize_operation_key=operation_key,
                )
                result["export"] = export_result
                native_store.set_setting(
                    receipt_key,
                    {
                        "evidence_digest": ev_digest,
                        "status": "pending_manifest_restore",
                        "manifest_restored": False,
                        "export_completed": True,
                        "result": result,
                    },
                )
            now_fin = _now()
            cur_manifest = validate_run_manifest(_load_json_no_symlink(manifest_path))
            already_restored = cur_manifest["writer_eligibility"] == "eligible_native_owner"
            if not already_restored:
                updated_manifest = dict(cur_manifest)
                updated_manifest["writer_eligibility"] = "eligible_native_owner"
                updated_manifest["freshness"] = {"mode": "fresh_readback", "observed_at": now_fin}
                updated_manifest["updated_at"] = now_fin
                validate_run_manifest(updated_manifest)
                _atomic_write_private(manifest_path, _canonical_json(updated_manifest), immutable=False)
            # RS-851735: Skip redundant final_export when export was already completed
            # and manifest.json was already flipped before a crash.
            if do_export or not already_restored:
                corr_id = correlation_id or f"CORR-{run_namespace}"
                final_export = export_code_run_to_workspace(
                    sensei_root,
                    run_namespace=run_namespace,
                    store=native_store,
                    correlation_id=corr_id,
                    rebuild_status=True,
                    _finalize_operation_key=operation_key,
                )
                result["export"] = final_export
            native_store.set_setting(
                receipt_key,
                {
                    "evidence_digest": ev_digest,
                    "status": "completed",
                    "manifest_restored": True,
                    "export_completed": True,
                    "result": result,
                },
            )
            return result

        # Inspect native core run existence BEFORE any manifest-only subject acceptance (RS-69C91E / RS-415D24).
        run_exists = False
        try:
            run_doc = native_store.run(native_run_id)
            run_exists = True
        except CodeSenseiError as exc:
            if exc.code != "run_not_found":
                raise
            run_doc = None

        staged_key = "staged-workflow-checkpoint:" + native_run_id
        journal_probe = None if run_exists else native_store.setting(staged_key)
        bound_rec = native_store.setting(f"workspace-bound-subject:{native_run_id}")
        bound_subject = bound_rec.get("subject_ref") if isinstance(bound_rec, dict) else None

        if run_exists and run_doc is not None:
            if manifest["subject_ref"] != run_doc["spec_digest"] or ev_body["subject_ref"] != run_doc["spec_digest"]:
                _refuse("subject_mismatch", "Evidence and workspace manifest subject_ref must match the core workflow run spec_digest.", exit_code=4)
        elif isinstance(journal_probe, dict):
            # RS-58E085: Collect ALL present subject bindings and require every present value
            # to be a valid 64-hex SHA-256 and strictly equal to each other, manifest, and evidence.
            present_subjects: list[str] = []
            for label, val in (
                ("journal.subject_ref", journal_probe.get("subject_ref")),
                ("journal.task_digest", journal_probe.get("task_digest")),
                ("workspace-bound-subject", bound_subject),
            ):
                if val is None:
                    continue
                if not isinstance(val, str) or not _HEX64.fullmatch(val):
                    _refuse("reconcile_unverifiable_subject", f"Staged workflow {label} is not a valid 64-hex digest.", exit_code=3)
                present_subjects.append(val)
            if not present_subjects:
                _refuse("reconcile_unverifiable_subject", "Staged workflow store has no authoritative subject binding.", exit_code=3)
            if len(set(present_subjects)) != 1:
                _refuse("subject_mismatch", "Staged workflow subject bindings disagree with each other.", exit_code=4)
            auth_subject = present_subjects[0]
            if manifest["subject_ref"] != auth_subject or ev_body["subject_ref"] != auth_subject:
                _refuse("subject_mismatch", "Evidence and workspace manifest subject_ref must match the native staged subject.", exit_code=4)
        else:
            # RS-415D24: Workspace-only hold requires a durable native store subject binding.
            if not isinstance(bound_subject, str) or not _HEX64.fullmatch(bound_subject):
                _refuse("reconcile_unverifiable_subject", "No authoritative native store subject exists for this workspace run.", exit_code=3)
            if manifest["subject_ref"] != bound_subject or ev_body["subject_ref"] != bound_subject:
                _refuse("subject_mismatch", "Evidence and workspace manifest subject_ref must match the native bound subject.", exit_code=4)

        # Refuse any DIFFERENT operation_key while a pending_manifest_restore receipt exists.
        if _pending_reconcile_operation_key(native_store, native_run_id, allow_operation_key=operation_key) is not None:
            _refuse("reconcile_in_progress", "Another reconciliation operation is pending finalization for this run.", exit_code=4)

        prior = native_store.setting(receipt_key)
        if isinstance(prior, dict):
            if prior.get("evidence_digest") != ev_digest:
                _refuse("operation_key_conflict", "Operation key was already used for different reconciliation evidence.", exit_code=4)
            cur_elig = validate_run_manifest(_load_json_no_symlink(manifest_path))["writer_eligibility"]
            if prior.get("status") == "completed" and cur_elig == "eligible_native_owner":
                return prior["result"]
            return _finalize_manifest_and_export(
                prior["result"],
                do_export=prior.get("export_completed") is not True,
            )

        outcome = ev_body["outcome"]
        ack_state = "acknowledged"
        eff_cert = "not_sent" if outcome == "not_sent" else "confirmed"
        next_action = "inspect"

        if run_exists and run_doc is not None:
            if expected_revision is None:
                _refuse("revision_required", "Core workflow reconciliation requires explicit expected_revision.", exit_code=2)
            if type(expected_revision) is not int or expected_revision < 0:
                _refuse("revision_required", "expected_revision must be a non-negative integer.", exit_code=2)

            # RS-25091B: Recover crash window where Workflow.reconcile committed (and/or manifest was
            # already restored) before workspace-reconcile-held receipt was persisted.
            wf_prior = native_store.operation("reconcile", native_run_id, operation_key, {"evidence_digest": ev_digest})
            if wf_prior is not None:
                if wf_prior["state"] == "blocked":
                    eff_cert = "confirmed"
                    next_action = "resume"
                elif outcome == "not_sent":
                    eff_cert = "not_sent"
                    next_action = "inspect"
                else:
                    eff_cert = "confirmed"
                    next_action = "inspect"
            elif run_doc["state"] in TERMINAL:
                if ev_body["lease_generation"] != run_doc["lease_generation"]:
                    _refuse("lease_conflict", "Evidence lease_generation does not match core workflow run.", exit_code=4)
                if run_doc.get("attempts"):
                    if ev_body["attempt_id"] != run_doc["attempts"][-1]["attempt_id"]:
                        _refuse("reconcile_identity_mismatch", "Evidence attempt_id does not match latest attempt.", exit_code=4)
                elif ev_body["attempt_id"] is not None:
                    _refuse("reconcile_identity_mismatch", "Evidence attempt_id must be null when no attempt exists.", exit_code=4)
                if ev_body.get("process_receipt") is not None and receipt_is_alive(ev_body["process_receipt"]):
                    _refuse("process_identity_unreconciled", "Evidence process_receipt indicates a live or ambiguous process.", exit_code=5)
                if manifest["writer_eligibility"] != "held_requires_reconcile":
                    _refuse("terminal_run", "Run is already terminal and workspace is not held; reconcile is idempotent only with its original operation_key.", exit_code=3)
                eff_cert = "not_sent" if outcome == "not_sent" else "confirmed"
                next_action = "inspect"
            else:
                settled = Workflow(native_store).reconcile(
                    native_run_id,
                    operation_key=operation_key,
                    expected_revision=expected_revision,
                    evidence=evidence,
                )
                if settled["state"] == "blocked":
                    eff_cert = "confirmed"
                    next_action = "resume"
                elif outcome == "not_sent":
                    eff_cert = "not_sent"
                    next_action = "inspect"
                else:
                    eff_cert = "confirmed"
                    next_action = "inspect"
        else:
            if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 0):
                _refuse("revision_required", "expected_revision must be a non-negative integer.", exit_code=2)
            # Branch 2: Staged workflow journal checkpoint.
            staged_key = "staged-workflow-checkpoint:" + native_run_id
            journal = native_store.setting(staged_key)
            if isinstance(journal, dict):
                expected_rev = journal.get("revision") if isinstance(journal.get("revision"), int) else manifest.get("admitted_revision")
                if expected_revision is not None and isinstance(expected_rev, int) and expected_revision != expected_rev:
                    _refuse("revision_conflict", "Inspect the current staged revision before reconciliation.", exit_code=4)
                if ev_body["lease_generation"] != 0:
                    _refuse("lease_conflict", "Staged workflow run has lease_generation 0.", exit_code=4)
                if outcome not in {"failed", "cancelled", "not_sent"}:
                    raise CodeSenseiError(
                        "reconcile_evidence_ambiguous",
                        "Held staged workflow reconciliation requires a terminal outcome (failed, cancelled, or not_sent).",
                        exit_code=5,
                        effect_outcome="uncertain",
                    )
                if ev_body.get("process_receipt") is not None and receipt_is_alive(ev_body["process_receipt"]):
                    raise CodeSenseiError(
                        "process_identity_unreconciled",
                        "Evidence process_receipt indicates a live or ambiguous process.",
                        exit_code=5,
                        effect_outcome="uncertain",
                    )
                # RS-D99F4D: Reject re-applying already-reconciled evidence under a different key or outcome.
                reconciled_ops = journal.get("reconciled_operation_keys") or {}
                if ev_digest in reconciled_ops:
                    prev_rec = reconciled_ops[ev_digest]
                    prev_op = prev_rec.get("operation_key") if isinstance(prev_rec, dict) else prev_rec
                    prev_out = prev_rec.get("outcome") if isinstance(prev_rec, dict) else None
                    if prev_op != operation_key or (prev_out is not None and prev_out != outcome):
                        _refuse("operation_key_conflict", "Reconciliation evidence was already applied with different key or outcome.", exit_code=4)
                stages = journal.get("stages") or {}
                held_keys = [
                    k for k, v in stages.items()
                    if isinstance(v, dict) and (
                        v.get("acknowledgment_state") in {"unknown", "dispatched_unacknowledged"}
                        or v.get("effect_certainty") == "unknown"
                        or v.get("next_safe_action") in {"hold", "reconcile"}
                    )
                ]
                if not held_keys and manifest["writer_eligibility"] != "held_requires_reconcile":
                    _refuse("reconcile_not_held", "Staged workflow run has no held stage to reconcile.", exit_code=3)
                allowed_ops: set[str] = set()
                if journal.get("operation_key"):
                    allowed_ops.add(str(journal["operation_key"]))
                for hk in held_keys:
                    entry = stages[hk]
                    if entry.get("native_operation_id"):
                        allowed_ops.add(str(entry["native_operation_id"]))
                if ev_body["operation_key"] not in allowed_ops:
                    _refuse("reconcile_identity_mismatch", "Evidence operation_key does not match the held staged workflow operation.", exit_code=4)
                if held_keys:
                    allowed_attempts = {
                        str(stages[hk].get("attempt_id") or stages[hk].get("native_operation_id"))
                        for hk in held_keys
                        if (stages[hk].get("attempt_id") or stages[hk].get("native_operation_id")) is not None
                    }
                    if allowed_attempts and ev_body["attempt_id"] not in allowed_attempts:
                        _refuse("reconcile_identity_mismatch", "Evidence attempt_id does not match the held staged workflow attempt.", exit_code=4)
                elif ev_body["attempt_id"] is not None:
                    ordered_entries = [v for v in stages.values() if isinstance(v, dict)]
                    latest_ids = {
                        str(e.get("attempt_id") or e.get("native_operation_id"))
                        for e in ordered_entries
                        if (e.get("attempt_id") or e.get("native_operation_id")) is not None
                    }
                    if ev_body["attempt_id"] not in latest_ids:
                        _refuse("reconcile_identity_mismatch", "Evidence attempt_id does not match any staged workflow operation.", exit_code=4)
                now_ts = _now()
                journal = dict(journal)
                if held_keys:
                    for hk in held_keys:
                        entry = dict(stages[hk])
                        entry.update({
                            "acknowledgment_state": "not_sent" if outcome == "not_sent" else "acknowledged",
                            "execution_state": "cancelled" if outcome in {"cancelled", "not_sent"} else "failed",
                            "effect_certainty": "not_sent" if outcome == "not_sent" else "confirmed",
                            "next_safe_action": "inspect",
                            "dispatched": outcome != "not_sent",
                            "reason": f"reconciled:{outcome}:{ev_digest[:16]}",
                            "reconciled_operation_key": operation_key,
                            "reconciled_evidence_digest": ev_digest,
                            "reconciled_at": now_ts,
                        })
                        stages[hk] = entry
                    journal["stages"] = stages
                else:
                    journal["workspace_reconciliation"] = {
                        "operation_key": operation_key,
                        "outcome": outcome,
                        "evidence_digest": ev_digest,
                        "termination_confirmed": True,
                        "reconciled_at": now_ts,
                    }
                reconciled_ops = dict(reconciled_ops)
                reconciled_ops[ev_digest] = {"operation_key": operation_key, "outcome": outcome}
                journal["reconciled_operation_keys"] = reconciled_ops
                journal["updated_at"] = now_ts
                ack_state = "not_sent" if outcome == "not_sent" else "acknowledged"
                eff_cert = "not_sent" if outcome == "not_sent" else "confirmed"
                next_action = "inspect"
                base_staged_result = {
                    "reconciled": True,
                    "redispatched": False,
                    "new_attempts": 0,
                    "run_namespace": run_namespace,
                    "run_id": native_run_id,
                    "operation_key": operation_key,
                    "evidence_digest": ev_digest,
                    "outcome": outcome,
                    "acknowledgment_state": ack_state,
                    "effect_certainty": eff_cert,
                    "next_safe_action": next_action,
                    "writer_eligibility": "eligible_native_owner",
                }
                # RS-B0ECEB: Persist pending_manifest_restore receipt BEFORE mutating the staged journal.
                native_store.set_setting(
                    receipt_key,
                    {
                        "evidence_digest": ev_digest,
                        "status": "pending_manifest_restore",
                        "manifest_restored": False,
                        "export_completed": False,
                        "result": base_staged_result,
                    },
                )
                native_store.set_setting(staged_key, journal)
                return _finalize_manifest_and_export(base_staged_result, do_export=True)
            else:
                # Branch 3: Workspace-level hold only (no native run row or staged journal).
                expected_rev = manifest.get("revision") if isinstance(manifest.get("revision"), int) else manifest.get("admitted_revision")
                if expected_revision is not None and isinstance(expected_rev, int) and expected_revision != expected_rev:
                    _refuse("revision_conflict", "Inspect the current workspace revision before reconciliation.", exit_code=4)
                if manifest["writer_eligibility"] != "held_requires_reconcile":
                    _refuse("reconcile_not_held", "Workspace run is not in a held state.", exit_code=3)
                if ev_body["lease_generation"] != 0:
                    _refuse("lease_conflict", "Workspace-only hold requires lease_generation 0.", exit_code=4)
                if ev_body["attempt_id"] is not None:
                    _refuse("reconcile_identity_mismatch", "Workspace-only hold requires attempt_id=null.", exit_code=4)
                if outcome not in {"failed", "cancelled", "not_sent"}:
                    raise CodeSenseiError(
                        "reconcile_evidence_ambiguous",
                        "Workspace-level hold reconciliation requires a terminal outcome (failed, cancelled, or not_sent).",
                        exit_code=5,
                        effect_outcome="uncertain",
                    )
                if ev_body.get("process_receipt") is not None and receipt_is_alive(ev_body["process_receipt"]):
                    raise CodeSenseiError(
                        "process_identity_unreconciled",
                        "Evidence process_receipt indicates a live or ambiguous process.",
                        exit_code=5,
                        effect_outcome="uncertain",
                    )
                ack_state = "not_sent" if outcome == "not_sent" else "acknowledged"
                eff_cert = "not_sent" if outcome == "not_sent" else "confirmed"
                next_action = "inspect"

        # RS-9B23D6: Step 1 — Persist pending_manifest_restore receipt BEFORE export & manifest flip.
        base_result = {
            "reconciled": True,
            "redispatched": False,
            "new_attempts": 0,
            "run_namespace": run_namespace,
            "run_id": native_run_id,
            "operation_key": operation_key,
            "evidence_digest": ev_digest,
            "outcome": outcome,
            "acknowledgment_state": ack_state,
            "effect_certainty": eff_cert,
            "next_safe_action": next_action,
            "writer_eligibility": "eligible_native_owner",
        }
        native_store.set_setting(
            receipt_key,
            {
                "evidence_digest": ev_digest,
                "status": "pending_manifest_restore",
                "manifest_restored": False,
                "export_completed": False,
                "result": base_result,
            },
        )
        return _finalize_manifest_and_export(base_result, do_export=True)


def attach_secondary_runner_writer(
    sensei_root: str | Path,
    *,
    run_namespace: str,
    storage_backend: dict[str, Any],
    expected_store_uuid_sha256: str,
    expected_subject_ref: str,
    writer_authorized: bool = False,
    writer_id: str | None = None,
    expected_fence_token: str | None = None,
) -> dict[str, Any]:
    """Gate cold secondary-runner writer recovery with explicit backend, identity, and fence checks.

    Never converts a ``read_only_replica``, Actions cache, shared network SQLite,
    unavailable durable backend, retired worktree, or changed subject into a writer.
    """
    from .store import Store

    rdir = run_directory(sensei_root, PRODUCT, run_namespace)
    manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
    manifest_backend = _check_storage_backend(manifest["storage_backend"], "run_manifest.storage_backend")
    backend = _check_storage_backend(storage_backend, "secondary_runner.storage_backend")

    if manifest["authority_mode"] == "read_only_replica":
        _refuse("readonly_copy_cannot_write", "A read_only_replica cannot be promoted to a secondary writer.", exit_code=3)
    if not writer_authorized:
        _refuse("writer_authority_missing", "Secondary runner writer recovery requires explicit writer authorization.", exit_code=3)
    if manifest_backend["kind"] == "unavailable" or not manifest_backend["authoritative_eligible"]:
        return {
            "eligible": False,
            "state": "held",
            "writer_eligibility": "held_requires_reconcile",
            "next_safe_action": "hold",
            "reason": "durable_backend_unavailable",
            "run_namespace": run_namespace,
        }
    if backend["kind"] == "unavailable" or not backend["authoritative_eligible"]:
        return {
            "eligible": False,
            "state": "held",
            "writer_eligibility": "held_requires_reconcile",
            "next_safe_action": "hold",
            "reason": "durable_backend_unavailable",
            "run_namespace": run_namespace,
        }
    if backend["kind"] == "hosted_durable_private" and manifest_backend["kind"] != "hosted_durable_private":
        _refuse(
            "unsupported_storage_backend",
            "Cannot upgrade a local_private_fs run manifest to hosted_durable_private on secondary attach.",
            exit_code=3,
        )
    if backend["kind"] == "hosted_durable_private" and not (backend["durable_across_job_loss"] and backend["single_writer_fenced"]):
        _refuse("unsupported_storage_backend", "Hosted secondary runner requires durable single-writer fenced backend.", exit_code=3)
    if manifest["subject_ref"] != expected_subject_ref:
        _refuse("subject_mismatch", "Secondary runner subject_ref does not match original run manifest.", exit_code=4)

    state_dir = _resolve_run_state_dir(rdir, manifest)
    # Open exclusively via existing_only (never auto-init) and verify store identity + durable fence.
    import contextlib as _contextlib
    import uuid as _uuid

    lock_fd = None
    try:
        if os.name == "posix":
            import fcntl
            lock_path = Path(state_dir) / "maintenance.lock"
            if lock_path.exists() or lock_path.is_symlink():
                _require_regular_non_symlink_path(lock_path, allow_missing=False, expect_dir=False)
                try:
                    lock_fd = os.open(lock_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
                    fcntl.flock(lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    return {
                        "eligible": False,
                        "state": "held",
                        "writer_eligibility": "held_requires_reconcile",
                        "next_safe_action": "hold",
                        "reason": "concurrent_writer_active",
                        "run_namespace": run_namespace,
                    }
                except OSError as exc:
                    raise CodeSenseiError("unsafe_workspace_path", f"Cannot safely lock maintenance.lock: {exc}", exit_code=3) from exc

        with Store(state_dir, _existing_only=True) as native_store:
            actual_uuid_sha = _sha256_text(native_store.store_uuid)
            if actual_uuid_sha != expected_store_uuid_sha256 or actual_uuid_sha != manifest["native_store"]["identity_sha256"]:
                _refuse("store_identity_mismatch", "Secondary runner store_uuid does not match original owner.", exit_code=4)
            # Check for retired core workflow lease if this run_id exists in runs table.
            retired = False
            lease_gen = None
            try:
                run_row = native_store.run(manifest["native_run_id"])
                retired = "code-sensei:workspace_retirement" in run_row.get("extensions", {})
                lease_gen = run_row.get("lease_generation")
            except CodeSenseiError:
                pass
            if retired:
                return {
                    "eligible": False,
                    "state": "inspect_only",
                    "writer_eligibility": "inspect_only",
                    "next_safe_action": "inspect",
                    "reason": "retired_worktree",
                    "lease_generation": lease_gen,
                    "run_namespace": run_namespace,
                }
            # Probe run dispatch guard non-blockingly and hold it while claiming durable fence.
            try:
                _uuid.UUID(manifest["native_run_id"])
                is_uuid = True
            except (ValueError, TypeError):
                is_uuid = False
            with _contextlib.ExitStack() as _stack:
                if is_uuid and os.name == "posix":
                    try:
                        _stack.enter_context(native_store.guard(manifest["native_run_id"], "dispatch"))
                    except CodeSenseiError as exc:
                        if exc.code == "operation_in_progress":
                            return {
                                "eligible": False,
                                "state": "held",
                                "writer_eligibility": "held_requires_reconcile",
                                "next_safe_action": "hold",
                                "reason": "concurrent_writer_active",
                                "run_namespace": run_namespace,
                            }
                        raise
                fence_key = f"secondary-writer-fence:{manifest['native_run_id']}"
                with native_store.transaction() as db:
                    row = db.execute("SELECT document FROM settings WHERE name=?", (fence_key,)).fetchone()
                    existing_fence = _parse_strict_json(row[0].encode("utf-8")) if row is not None else None
                    if (
                        isinstance(existing_fence, dict)
                        and existing_fence.get("active") is True
                        and expected_fence_token != existing_fence.get("fence_token")
                    ):
                        return {
                            "eligible": False,
                            "state": "held",
                            "writer_eligibility": "held_requires_reconcile",
                            "next_safe_action": "hold",
                            "reason": "concurrent_writer_active",
                            "run_namespace": run_namespace,
                        }
                    prev_gen = int(existing_fence.get("fence_generation", 0)) if isinstance(existing_fence, dict) else 0
                    new_gen = prev_gen + 1
                    new_token = str(_uuid.uuid4())
                    fence_doc = {
                        "active": True,
                        "fence_generation": new_gen,
                        "fence_token": new_token,
                        "writer_id": writer_id or "secondary-runner",
                        "subject_ref": expected_subject_ref,
                        "acquired_at": _now(),
                    }
                    db.execute(
                        "INSERT INTO settings VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
                        (fence_key, _canonical_json(fence_doc).decode("utf-8")),
                    )
            return {
                "eligible": True,
                "state": "writer_eligible",
                "writer_eligibility": "eligible_native_owner",
                "next_safe_action": "reconcile",
                "run_namespace": run_namespace,
                "state_dir": str(state_dir),
                "store_uuid_sha256": actual_uuid_sha,
                "lease_generation": lease_gen,
                "fence_token": new_token,
                "fence_generation": new_gen,
                "storage_backend": backend,
            }
    except sqlite3.Error as exc:
        raise CodeSenseiError("store_unavailable", f"Original private store unavailable for secondary runner: {exc}", exit_code=5) from exc
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


def release_secondary_runner_fence(
    sensei_root: str | Path,
    *,
    run_namespace: str,
    fence_token: str,
    expected_fence_generation: int | None = None,
) -> dict[str, Any]:
    """Release an active secondary-runner writer fence when the holder presents the matching token."""
    import contextlib as _contextlib
    import uuid as _uuid
    from .store import Store

    rdir = run_directory(sensei_root, PRODUCT, run_namespace)
    manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
    state_dir = _resolve_run_state_dir(rdir, manifest)
    fence_key = f"secondary-writer-fence:{manifest['native_run_id']}"
    with Store(state_dir, _existing_only=True) as native_store:
        try:
            _uuid.UUID(manifest["native_run_id"])
            is_uuid = True
        except (ValueError, TypeError):
            is_uuid = False
        with _contextlib.ExitStack() as _stack:
            if is_uuid and os.name == "posix":
                _stack.enter_context(native_store.guard(manifest["native_run_id"], "dispatch"))
            with native_store.transaction() as db:
                row = db.execute("SELECT document FROM settings WHERE name=?", (fence_key,)).fetchone()
                if row is None:
                    return {"released": False, "reason": "fence_not_found", "run_namespace": run_namespace}
                existing_fence = _parse_strict_json(row[0].encode("utf-8"))
                if not isinstance(existing_fence, dict) or existing_fence.get("fence_token") != fence_token:
                    _refuse("fence_token_mismatch", "Fence token does not match active secondary writer owner.", exit_code=4)
                if expected_fence_generation is not None and existing_fence.get("fence_generation") != expected_fence_generation:
                    _refuse("fence_token_mismatch", "Fence generation does not match active secondary writer owner.", exit_code=4)
                updated = {**existing_fence, "active": False, "released_at": _now()}
                db.execute(
                    "INSERT INTO settings VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
                    (fence_key, _canonical_json(updated).decode("utf-8")),
                )
                return {
                    "released": True,
                    "fence_generation": updated.get("fence_generation"),
                    "run_namespace": run_namespace,
                }


def inspect_code_workspace_run(sensei_root: str | Path, *, run_namespace: str) -> dict[str, Any]:
    """Read-only inspection of a Code workspace run and its verified checkpoints."""
    rdir = run_directory(sensei_root, PRODUCT, run_namespace)
    manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
    checkpoints: list[dict[str, Any]] = []
    ckpt_dir = rdir / "checkpoints"
    if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
        for entry in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
            if entry.name.endswith(".checkpoint.json"):
                checkpoints.append(validate_checkpoint(_load_json_no_symlink(entry), run_dir=rdir, verify_bytes=True))
    events = _read_jsonl_events(rdir / "events")
    ordered = order_events_causally(events)
    return {
        "run_namespace": run_namespace,
        "run_dir": str(rdir),
        "manifest": manifest,
        "checkpoints": checkpoints,
        "events_count": len(events),
        "causal_order_status": ordered["causal_order_status"],
        "claims_are_evidence": False,
        "delivery_authorized": False,
    }


def verify_manager_124_fixtures(fixtures_dir: str | Path, *, allow_unpinned: bool = False) -> dict[str, Any]:
    """Validate pinned Manager #124 golden fixtures against Code's standalone validator."""
    base = Path(fixtures_dir)
    manifest_path = base / "MANIFEST.json"
    raw_manifest = manifest_path.read_bytes()
    actual_sha = _sha256_bytes(raw_manifest)
    matches_pin = actual_sha == MANAGER_124_FIXTURE_MANIFEST_SHA256
    if not matches_pin and not allow_unpinned:
        _refuse(
            "fixture_integrity",
            f"Fixture manifest SHA-256 {actual_sha} does not match pinned {MANAGER_124_FIXTURE_MANIFEST_SHA256}.",
            exit_code=3,
        )
    manifest = _parse_strict_json(raw_manifest)
    if manifest.get("contract_version") != CONTRACT_VERSION or manifest.get("layout_version") != WORKSPACE_LAYOUT_VERSION:
        _refuse("unsupported_schema_version", "Fixture manifest version mismatch.", exit_code=3)

    checked = 0
    invalid_verified = 0
    for entry in manifest["entries"]:
        rel = entry["path"]
        if entry.get("root_relative"):
            # Schema/doc files verified via vendored copies when present.
            if rel.startswith("schemas/workspace-v1/"):
                fname = Path(rel).name
                vendored = resources.files("code_sensei.resources").joinpath("schemas", "workspace-v1", fname).read_bytes()
                if _sha256_bytes(vendored) != entry["sha256"]:
                    _refuse("schema_pin_mismatch", f"Vendored schema {fname} diverges from #124 manifest.", exit_code=3)
            checked += 1
            continue
        target = base / rel
        raw = target.read_bytes()
        if len(raw) != entry["bytes"] or _sha256_bytes(raw) != entry["sha256"]:
            _refuse("fixture_integrity", f"Fixture file hash/size mismatch: {rel}.", exit_code=3)
        kind = entry["kind"]
        expected = entry["expected"]
        if kind in {"blob", "document"}:
            checked += 1
            continue
        if expected == "valid":
            if kind == "workspace_root":
                validate_workspace_root_manifest(_parse_strict_json(raw))
            elif kind == "run_manifest":
                validate_run_manifest(_parse_strict_json(raw))
            elif kind == "artifact_ref":
                items = _parse_strict_json(raw)
                for item in (items if isinstance(items, list) else [items]):
                    validate_artifact_ref(item, run_dir=base, verify_bytes=True)
            elif kind == "checkpoint":
                items = _parse_strict_json(raw)
                for item in (items if isinstance(items, list) else [items]):
                    validate_checkpoint(item, run_dir=base, verify_bytes=True)
            elif kind == "events_jsonl":
                evs = [_parse_strict_json(line.encode("utf-8")) for line in raw.decode("utf-8").splitlines() if line.strip()]
                order_events_causally(evs)
            elif kind == "capability_matrix":
                items = _parse_strict_json(raw)
                for item in (items if isinstance(items, list) else [items]):
                    validate_capability_matrix(item)
            elif kind == "snapshot":
                validate_snapshot_record(_parse_strict_json(raw), run_dir=base, verify_bytes=True)
            elif kind == "derived_status":
                validate_derived_status(_parse_strict_json(raw))
            elif kind == "run_namespaces":
                for case in _parse_strict_json(raw):
                    got = derive_run_namespace(case["native_run_id"], case["repository_id"])
                    if got != case["expected_namespace"]:
                        _refuse("run_namespace_collision", f"Namespace mismatch: {got} != {case['expected_namespace']}.", exit_code=3)
            elif kind == "root_resolution_cases":
                for case in _parse_strict_json(raw):
                    if case["expected"] == "valid":
                        res = resolve_sensei_root(
                            cli_sensei_dir=case.get("cli_sensei_dir"),
                            env=case.get("env", {}),
                            config_path=case.get("config_path"),
                            config_data=case.get("config_data"),
                            explicit_roots=case.get("explicit_roots"),
                            check_filesystem=False,
                        )
                        if res["configured"] != case["expect_configured"] or res["source"] != case["expect_source"] or res["root"] != case["expect_root"]:
                            _refuse("invalid_workspace_root", f"Root resolution case {case['name']} mismatch: {res}.", exit_code=3)
                    else:
                        try:
                            resolve_sensei_root(
                                cli_sensei_dir=case.get("cli_sensei_dir"),
                                env=case.get("env", {}),
                                config_path=case.get("config_path"),
                                config_data=case.get("config_data"),
                                explicit_roots=case.get("explicit_roots"),
                                check_filesystem=False,
                            )
                            _refuse("fixture_failure", f"Expected refusal for invalid root case {case['name']}.", exit_code=3)
                        except CodeSenseiError as exc:
                            if exc.code != case["expected_error_code"]:
                                _refuse("fixture_failure", f"Case {case['name']}: got {exc.code}, expected {case['expected_error_code']}.", exit_code=3)
                            invalid_verified += 1
        else:
            expected_code = entry["expected_error_code"]
            run_base = (base / entry["run_dir"]) if "run_dir" in entry else base
            try:
                if kind == "workspace_root":
                    validate_workspace_root_manifest(_parse_strict_json(raw))
                elif kind == "run_manifest":
                    validate_run_manifest(_parse_strict_json(raw))
                elif kind == "artifact_ref":
                    validate_artifact_ref(_parse_strict_json(raw), run_dir=run_base, verify_bytes=True)
                elif kind == "checkpoint":
                    validate_checkpoint(_parse_strict_json(raw), run_dir=run_base, verify_bytes=True)
                elif kind == "events_jsonl":
                    raw_text = raw.decode("utf-8")
                    lines = [ln for ln in raw_text.splitlines() if ln.strip()]
                    if len(lines) == 1 and lines[0].lstrip().startswith("["):
                        parsed_list = _parse_strict_json(raw, code="corrupt_event_log")
                        order_events_causally(parsed_list if isinstance(parsed_list, list) else [parsed_list])
                    else:
                        evs = [_parse_strict_json(ln.encode("utf-8"), code="corrupt_event_log") for ln in lines]
                        order_events_causally(evs)
                elif kind == "derived_status":
                    validate_derived_status(_parse_strict_json(raw))
                elif kind == "run_namespaces":
                    for bad in _parse_strict_json(raw):
                        validate_run_namespace(bad)
                _refuse("fixture_failure", f"Expected {expected_code} for invalid fixture {rel}.", exit_code=3)
            except CodeSenseiError as exc:
                if exc.code != expected_code:
                    _refuse("fixture_failure", f"Invalid fixture {rel}: got {exc.code}, expected {expected_code}.", exit_code=3)
                invalid_verified += 1
        checked += 1

    return {
        "verified": matches_pin or allow_unpinned,
        "manifest_sha256": actual_sha,
        "matches_pinned_sha256": matches_pin,
        "entries_checked": checked,
        "invalid_controls_verified": invalid_verified,
    }
