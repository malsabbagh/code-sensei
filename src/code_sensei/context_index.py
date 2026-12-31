"""Local context inspection and optional derived-index delegation."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import os
from pathlib import Path
import time
from typing import Protocol

from .artifact_io import read_regular
from .core_snapshot import _checked_grant, _EXTRACTOR, _ID, _matches, _root, verify_snapshot
from .errors import CodeSenseiError
from .paths import default_state_dir
from .validation import MAX_DOCUMENT_BYTES, loads
from .workspace import isolated_git

LOOKUP = "context.index.lookup.v1"
BUILD = "context.index.build.v1"
_MAINTENANCE = {"build": "index", "refresh": "refresh", "prune": "prune"}


@dataclass(frozen=True)
class IndexArtifact:
    """Snapshot bytes and optional non-authoritative age metadata."""

    raw: bytes = field(repr=False)
    observed_mtime_ns: int | None = None


@dataclass(frozen=True)
class IndexCache:
    """Explicit owner-private cache location in a single trust domain."""

    parent: str | Path
    trust_domain: str


@dataclass(frozen=True, repr=False)
class IndexQuery:
    grant: dict
    roots: dict[str, Path]
    cache: IndexCache | None
    no_cache: bool


class ContextIndexClient(Protocol):
    """Trusted local adapter, with read-only lookup and an explicit build."""

    capabilities: frozenset[str]

    def lookup(self, query: IndexQuery) -> IndexArtifact | None: ...

    def build(self, query: IndexQuery) -> IndexArtifact | None: ...


def _error(code: str, message: str, *, command: str | None = None,
           effect_outcome: str = "not_sent") -> CodeSenseiError:
    next_actions = [{"action": "use_core_maintenance", "command": command}] if command else None
    return CodeSenseiError("context_index_" + code, message, exit_code=3,
                           effect_outcome=effect_outcome, recovery=next_actions)


def _physical_directory(value: str | Path, *, private: bool = False) -> Path:
    try:
        path = Path(value)
        if not path.is_absolute() or ".." in path.parts or path.resolve(strict=True) != path or not path.is_dir():
            raise ValueError
        info = path.stat()
        if private and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise ValueError
    except (OSError, TypeError, ValueError, RuntimeError):
        raise _error("unsafe_root", "Select an existing physical directory with the required ownership and permissions.") from None
    return path


def _checked_cache(cache: IndexCache, roots: dict, *, protected_roots: tuple) -> IndexCache:
    if not isinstance(cache, IndexCache):
        raise _error("invalid_grant", "Supply explicit index cache options.")
    parent = _physical_directory(cache.parent, private=True)
    if not _matches(_ID, cache.trust_domain):
        raise _error("invalid_grant", "The index trust domain must be an explicit bounded identifier.")
    try:
        protected = [Path(path).expanduser().resolve()
                     for path in (*roots.values(), default_state_dir(), *protected_roots)]
    except (OSError, TypeError, ValueError, RuntimeError):
        raise _error("unsafe_root", "The protected evidence location is unsafe.") from None
    if any(parent.is_relative_to(path) or path.is_relative_to(parent) for path in protected):
        raise _error("unsafe_root", "The cache parent overlaps source, native state, or protected evidence.")
    markers = (".git", "workspace.v1.json", "state.sqlite3", "manifest.json")
    if any(os.path.lexists(path / marker) for path in (parent, *parent.parents) for marker in markers):
        raise _error("unsafe_root", "The cache parent must be separate from source, native state, and workspace runs.")
    return IndexCache(parent, cache.trust_domain)


def _validated_query(grant: dict, roots: dict, *, cache: IndexCache | None,
                     no_cache: bool, protected_roots: tuple) -> IndexQuery:
    pins, _ = _checked_grant(grant, roots)
    if grant["extractor"] != _EXTRACTOR:
        raise _error("incompatible", "The grant pins an unsupported extractor.")
    physical = {repo: _physical_directory(root) for repo, root in roots.items()}
    if not no_cache and cache is not None:
        cache = _checked_cache(cache, physical, protected_roots=protected_roots)
    with isolated_git():
        for repo, root in physical.items():
            _root(root, pins[repo])
    return IndexQuery(deepcopy(grant), physical, None if no_cache else cache, no_cache)


def _capability(client: ContextIndexClient | None, capability: str, *, command: str) -> None:
    if client is None:
        raise _error("unavailable", "Select a verified snapshot or configure a compatible local index client.", command=command)
    features = getattr(client, "capabilities", None)
    if not isinstance(features, frozenset) or capability not in features:
        raise _error("incompatible", "The configured index client lacks the requested capability.", command=command)


def _summary(grant: dict) -> dict:
    return {"digest": grant["scope_digest"], "repositories": len(grant["repositories"]),
            "paths": sum(len(paths) for paths in grant["paths"].values())}


def _artifact_status(
    artifact: IndexArtifact, *, grant: dict, roots: dict, mode: str,
    effect_outcome: str = "not_sent",
) -> dict:
    if not isinstance(artifact, IndexArtifact):
        raise _error("invalid", "The index client returned an invalid artifact.",
                     effect_outcome=effect_outcome)
    try:
        report = verify_snapshot(artifact.raw, grant=grant, roots=roots)
    except CodeSenseiError as exc:
        if effect_outcome == "unknown" and exc.effect_outcome == "not_sent":
            raise CodeSenseiError(
                exc.code, exc.message, exit_code=exc.exit_code,
                retryable=exc.retryable, effect_outcome="unknown", recovery=exc.recovery,
            ) from None
        raise
    if report["status"] not in {"verified", "incomplete"}:
        raise _error(report["status"], "The snapshot could not be admitted by the local reader.",
                     effect_outcome=effect_outcome)
    stamp = artifact.observed_mtime_ns
    age = max(0, (time.time_ns() - stamp) // 1_000_000_000) if type(stamp) is int and stamp >= 0 else None
    return {**report, "mode": mode, "snapshot_digest": grant["snapshot_digest"],
            "scope": _summary(grant), "coverage": "complete" if report["status"] == "verified" else "incomplete",
            "age_seconds": age, "age_basis": "observed_mtime" if age is not None else None}


def _invoke(client: ContextIndexClient | None, operation: str, query: IndexQuery) -> IndexArtifact | None:
    started = False
    try:
        method = getattr(client, operation, None)
        if callable(method):
            copied = deepcopy(query)
            started = True
            return method(copied)
    except CodeSenseiError as exc:
        outcome = exc.effect_outcome if exc.effect_outcome in {"not_sent", "unknown", "confirmed"} else "unknown"
        raise _error("unavailable", f"The local index {operation} could not complete.",
                     effect_outcome=outcome) from None
    except (AttributeError, OSError, TypeError, ValueError):
        outcome = "unknown" if started and operation == "build" else "not_sent"
        raise _error("unavailable", f"The local index {operation} could not complete.",
                     effect_outcome=outcome) from None
    raise _error("unavailable", f"The local index {operation} could not complete.") from None


def _lookup(client: ContextIndexClient | None, query: IndexQuery) -> IndexArtifact | None:
    artifact = _invoke(client, "lookup", query)
    if artifact is not None and not isinstance(artifact, IndexArtifact):
        raise _error("invalid", "The index client returned an invalid artifact.")
    return artifact


def lookup_context_index_artifact(
    *, grant: dict, roots: dict, client: ContextIndexClient, cache: IndexCache,
) -> IndexArtifact | None:
    """Look up an explicit cache. The consumer must still verify returned bytes."""
    _capability(client, LOOKUP, command="sensei-core knowledge inspect")
    if cache is None:
        raise _error("unsafe_root", "Index lookup requires a separate private cache parent.")
    query = _validated_query(grant, roots, cache=cache, no_cache=False, protected_roots=())
    return _lookup(client, query)


def context_index_status(
    *, artifact: IndexArtifact | None = None, grant: dict | None = None, roots: dict | None = None,
    client: ContextIndexClient | None = None, cache: IndexCache | None = None, no_cache: bool = False,
    protected_roots: tuple = (),
) -> dict:
    """Observe the supplied snapshot or an explicitly selected, read-only client."""
    if artifact is None and client is None and cache is None and grant is None and roots is None:
        return {"status": "standalone", "mode": "no_cache" if no_cache else "full"}
    if artifact is not None and (client is not None or cache is not None):
        raise _error("invalid", "Select either a local artifact or an index client.")
    if client is not None and no_cache:
        raise _error("invalid", "No-cache status accepts a supplied snapshot or standalone mode.")
    if artifact is None:
        _capability(client, LOOKUP, command="sensei-core knowledge inspect")
        if cache is None:
            raise _error("unsafe_root", "Index lookup requires a separate private cache parent.")
    q = _validated_query(grant, roots, cache=cache, no_cache=no_cache, protected_roots=protected_roots)
    if artifact is not None:
        return _artifact_status(artifact, grant=q.grant, roots=q.roots, mode="artifact")
    found = _lookup(client, q)
    if found is None:
        return {"status": "miss", "mode": "client", "scope": _summary(q.grant)}
    return _artifact_status(found, grant=q.grant, roots=q.roots, mode="client")


def context_index_maintenance(
    action: str, *, dry_run: bool = False, grant: dict | None = None, roots: dict | None = None,
    client: ContextIndexClient | None = None, cache: IndexCache | None = None, no_cache: bool = False,
    protected_roots: tuple = (),
) -> dict:
    """Preview maintenance or send one explicitly requested build to a local adapter."""
    if action not in _MAINTENANCE:
        raise _error("unsupported", "This index maintenance action is unsupported.")
    command = "sensei-core knowledge " + _MAINTENANCE[action]
    if not dry_run and action != "build":
        raise _error("unsupported", "Run this operation against the separate Core index.", command=command)
    if action == "prune":
        if no_cache:
            raise _error("invalid", "Prune applies only to a configured derived cache.", command=command)
        if cache is not None:
            if roots is not None and not isinstance(roots, dict):
                raise _error("invalid_grant", "Supply an explicit repository root map.")
            _checked_cache(cache, roots or {}, protected_roots=protected_roots)
        return {"status": "dry_run", "action": action, "scope": "derived_cache",
                "effects": ["remove_eligible_index_entries"], "core_command": command}
    if not dry_run:
        _capability(client, BUILD, command=command)
    if cache is None and not no_cache:
        raise _error("unsafe_root", "Build and refresh require a private cache parent or no-cache mode.", command=command)
    q = _validated_query(grant, roots, cache=cache, no_cache=no_cache, protected_roots=protected_roots)
    if dry_run:
        return {"status": "dry_run", "action": action, "scope": _summary(q.grant), "core_command": command,
                "effects": ["build_in_memory"] if no_cache else ["update_derived_index"]}
    built = _invoke(client, "build", q)
    if built is None:
        return {"status": "built", "mode": "no_cache" if no_cache else "client", "scope": _summary(q.grant)}
    return _artifact_status(
        built, grant=q.grant, roots=q.roots, mode="no_cache" if no_cache else "client",
        effect_outcome="unknown",
    )


def read_index_input(path: str | Path) -> IndexArtifact:
    """Read one operator-owned private CLI input with stable age metadata."""
    try:
        path = Path(path).absolute()
        state = path.lstat()
        raw = read_regular(path.parent, path.name, max_bytes=MAX_DOCUMENT_BYTES, private=True)
        current = path.lstat()
        if (state.st_dev, state.st_ino, state.st_mtime_ns, state.st_ctime_ns) != (
            current.st_dev, current.st_ino, current.st_mtime_ns, current.st_ctime_ns,
        ):
            raise ValueError
    except (OSError, TypeError, ValueError, CodeSenseiError):
        raise _error("unsafe_input", "Select a bounded, operator-owned private artifact file.") from None
    return IndexArtifact(raw, state.st_mtime_ns)


def cli_index(args, *, protected_roots: tuple) -> dict:
    grant = loads(read_index_input(args.grant).raw) if args.grant is not None else None
    roots = loads(read_index_input(args.roots).raw) if args.roots is not None else None
    if (args.cache_parent is None) != (args.trust_domain is None):
        raise _error("invalid_grant", "Supply the private cache parent and trust domain together.")
    cache = IndexCache(args.cache_parent, args.trust_domain) if args.cache_parent is not None else None
    options = {"grant": grant, "roots": roots, "cache": cache, "no_cache": args.no_cache,
               "protected_roots": protected_roots}
    if args.index_action == "status":
        artifact = read_index_input(args.snapshot) if args.snapshot is not None else None
        return context_index_status(artifact=artifact, **options)
    return context_index_maintenance(args.index_action, dry_run=args.dry_run, **options)
