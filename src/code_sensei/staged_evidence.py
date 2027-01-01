"""Pinned input inventory and lossless pages for a single staged CLI launch."""
from __future__ import annotations

import hashlib
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import CodeSenseiError
from .llm_routing import SelectedRoute
from .staged_api import API_ROUTES
from .validation import MAX_DOCUMENT_BYTES, MAX_STAGE_WIRE_BYTES, canonical_bytes, digest, stage_wire_bytes, stage_wire_size
from .workspace import _git, git

# A page is a local presentation unit. It is neither a model context window
# nor permission for another invocation. A larger source budget is opt-in.
DEFAULT_SOURCE_BYTES = 256 * 1024
# Hard peak-memory ceiling on retained raw source before prompt preflight.
MAX_RETAINED_SOURCE_BYTES = 64 * MAX_DOCUMENT_BYTES
DEFAULT_STAGE_TIMEOUT = 300
DEFAULT_CLAUDE_TURNS = 3
COMPACT_SOURCE_COVERAGE = "projection-inherits-source/1"


def stage_budget(selected: SelectedRoute, *, launches: int) -> dict[str, dict[str, Any]]:
    """Describe controller limits separately from the provider's token context."""
    controls = dict(selected.operational)
    if "max_output_tokens" in controls:
        if selected.provider not in API_ROUTES:
            raise CodeSenseiError("llm_route_incompatible",
                                  "The selected staged CLI cannot enforce max_output_tokens.")
        minimum = 16 if selected.provider == "openai" else 1
        if not minimum <= controls["max_output_tokens"][0] <= 2**31 - 1:
            raise CodeSenseiError("llm_route_incompatible",
                                  "max_output_tokens is outside the selected staged API's wire range.")
    defaults = {"timeout_seconds": DEFAULT_STAGE_TIMEOUT, "max_source_bytes": DEFAULT_SOURCE_BYTES,
                "max_input_bytes": MAX_DOCUMENT_BYTES, "max_calls": launches, "max_retries": 0,
                "max_output_tokens": None}
    if selected.provider == "claude-code":
        defaults["max_turns"] = DEFAULT_CLAUDE_TURNS
        if "max_turns" in (selected.provider_options or {}):
            turns = selected.provider_options["max_turns"]
            if type(turns) is not int or not 1 <= turns <= 64:
                raise CodeSenseiError("llm_route_incompatible", "Claude max_turns must be an integer in 1..64.")
            controls["max_turns"] = (turns, selected.provider_options_source or "native.stage")
    budget = {}
    for name, default in defaults.items():
        requested, source = controls.get(name, (None, "default"))
        effective = default if requested is None else requested
        if name in ("max_calls", "max_retries"):
            # A ceiling never grants extra launches or retries.
            effective = min(effective, default)
        if name == "max_source_bytes":
            effective = min(effective, MAX_RETAINED_SOURCE_BYTES)
        if name == "max_input_bytes" and effective > MAX_STAGE_WIRE_BYTES:
            raise CodeSenseiError("stage_input_capacity",
                                  f"{name} exceeds the {MAX_STAGE_WIRE_BYTES}-byte stage wire limit.")
        if name == "timeout_seconds" and effective > threading.TIMEOUT_MAX:
            raise CodeSenseiError("stage_projection_invalid", "timeout_seconds exceeds the platform timer range.")
        budget[name] = {"requested": requested, "effective": effective, "default": default, "source": source}
    return budget


def wire_digest(value: Any) -> str:
    return _sha(stage_wire_bytes(value))


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def capacity_error(field: str, needed: int, allowed: int, *, files: int | None = None,
                   stage: str | None = None, lower_bound: bool = False) -> CodeSenseiError:
    count = f" across {files} selected files" if files is not None else ""
    subject = f"Stage {stage}" if stage else "Complete staged evidence"
    qualifier = "at least " if lower_bound else ""
    return CodeSenseiError(
        "stage_input_capacity",
        f"{subject} requires {qualifier}{needed} bytes{count}. "
        f"{field} allows {allowed} bytes. No partial request was sent.",
        recovery=[{"action": "review_input_capacity", "field": field, "required_bytes": needed,
                   "allowed_bytes": allowed, "complete": False,
                   **({"stage": stage} if stage else {}),
                   **({"lower_bound": lower_bound} if stage or lower_bound else {})}],
    )


@dataclass(frozen=True)
class StageInputBudget:
    """Standalone projections use the wire limit. Launches include the native framing."""

    max_input_bytes: int | None = None
    framing_bytes: int = 0
    lower_bound: bool = False
    compact_coverage: bool = False

    def require(self, stage: str, envelope: dict[str, Any]) -> None:
        wire_size = stage_wire_size(envelope)
        if self.max_input_bytes is not None:
            size = wire_size + self.framing_bytes
            if size > self.max_input_bytes:
                raise capacity_error("max_input_bytes", size, self.max_input_bytes,
                                     stage=stage, lower_bound=self.lower_bound)
        if wire_size > MAX_STAGE_WIRE_BYTES:
            raise capacity_error("stage_wire_bytes", wire_size, MAX_STAGE_WIRE_BYTES,
                                 stage=stage, lower_bound=self.lower_bound)


def _read_source_blob(repo_path: Path, path: str, oid: str, size: int, *, verify_oid: bool = False) -> dict[str, str]:
    raw = git(repo_path, "cat-file", "blob", oid, binary=True, failure_code="git_source_mismatch")
    if len(raw) != size:
        raise CodeSenseiError("git_source_mismatch", "A pinned source blob differs from its listed size.")
    if verify_oid:
        header = f"blob {size}\0".encode("ascii")
        algorithm = "sha1" if len(oid) == 40 else "sha256"
        object_hash = hashlib.new(algorithm, header)
        object_hash.update(raw)
        if object_hash.hexdigest() != oid:
            raise CodeSenseiError("git_source_mismatch", "A pinned blob differs from its Git identity.")
    if b"\0" in raw:
        raise CodeSenseiError("stage_source_unsupported", "Selected source contains binary data.")
    try:
        content = raw.decode("utf-8")
    except UnicodeError as exc:
        raise CodeSenseiError("stage_source_unsupported", "Selected source is not UTF-8 text.") from exc
    return {"path": path, "content": content, "sha256": _sha(raw)}


_TREE_RECORD_BYTES = 4096 + 128
_TREE_STREAM_BYTES = 32 * 1024 * 1024


def _tree_record(record: bytes) -> tuple[str, list[bytes]]:
    try:
        header, name = record.split(b"\t", 1)
        fields = header.split()
        if len(fields) != 3 or not name or len(record) > _TREE_RECORD_BYTES:
            raise ValueError
        return name.decode("utf-8"), fields
    except (ValueError, UnicodeError):
        raise CodeSenseiError("stage_source_unsupported", "Cannot represent the pinned source inventory.") from None


def _tree_rows(repo_path: Path, tree: str, paths: set[str]) -> Iterator[tuple[str, list[bytes]]]:
    # Bound argv even for the longest allowed product paths. Literal pathspecs
    # keep special filenames from turning a narrow selection into a query.
    ordered = sorted(paths)
    for start in range(0, len(ordered), 24):
        specs = [":(literal)" + path for path in ordered[start:start + 24]]
        raw = git(repo_path, "ls-tree", "-z", "-t", tree, "--", *specs, binary=True, failure_code="git_source_mismatch")
        for row in raw.split(b"\0"):
            if row:
                yield _tree_record(row)


def pinned_context_objects(repo_path: Path, tree: str, paths: set[str]) -> dict[str, tuple[bytes, ...]]:
    """Observe mode, type and object ID at literal paths without reading source."""
    return {name: tuple(fields) for name, fields in _tree_rows(repo_path, tree, paths) if name in paths}


def pinned_context_entries(
    repo_path: Path, tree: str, *, paths: set[str], required_dirs: set[str],
    approved_paths: set[str] | None = None, max_entries: int = 4096,
) -> dict[str, bytes]:
    """Read exact metadata and stream scoped directories under fixed bounds."""
    entries = {name: header[1] for name, header in _tree_rows(repo_path, tree, paths) if name in paths}
    roots = []
    for scope in sorted(required_dirs):
        if not roots or not scope.startswith(roots[-1]):
            roots.append(scope)

    observed = set()
    received = 0

    def consume(_writer, reader):
        nonlocal received
        pending = b""
        while chunk := reader.read(16 * 1024):
            received += len(chunk)
            if received > _TREE_STREAM_BYTES:
                raise capacity_error("source_tree_bytes", received, _TREE_STREAM_BYTES, lower_bound=True)
            block = pending + chunk
            start = 0
            while (end := block.find(b"\0", start)) != -1:
                name, (_, kind, _) = _tree_record(block[start:end])
                start = end + 1
                if kind == b"tree" or not any(name.startswith(scope) for scope in roots):
                    continue
                if approved_paths is not None and name not in approved_paths:
                    raise CodeSenseiError("stage_required_source_missing",
                                          "A required source is outside the approved selection.")
                observed.add(name)
                if len(observed) > max_entries:
                    raise CodeSenseiError(
                        "stage_input_capacity", "The required directory exceeds the evidence item limit.",
                        recovery=[{"action": "review_evidence_budget", "allowed_items": max_entries,
                                   "required_items": len(observed)}],
                    )
                entries[name] = kind
            pending = block[start:]
            if len(pending) > _TREE_RECORD_BYTES:
                raise CodeSenseiError("stage_source_unsupported", "Cannot represent the pinned source inventory.")
        if pending:
            raise CodeSenseiError("stage_source_unsupported", "Cannot represent the pinned source inventory.")

    for start in range(0, len(roots), 24):
        specs = [":(literal)" + scope.removesuffix("/") for scope in roots[start:start + 24]]
        _git(repo_path, "ls-tree", "-r", "-z", tree, "--", *specs,
             stream_reader=consume, failure_code="git_source_mismatch")
    return entries


def read_exact_pinned_sources(
    repo_path: Path, tree: str, paths: set[str], *, max_source_bytes: int,
    expected_blobs: dict[str, str],
) -> list[dict[str, str]]:
    """Corroborate literal pins and size the entire set before loading source."""
    blobs: dict[str, str] = {}
    for path, fields in _tree_rows(repo_path, tree, paths):
        if path not in paths:
            continue
        mode, kind, oid = fields
        if mode not in (b"100644", b"100755") or kind != b"blob":
            raise CodeSenseiError("stage_source_unsupported", "Selected source must be regular Git text files.")
        blob = oid.decode("ascii")
        if path in expected_blobs and expected_blobs[path] != blob:
            raise CodeSenseiError("git_source_mismatch", "An indexed blob differs from the pinned tree.")
        blobs[path] = blob
    if paths != blobs.keys():
        raise CodeSenseiError("stage_source_missing", "Selected source is absent from the pinned tree.")
    if not blobs:
        return []
    objects = sorted(set(blobs.values()))
    batch = _git(repo_path, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                 data=("\n".join(objects) + "\n").encode("ascii"), failure_code="git_source_mismatch")
    sizes = {}
    for line in batch.stdout.splitlines():
        fields = line.split()
        if len(fields) != 3 or fields[1] != b"blob" or not fields[2].isdigit():
            raise CodeSenseiError("git_source_mismatch", "Pinned blob metadata is unavailable.")
        sizes[fields[0].decode("ascii")] = int(fields[2])
    if sizes.keys() != set(objects):
        raise CodeSenseiError("git_source_mismatch", "Pinned blob metadata is incomplete.")
    total = sum(sizes[blob] for blob in blobs.values())
    ceiling = min(max_source_bytes, MAX_RETAINED_SOURCE_BYTES)
    if total > ceiling:
        raise capacity_error("max_source_bytes", total, ceiling, files=len(blobs))
    for size in sizes.values():
        if size > MAX_DOCUMENT_BYTES:
            raise capacity_error("whole_source_utf8_bytes", size, MAX_DOCUMENT_BYTES)
    return [_read_source_blob(repo_path, path, blobs[path], sizes[blobs[path]], verify_oid=True)
            for path in sorted(blobs)]


def read_pinned_sources(
    repo_path: Path, base_commit: str, allow_scopes: list[str], *,
    max_source_bytes: int = DEFAULT_SOURCE_BYTES, required_reads: tuple[str, ...] = (),
) -> list[dict[str, str]]:
    """Size the entire selection before reading any blobs. Never return a prefix."""
    scopes = {p.rstrip("/").encode() for p in allow_scopes}
    selected: list[tuple[str, str, int]] = []
    matched: set[bytes] = set()
    tree = git(repo_path, "ls-tree", "-r", "-l", "-z", base_commit,
               binary=True, failure_code="git_source_mismatch")
    for row in tree.split(b"\0"):
        if not row:
            continue
        try:
            header, path = row.split(b"\t", 1)
            mode, kind, oid, size = header.split()
            parts = path.split(b"/")
            hits = scopes.intersection(b"/".join(parts[:i]) for i in range(1, len(parts) + 1))
            if not hits:
                continue
            matched.update(hits)
            if kind != b"blob" or mode not in (b"100644", b"100755") or any(p.lower() == b".git" for p in parts):
                raise CodeSenseiError("stage_source_unsupported", "Selected source must be regular Git text files.")
            selected.append((path.decode("utf-8"), oid.decode("ascii"), int(size)))
        except (ValueError, UnicodeError) as exc:
            raise CodeSenseiError("stage_source_unsupported", "Cannot represent the selected Git inventory.") from exc
    missing = {p.rstrip("/").encode() for p in required_reads} - matched
    if missing:
        raise CodeSenseiError("stage_source_missing", f"{len(missing)} required read scopes have no pinned source.")
    total = sum(size for _, _, size in selected)
    if total > max_source_bytes:
        raise capacity_error("max_source_bytes", total, max_source_bytes, files=len(selected))
    if total > MAX_RETAINED_SOURCE_BYTES:
        raise capacity_error("max_retained_source_bytes", total, MAX_RETAINED_SOURCE_BYTES, files=len(selected))
    if len(selected) > 4096:
        raise CodeSenseiError("stage_input_capacity", "Selected files exceed the 4096-item JSON array contract.")
    # Explicit file selections precede recursive scope matches, with stable
    # ordering inside each group. A newly writable path need not exist yet.
    selected.sort(key=lambda item: (item[0].encode() not in scopes, item[0]))
    snippets = []
    for path, oid, size in selected:
        if size > MAX_DOCUMENT_BYTES:
            # The complete source is one JSON string during projection and
            # screening. Only the sanitized representation may be paged.
            raise CodeSenseiError(
                "stage_input_capacity",
                f"One selected source needs {size} UTF-8 bytes. Whole-file validation and "
                f"screening allow {MAX_DOCUMENT_BYTES} bytes per string before paging. "
                f"The aggregate max_source_bytes={max_source_bytes} cannot raise this limit. "
                "No partial request was sent.",
                recovery=[{"action": "review_source_file_size", "field": "whole_source_utf8_bytes",
                           "required_bytes": size, "allowed_bytes": MAX_DOCUMENT_BYTES,
                           "max_source_bytes": max_source_bytes, "complete": False}],
            )
        snippets.append(_read_source_blob(repo_path, path, oid, size))
    return snippets


def source_inventory(snippets: list[dict[str, str]]) -> dict[str, Any]:
    """Bind the exact local inputs without persisting their source text."""
    rows = [{"path_sha256": _sha(row["path"].encode()), "bytes": len(row["content"].encode()), "sha256": row["sha256"]}
            for row in snippets]
    return {"complete": True, "files": len(rows), "source_bytes": sum(row["bytes"] for row in rows),
            "entries": rows, "digest": digest(rows)}


def projected_utf8_pages(raw: bytes, limit: int) -> Iterator[bytes]:
    """Split sanitized UTF-8 at code point boundaries, preferring line breaks."""
    if limit < 4:
        raise ValueError("A UTF-8 page must fit one Unicode scalar.")
    if not raw:
        yield b""
    start = 0
    while start < len(raw):
        stop = min(start + limit, len(raw))
        if stop < len(raw):
            while raw[stop] & 0xC0 == 0x80:
                stop -= 1
            newline = raw.rfind(b"\n", start + (stop - start) // 2, stop)
            if newline >= 0:
                stop = newline + 1
        yield raw[start:stop]
        start = stop


def project_source_batches(
    snippets: list[dict[str, str]],
    *,
    stage: str | None = None,
    max_input_bytes: int | None = None,
    compact_coverage: bool = False,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Pack complete files first. Split oversized sanitized text at UTF-8 boundaries.

    A batch refers to a half-open span in the existing ordered snippet port.
    Consecutive pieces for a file concatenate exactly, including empty files.
    """
    pieces: list[dict[str, str]] = []
    batches: list[dict[str, int]] = []
    entries: list[dict[str, Any]] = []
    used = start = total = 0

    def flush() -> None:
        nonlocal used, start
        if start < len(pieces):
            batches.append({"start": start, "stop": len(pieces), "bytes": used})
            used, start = 0, len(pieces)

    for row in snippets:
        raw = row["content"].encode()
        total += len(raw)
        # These are the sanitized bytes. Even before JSON framing, the
        # complete packet cannot fit if this prefix exceeds the wire limit.
        if total > MAX_STAGE_WIRE_BYTES:
            if max_input_bytes is not None and total > max_input_bytes:
                raise capacity_error("max_input_bytes", total, max_input_bytes,
                                     files=len(snippets), stage=stage, lower_bound=True)
            raise capacity_error("stage_wire_bytes", total, MAX_STAGE_WIRE_BYTES,
                                 files=len(snippets), stage=stage, lower_bound=True)
        first = len(pieces)
        if used + len(raw) > DEFAULT_SOURCE_BYTES:
            flush()
        for index, chunk in enumerate(projected_utf8_pages(raw, DEFAULT_SOURCE_BYTES)):
            if index:
                flush()
            pieces.append({"path": row["path"], "content": chunk.decode(), "sha256": _sha(chunk)})
            used += len(chunk)
        projected = _sha(raw)
        entry = {"start": first, "stop": len(pieces), "bytes": len(raw), "source_sha256": row["sha256"]}
        if not compact_coverage or projected != row["sha256"]:
            entry["projected_sha256"] = projected
        entries.append(entry)
    flush()
    manifest = {
        "complete": True, "files": len(entries), "source_bytes": total,
        "assembly": "For each file concatenate snippet contents in [start, stop) order. Read all batches.",
        "entries": entries, "batches": batches,
    }
    if compact_coverage and any("projected_sha256" not in entry for entry in entries):
        manifest["encoding"] = COMPACT_SOURCE_COVERAGE
    return pieces, {**manifest, "digest": _sha(canonical_bytes(manifest))}
