"""Validate recorded optional rank candidates at Code's native source boundary."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import context_components, staged_evidence
from .context_components import (
    _LABEL,
    _MAX_FILES,
    _MAX_PAYLOAD,
    _closed,
    _hex,
    _Hold,
    _require,
    _selection,
)
from .context_contracts import ContextRequest
from .context_profiles import SelectionPlan
from .core_snapshot import _root
from .errors import CodeSenseiError
from .validation import MAX_DOCUMENT_BYTES, loads
from .workspace import _git, isolated_git

SCHEMA = "code.context-rank-replay/1"


@dataclass(frozen=True)
class FrozenRankPin:
    method: str
    encoder: str
    encoder_build: str
    preprocessing: str
    snapshot: str
    payload_sha256: str


@dataclass(frozen=True)
class RankingPreview:
    status: str
    reason: str
    paths: tuple[str, ...] = ()
    required_count: int = 0
    omitted_count: int = 0
    source_bytes: int = 0
    wire_bytes: int | None = None

    def redacted(self) -> dict:
        return {
            "status": self.status, "reason": self.reason, "selected": len(self.paths),
            "required": self.required_count, "omitted": self.omitted_count,
            "source_bytes": self.source_bytes, "wire_bytes": self.wire_bytes,
            "effect_outcome": "not_sent",
        }


def _record(raw, pin, subject):
    _require(type(pin) is FrozenRankPin, "untrusted")
    _require(type(raw) is bytes and len(raw) <= _MAX_PAYLOAD)
    _require(pin.method in ("lexical", "semantic"), "incompatible")
    _require(type(pin.encoder) is str and _LABEL.fullmatch(pin.encoder) is not None
             and all(_hex(field) for field in (
                 pin.encoder_build, pin.preprocessing, pin.snapshot, pin.payload_sha256,
             )), "untrusted")
    _require(hashlib.sha256(raw).hexdigest() == pin.payload_sha256, "untrusted")
    try:
        result = loads(raw, max_bytes=_MAX_PAYLOAD)
    except CodeSenseiError:
        raise _Hold("invalid") from None
    _require(result.get("schema") == SCHEMA, "incompatible")
    _require(_closed(result, "schema method encoder encoder_build preprocessing snapshot request candidates"))
    _require((result["method"], result["encoder"], result["encoder_build"], result["preprocessing"])
             == (pin.method, pin.encoder, pin.encoder_build, pin.preprocessing), "encoder_mismatch")
    refs = {row["port"]: row["digest"] for row in subject["input_refs"]}
    _require((result["request"], result["snapshot"], refs.get("ranking.graph"))
             == (subject["digest"], pin.snapshot, pin.snapshot), "stale_scope")
    return result["candidates"]


def _candidates(rows, subject, required):
    allowed = set(subject["candidates"])
    _require(type(rows) is list and len(rows) <= min(_MAX_FILES, len(allowed)))
    found = {}
    recent = None
    for row in rows:
        _require(_closed(row, "path blob sha256 score"))
        path, score = row["path"], row["score"]
        _require(type(path) is str and path in allowed, "scope_denied")
        _require(path not in found and type(score) is int and 0 <= score <= 1_000_000
                 and _hex(row["blob"], len(subject["base_commit"]))
                 and (_hex(row["sha256"]) or (row["sha256"] is None and score == 0)))
        _require(path not in required or score == 0, "mandatory_score")
        order = (-score, path)
        _require(recent is None or recent < order, "rank_order")
        recent = order
        found[path] = row
    _require(required <= found.keys(), "incomplete_inventory")
    return found


def _pinned_sizes(root, tree, allowed, records, mandatory):
    """Verify the complete tree inventory and size blobs without loading their bodies."""
    observed = staged_evidence.pinned_context_objects(root, tree, allowed)
    _require(mandatory <= observed.keys(), "stale")
    _require(observed.keys() <= records.keys(), "incomplete_inventory")
    _require(records.keys() <= observed.keys(), "stale")
    blobs = {}
    for path, (mode, kind, oid) in observed.items():
        row = records[path]
        _require(oid == row["blob"].encode("ascii"), "stale")
        if mode not in (b"100644", b"100755") or kind != b"blob":
            _require(path not in mandatory, "unsupported")
            # A metadata-only row pins the tree entry but claims no source bytes.
            _require(row["sha256"] is None, "stale")
            continue
        _require(row["sha256"] is not None, "stale")
        blobs[path] = oid
    if not blobs:
        return {}

    objects = set(blobs.values())
    report = _git(root, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                  data=b"\n".join(sorted(objects)) + b"\n", failure_code="git_source_mismatch")
    sizes = {}
    for line in report.stdout.splitlines():
        fields = line.split()
        _require(len(fields) == 3, "stale")
        oid, kind, size = fields
        _require(oid in objects and oid not in sizes and kind == b"blob" and size.isdigit(), "stale")
        sizes[oid] = int(size)
    _require(sizes.keys() == objects, "stale")
    return {path: sizes[oid] for path, oid in blobs.items()}


def _verified_source(root, path, record, size):
    """Verify both byte identities before deciding if the body is usable text."""
    oid = record["blob"]
    with isolated_git():
        raw = _git(root, "cat-file", "blob", oid, failure_code="git_source_mismatch").stdout
    _require(len(raw) == size, "stale")
    object_hash = hashlib.new("sha1" if len(oid) == 40 else "sha256", f"blob {size}\0".encode("ascii"))
    object_hash.update(raw)
    sha256 = hashlib.sha256(raw).hexdigest()
    _require(object_hash.hexdigest() == oid and sha256 == record["sha256"], "stale")
    if b"\0" in raw:
        return None
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return {"path": path, "content": content, "sha256": sha256}


def _measure(measure_wire, sources, *, optional_probe=False):
    _require(measure_wire is not None, "measurement_unavailable")
    try:
        result = measure_wire(tuple(dict(row) for row in sources))
    except (CodeSenseiError, TypeError, ValueError) as error:
        if isinstance(error, CodeSenseiError) and (
            error.code == "stage_input_capacity" or (optional_probe and error.code == "sensitive_input")
        ):
            raise
        raise _Hold("measurement_unavailable") from None
    _require(type(result) is int and result >= 0, "invalid_measurement")
    return result


def preview_ranking(
    request: ContextRequest, *, repository: str | Path, native: SelectionPlan | None = None,
    raw: bytes | None = None, pin: FrozenRankPin | None = None, required: bool = False,
    measure_wire: Callable[[tuple[dict[str, str], ...]], int] | None = None,
    max_optional_files: int | None = None,
) -> RankingPreview:
    """Apply complete-file budgets to a pinned ranking. The preview grants no effects.

    A non-regular optional candidate uses a zero score and null source SHA-256
    while still pinning its Git object ID in the blob field.
    """
    subject = request.to_document()
    if subject["mode"] == "full":
        return RankingPreview("skipped", "full_scope")
    if raw is None:
        return RankingPreview("hold" if required else "skipped", "unavailable")
    try:
        _require(max_optional_files is None or (type(max_optional_files) is int and max_optional_files >= 0),
                 "capacity")
        rows = _record(raw, pin, subject)
        _require(type(native) is SelectionPlan, "native_plan_unavailable")
        _selection(subject, native, [*native.required_paths, *native.optional_paths])
        mandatory = set(native.required_paths)
        records = _candidates(rows, subject, mandatory)
        tree = subject["base_tree"]
        with isolated_git():
            root = _root(repository, {"commit": subject["base_commit"], "tree": tree})
            sizes = _pinned_sizes(root, tree, set(subject["candidates"]), records, mandatory)

        verification_limit = min(staged_evidence.MAX_RETAINED_SOURCE_BYTES, context_components._MAX_VERIFY_BYTES)
        paths = list(native.required_paths)
        count = sum(sizes[path] for path in paths)
        _require(count <= verification_limit and all(sizes[path] <= MAX_DOCUMENT_BYTES for path in paths),
                 "capacity")
        selected = []
        for path in paths:
            source = _verified_source(root, path, records[path], sizes[path])
            _require(source is not None, "unsupported")
            selected.append(source)
        verified_bytes = count
        try:
            wire = _measure(measure_wire, selected)
        except CodeSenseiError as error:
            if error.code != "stage_input_capacity":
                raise
            wire = None
        budget = subject["budget"]
        capacity = budget["max_evidence_items"] - len(native.new_targets)
        if (count > budget["max_source_bytes"] or wire is None or wire > budget["max_input_bytes"]
                or len(mandatory) > capacity):
            return RankingPreview("hold", "capacity", required_count=len(mandatory),
                                  omitted_count=len(records), source_bytes=count, wire_bytes=wire)
        if max_optional_files is not None:
            capacity = min(capacity, len(mandatory) + max_optional_files)
        for path, entry in records.items():
            if path in mandatory or not entry["score"] or len(paths) >= capacity:
                continue
            size = sizes[path]
            if size > MAX_DOCUMENT_BYTES or count + size > budget["max_source_bytes"]:
                continue
            if verified_bytes + size > verification_limit:
                continue
            source = _verified_source(root, path, entry, size)
            # Charge every inspected body, including unsupported text and wire rejections.
            verified_bytes += size
            if source is None:
                continue
            try:
                measured = _measure(measure_wire, [*selected, source], optional_probe=True)
            except CodeSenseiError as error:
                if error.code == "stage_input_capacity":
                    continue
                if error.code == "sensitive_input":
                    # The refusal does not identify a source. Confirm the last
                    # accepted packet before treating it as optional-only.
                    try:
                        _require(_measure(measure_wire, selected) == wire, "measurement_unavailable")
                    except CodeSenseiError:
                        raise _Hold("measurement_unavailable") from None
                    continue
                raise
            if measured <= budget["max_input_bytes"]:
                selected.append(source)
                paths.append(path)
                count += size
                wire = measured
        return RankingPreview(
            "selected", "verified_preview", tuple(paths), len(mandatory), len(records) - len(paths), count, wire,
        )
    except _Hold as error:
        return RankingPreview("hold", str(error))
    except CodeSenseiError:
        return RankingPreview("hold", "stale")
