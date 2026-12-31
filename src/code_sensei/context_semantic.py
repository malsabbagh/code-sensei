"""Validate recorded optional rank candidates at Code's native source boundary."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .context_components import (
    _LABEL,
    _MAX_FILES,
    _MAX_PAYLOAD,
    _closed,
    _hex,
    _Hold,
    _require,
    _selection,
    _sources,
)
from .context_contracts import ContextRequest
from .context_profiles import SelectionPlan
from .errors import CodeSenseiError
from .validation import loads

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
                 and _hex(row["blob"], len(subject["base_commit"])) and _hex(row["sha256"]))
        _require(path not in required or score == 0, "mandatory_score")
        order = (-score, path)
        _require(recent is None or recent < order, "rank_order")
        recent = order
        found[path] = row
    _require(found.keys() == allowed, "incomplete_inventory")
    return found


def _measure(measure_wire, sources):
    _require(measure_wire is not None, "measurement_unavailable")
    try:
        result = measure_wire(tuple(sources))
    except (CodeSenseiError, TypeError, ValueError):
        raise _Hold("measurement_unavailable") from None
    _require(type(result) is int and result >= 0, "invalid_measurement")
    return result


def preview_ranking(
    request: ContextRequest, *, repository: str | Path, native: SelectionPlan | None = None,
    raw: bytes | None = None, pin: FrozenRankPin | None = None, required: bool = False,
    measure_wire: Callable[[tuple[dict[str, str], ...]], int] | None = None,
) -> RankingPreview:
    """Apply complete-file budgets to a pinned ranking. The preview grants no effects."""
    subject = request.to_document()
    if subject["mode"] == "full":
        return RankingPreview("skipped", "full_scope")
    if raw is None:
        return RankingPreview("hold" if required else "skipped", "unavailable")
    try:
        rows = _record(raw, pin, subject)
        _require(type(native) is SelectionPlan, "native_plan_unavailable")
        _selection(subject, native, [*native.required_paths, *native.optional_paths])
        mandatory = set(native.required_paths)
        records = _candidates(rows, subject, mandatory)
        # Ranking records carry byte identities and no source text. Read each
        # authorized original through the same native pin verifier as components.
        files = {path: {**entry, "spans": ()} for path, entry in records.items()}
        sources = _sources(repository, subject, files)
        sizes = {path: len(source["content"].encode()) for path, source in sources.items()}
        paths = list(native.required_paths)
        count = sum(sizes[path] for path in paths)
        wire = _measure(measure_wire, [sources[path] for path in paths])
        budget = subject["budget"]
        if count > budget["max_source_bytes"] or wire > budget["max_input_bytes"]:
            return RankingPreview("hold", "capacity", required_count=len(mandatory),
                                  omitted_count=len(records), source_bytes=count, wire_bytes=wire)
        capacity = budget["max_evidence_items"] - len(native.new_targets)
        for path, entry in records.items():
            if path in mandatory or not entry["score"] or len(paths) >= capacity:
                continue
            if count + sizes[path] > budget["max_source_bytes"]:
                continue
            measured = _measure(measure_wire, [sources[name] for name in (*paths, path)])
            if measured <= budget["max_input_bytes"]:
                paths.append(path)
                count += sizes[path]
                wire = measured
        return RankingPreview(
            "selected", "verified_preview", tuple(paths), len(mandatory), len(records) - len(paths), count, wire,
        )
    except _Hold as error:
        return RankingPreview("hold", str(error))
