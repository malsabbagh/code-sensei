"""Read-only agreement checks for explicitly pinned optional context components."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .context_contracts import ContextRequest, path_in_scope
from .context_profiles import SelectionPlan
from .core_snapshot import _root
from .errors import CodeSenseiError
from .staged_evidence import MAX_RETAINED_SOURCE_BYTES, pinned_context_entries, read_exact_pinned_sources
from .validation import loads
from .workspace import isolated_git

SCHEMA = "code.context-component/1"
CAPABILITIES = frozenset({"python-ast", "tree-sitter", "scip", "fts5", "graph"})
_MAX_PAYLOAD = 256 * 1024
_MAX_FILES = 512
_MAX_VERIFY_BYTES = 8 * 1024 * 1024
_LABEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_HEX = re.compile(r"[a-f0-9]+")
_SYMBOL = re.compile(r"[a-zA-Z_][a-zA-Z0-9_.]{0,127}")


@dataclass(frozen=True)
class ComponentPin:
    """Independent, operator-approved receipt for an already prepared component."""

    capability: str
    producer: str
    build: str
    snapshot: str
    payload_sha256: str


@dataclass(frozen=True)
class ComponentPreview:
    status: str
    reason: str
    files: int = 0
    omissions: int = 0
    selected: int = 0
    source_bytes: int = 0
    wire_bytes: int | None = None

    def redacted(self) -> dict:
        return {
            "status": self.status, "reason": self.reason, "files": self.files,
            "omissions": self.omissions, "selected": self.selected, "source_bytes": self.source_bytes,
            "wire_bytes": self.wire_bytes, "effect_outcome": "not_sent",
        }


class _Hold(ValueError):
    """A fixed, redacted reason code."""


def _require(condition: bool, reason: str = "invalid") -> None:
    if not condition:
        raise _Hold(reason)


def _hex(value, size=64):
    return type(value) is str and len(value) == size and _HEX.fullmatch(value) is not None


def _closed(value, fields):
    return type(value) is dict and value.keys() == set(fields.split())


def _language(path):
    if path.endswith((".ts", ".tsx")):
        return "typescript"
    if path.endswith((".py", ".pyi")):
        return "python"
    return "text"


def _payload(raw, pin, subject):
    _require(type(pin) is ComponentPin, "untrusted")
    _require(type(raw) is bytes and len(raw) <= _MAX_PAYLOAD)
    _require(type(pin.capability) is str and pin.capability in CAPABILITIES, "incompatible")
    _require(type(pin.producer) is str and _LABEL.fullmatch(pin.producer) is not None
             and all(_hex(value) for value in (pin.build, pin.snapshot, pin.payload_sha256)), "untrusted")
    _require(hashlib.sha256(raw).hexdigest() == pin.payload_sha256, "untrusted")
    try:
        value = loads(raw, max_bytes=_MAX_PAYLOAD)
    except CodeSenseiError:
        raise _Hold("invalid") from None
    _require(value.get("schema") == SCHEMA, "incompatible")
    _require(_closed(value, "schema capability producer build snapshot request files links order"))
    _require(
        (value["producer"], value["capability"], value["build"])
        == (pin.producer, pin.capability, pin.build),
        "untrusted",
    )
    refs = {entry["port"]: entry["digest"] for entry in subject["input_refs"]}
    _require((value["request"], value["snapshot"], refs.get("ranking.graph"))
             == (subject["digest"], pin.snapshot, pin.snapshot), "stale")
    return value


def _files(value, subject):
    allowed = set(subject["candidates"])
    _require(type(value) is list and len(value) <= min(len(allowed), _MAX_FILES))
    files = {}
    for row in value:
        _require(_closed(row, "path blob sha256 language coverage spans"))
        path = row["path"]
        _require(type(path) is str and path in allowed, "scope_denied")
        _require(path not in files and row["language"] == _language(path))
        _require(_hex(row["sha256"]) and _hex(row["blob"], len(subject["base_commit"])))
        _require(row["coverage"] in ("covered", "partial", "ambiguous"))
        spans = row["spans"]
        _require(type(spans) is list and len(spans) <= 256)
        previous = None
        for span in spans:
            _require(_closed(span, "symbol start end"))
            name, start, end = span["symbol"], span["start"], span["end"]
            _require(type(name) is str and _SYMBOL.fullmatch(name) is not None
                     and type(start) is int and type(end) is int and 1 <= start <= end <= 1_000_000
                     and end - start < 128)
            key = (start, end, name)
            _require(previous is None or previous < key)
            previous = key
        names = [span["symbol"] for span in spans]
        _require(row["coverage"] != "covered" or len(names) == len(set(names)), "ambiguous_coverage")
        files[path] = row
    return files


def _links(value, files, native_links):
    _require(type(value) is list and len(value) <= 1024)
    seen = set()
    for row in value:
        _require(_closed(row, "source target kind"))
        link = (row["source"], row["target"], row["kind"])
        source, target, kind = link
        _require(all(type(part) is str for part in link))
        _require(source in files and target in files, "scope_denied")
        _require(kind in ("import", "call", "test", "policy") and link not in seen)
        _require(link in native_links, "unverified_dependency")
        seen.add(link)


def _selection(subject, native, value):
    _require(type(native) is SelectionPlan and native.request_digest == subject["digest"]
             and native.mode == "selected", "native_plan_unavailable")
    _require(not any(gap.required for gap in native.gaps), "native_plan_hold")
    order = (*native.required_paths, *native.optional_paths)
    allowed = set(subject["candidates"])
    _require(len(set(order)) == len(order) and set(order) <= allowed, "native_plan_hold")
    edits = subject["edit_targets"]
    creates = tuple(row["path"] for row in edits if row["operation"] == "create")
    _require(native.new_targets == creates, "native_plan_hold")
    targets = {row["path"] for row in edits if row["operation"] != "create"}
    _require(targets <= set(native.required_paths), "native_plan_hold")
    _require(all(any(path_in_scope(path, scope) for path in native.required_paths)
                 for scope in subject["required_reads"]), "native_plan_hold")
    # Native preflight accounts for all candidates, including excluded rows, plus create targets.
    _require(len(allowed) + len(creates) <= subject["budget"]["max_evidence_items"], "capacity")
    _require(type(value) is list and len(value) <= len(allowed))
    _require(all(type(path) is str and path in allowed for path in value), "scope_denied")
    _require(tuple(value) == order, "selection_disagreement")
    return order


def _sources(repository, subject, files, required_paths):
    pin = {"commit": subject["base_commit"], "tree": subject["base_tree"]}
    directories = {scope for scope in subject["required_reads"] if scope.endswith("/")}
    try:
        with isolated_git():
            root = _root(repository, pin)
            if directories:
                entries = pinned_context_entries(
                    root, pin["tree"], paths=set(), required_dirs=directories,
                    approved_paths=set(required_paths), max_entries=subject["budget"]["max_evidence_items"],
                )
                _require(all(any(path_in_scope(path, scope) for path in entries) for scope in directories),
                         "native_plan_hold")
            sources = read_exact_pinned_sources(
                root, pin["tree"], set(files), max_source_bytes=min(MAX_RETAINED_SOURCE_BYTES, _MAX_VERIFY_BYTES),
                expected_blobs={path: row["blob"] for path, row in files.items()},
            )
    except CodeSenseiError as error:
        if error.code == "stage_required_source_missing":
            raise _Hold("native_plan_hold") from None
        raise _Hold("capacity" if error.code == "stage_input_capacity" else "stale") from None
    for source in sources:
        row = files[source["path"]]
        _require(source["sha256"] == row["sha256"], "stale")
        lines = source["content"].splitlines()
        for span in row["spans"]:
            start, end = span["start"], span["end"]
            _require(end <= len(lines), "stale_location")
            token = re.escape(span["symbol"].rsplit(".", 1)[-1])
            token = re.compile(rf"(?<![\w$]){token}(?![\w$])")
            _require(any(token.search(line) for line in lines[start - 1:end]), "stale_location")
    return {source["path"]: source for source in sources}


def preview_component(
    request: ContextRequest, *, repository: str | Path, native: SelectionPlan | None = None,
    raw: bytes | None = None, pin: ComponentPin | None = None, required: bool = False,
    required_languages: frozenset[str] = frozenset(),
    native_links: frozenset[tuple[str, str, str]] = frozenset(),
    measure_wire: Callable[[tuple[dict[str, str], ...]], int] | None = None,
) -> ComponentPreview:
    """Check bounded agreement with a native plan. This is never launch admission."""
    subject = request.to_document()
    if subject["mode"] == "full":
        return ComponentPreview("skipped", "full_scope")
    if raw is None:
        mandatory = required or bool(required_languages)
        return ComponentPreview("hold" if mandatory else "skipped", "unavailable")
    try:
        value = _payload(raw, pin, subject)
        files = _files(value["files"], subject)
        _links(value["links"], files, native_links)
        present = {_language(path) for path in subject["candidates"]}
        if not required_languages <= present or any(
            path not in files or files[path]["coverage"] != "covered"
            for path in subject["candidates"] if _language(path) in required_languages
        ):
            raise _Hold("language_coverage")
        order = _selection(subject, native, value["order"])
        _require(all(path in files for path in order), "missing_evidence")
        if any(files[path]["coverage"] != "covered" for path in native.required_paths):
            raise _Hold("ambiguous_coverage" if any(
                files[path]["coverage"] == "ambiguous" for path in native.required_paths
            ) else "required_coverage")
        sources = _sources(repository, subject, files, native.required_paths)
        selected = tuple(sources[path] for path in order)
        count = sum(len(source["content"].encode("utf-8")) for source in selected)
        _require(measure_wire is not None, "measurement_unavailable")
        try:
            wire = measure_wire(selected)
        except (CodeSenseiError, TypeError, ValueError):
            raise _Hold("measurement_unavailable") from None
        _require(type(wire) is int and wire >= 0, "invalid_measurement")
        budget = subject["budget"]
        agrees = count <= budget["max_source_bytes"] and wire <= budget["max_input_bytes"]
        omissions = len(subject["candidates"]) - sum(row["coverage"] == "covered" for row in files.values())
        return ComponentPreview(
            "agreement" if agrees else "hold", "verified_preview" if agrees else "capacity",
            len(files), omissions, len(selected), count, wire,
        )
    except _Hold as error:
        return ComponentPreview("hold", str(error))
