"""Independent offline W1 snapshot verification and Code source projection."""
from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from typing import Any

from .context_contracts import (
    ContextRequest,
    PinnedFile,
    PinnedInventory,
    path_in_scope,
)
from .errors import CodeSenseiError
from .paths import safe_relative
from .staged_evidence import (
    MAX_RETAINED_SOURCE_BYTES,
    _read_source_blob,
    capacity_error,
    pinned_context_entries,
    pinned_context_objects,
    read_exact_pinned_sources,
)
from .validation import MAX_DOCUMENT_BYTES, loads
from .workspace import _git, git, isolated_git

_SCHEMA = "sensei.knowledge/1"
_EXTRACTOR = "python-ast.v1"
_MAX_DISCOVERY_SCAN_BYTES = 2 * MAX_RETAINED_SOURCE_BYTES
_DISCOVERY_BLOB_SCAN_SECONDS = 30
_HEADER = "producer extractor scope_digest policy_digest repositories"
_GRANT = _HEADER + " paths snapshot_digest"
_SNAPSHOT = _HEADER + " schema coverage redaction omissions facts digest"
_FACT = "id repo path blob start end kind subject target origin confidence evidence_digest"
_PIN = "id commit tree"
_SHA = re.compile(r"[a-f0-9]{64}")
_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")
_PROVENANCE = {
    "symbol": ("observed", "exact"), "call": ("observed", "exact"), "import": ("observed", "exact"),
    "test": ("observed", "exact"), "rule": ("declared", "exact"), "hint": ("generated", "advisory"),
}


class _Refusal(CodeSenseiError):
    def __init__(self, status: str):
        super().__init__("context_index_" + status, "The snapshot could not be admitted by the local reader.")
        self.status = status


def _require(condition: bool, status: str = "invalid") -> None:
    if not condition:
        raise _Refusal(status)


def _closed(record: Any, fields: str) -> None:
    _require(type(record) is dict and record.keys() == set(fields.split()))


def _matches(pattern: re.Pattern, value: Any) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _wire_path(path: Any) -> bool:
    return (type(path) is str and len(path) <= 512
            and all(_matches(_COMPONENT, part) for part in path.split("/")))


def _wire_hash(record: dict, field: str) -> str:
    body = {key: value for key, value in record.items() if key != field}
    data = json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def _pins(rows: Any) -> dict[str, dict]:
    _require(type(rows) is list and 1 <= len(rows) <= 16)
    result = {}
    for row in rows:
        _closed(row, _PIN)
        name, commit, tree = row["id"], row["commit"], row["tree"]
        _require(_matches(_ID, name) and _matches(_OID, commit) and _matches(_OID, tree)
                 and len(commit) == len(tree) and name not in result)
        result[name] = row
    _require(list(result) == sorted(result))
    return result


def _checked_grant(grant: dict, roots: dict) -> tuple[dict, dict]:
    _closed(grant, _GRANT)
    _require(all(_matches(_ID, grant[key]) for key in ("producer", "extractor")))
    _require(all(_matches(_SHA, grant[key]) for key in ("scope_digest", "policy_digest", "snapshot_digest")))
    expected = _pins(grant["repositories"])
    _require(type(roots) is dict and roots.keys() == expected.keys(), "denied")
    _require(type(grant["paths"]) is dict and grant["paths"].keys() == expected.keys(), "denied")
    allowed = {}
    for repo, paths in grant["paths"].items():
        _require(type(paths) is list and len(paths) <= 4096 and all(map(_wire_path, paths)))
        _require(len(set(paths)) == len(paths))
        allowed[repo] = set(paths)
    for paths in allowed.values():
        for path in paths:
            try:
                safe_relative(path)
            except CodeSenseiError:
                raise _Refusal("denied") from None
    return expected, allowed


def _parse(raw: bytes, grant: dict, roots: dict) -> tuple[dict, dict, dict]:
    expected, allowed = _checked_grant(grant, roots)
    _require(type(raw) is bytes)
    try:
        snapshot = loads(raw)
    except CodeSenseiError:
        raise _Refusal("invalid") from None
    if snapshot.get("schema") != _SCHEMA:
        raise _Refusal("incompatible" if type(snapshot.get("schema")) is str else "invalid")
    _closed(snapshot, _SNAPSHOT)
    _require(all(_matches(_ID, snapshot[key]) for key in ("producer", "extractor")))
    _require(all(_matches(_SHA, snapshot[key]) for key in ("scope_digest", "policy_digest")))
    pins = _pins(snapshot["repositories"])
    _require(_matches(_SHA, snapshot["digest"]) and _matches(_SHA, grant["snapshot_digest"]))
    _require(snapshot["digest"] == _wire_hash(snapshot, "digest"))
    _require(snapshot["digest"] == grant["snapshot_digest"], "stale")
    _require(snapshot["producer"] == grant["producer"] and snapshot["extractor"] == grant["extractor"] == _EXTRACTOR,
             "incompatible")
    _require(all(snapshot[key] == grant[key] for key in ("scope_digest", "policy_digest")), "denied")
    _require(pins.keys() == expected.keys(), "denied")
    _require(pins == expected, "stale")
    facts, omissions = snapshot["facts"], snapshot["omissions"]
    _require(type(facts) is list and len(facts) <= 2048 and type(omissions) is int and 0 <= omissions <= 1_000_000)
    _require(snapshot["redaction"] == "passed", "denied")
    _require((snapshot["coverage"] == "complete" and facts and omissions == 0)
             or (snapshot["coverage"] == "incomplete" and omissions > 0))
    previous = ""
    for fact in facts:
        _closed(fact, _FACT)
        repo, path, blob = fact["repo"], fact["path"], fact["blob"]
        identifier, kind = fact["id"], fact["kind"]
        start, end = fact["start"], fact["end"]
        _require(_matches(_ID, repo) and repo in pins and _wire_path(path)
                 and _matches(_OID, blob) and len(blob) == len(pins[repo]["commit"]))
        _require(type(kind) is str and _PROVENANCE.get(kind) == (fact["origin"], fact["confidence"]))
        _require(type(start) is int and type(end) is int and 1 <= start <= end <= 10_000_000)
        _require(_matches(_SYMBOL, fact["subject"]) and (fact["target"] == "" or _matches(_SYMBOL, fact["target"])))
        _require(_matches(_SHA, fact["evidence_digest"]) and _matches(_SHA, identifier)
                 and identifier > previous and identifier == _wire_hash(fact, "id"))
        _require(path in allowed[repo], "denied")
        previous = identifier
    return snapshot, pins, allowed


def _root(root: str | Path, pin: dict) -> Path:
    try:
        path = Path(root)
        _require(path.is_absolute(), "denied")
        path = path.resolve(strict=True)
        _require(path.is_dir(), "denied")
        top = git(path, "rev-parse", "--show-toplevel", failure_code="git_source_mismatch")
        _require(Path(top).resolve(strict=True) == path, "denied")
        for suffix, expected in (("commit", pin["commit"]), ("tree", pin["tree"])):
            observed = git(path, "rev-parse", "--verify", f'{pin["commit"]}^{{{suffix}}}',
                           failure_code="git_source_mismatch")
            _require(observed == expected, "stale")
    except _Refusal:
        raise
    except (CodeSenseiError, OSError, TypeError, ValueError):
        raise _Refusal("stale") from None
    return path


def _check_fact_sources(sources: list[dict[str, str]], facts: list[dict]) -> None:
    identities = {row["path"]: (row["sha256"], len(row["content"].splitlines())) for row in sources}
    for record in facts:
        sha, lines = identities[record["path"]]
        _require(sha == record["evidence_digest"] and record["end"] <= lines, "stale")


def _sources(root: Path, tree: str, paths: set[str], facts: list[dict], budget: int) -> list[dict[str, str]]:
    blobs = {}
    for record in facts:
        path, blob = record["path"], record["blob"]
        _require(blobs.setdefault(path, blob) == blob, "stale")
    try:
        sources = read_exact_pinned_sources(root, tree, paths, max_source_bytes=budget, expected_blobs=blobs)
    except CodeSenseiError as exc:
        # Native capacity errors carry only numeric limits and are actionable.
        if exc.code == "stage_input_capacity":
            raise
        raise _Refusal("stale") from None
    _check_fact_sources(sources, facts)
    return sources


def _optional_sources(
    root: Path, tree: str, paths: set[str], facts: list[dict], *, used: int, budget: int,
) -> list[dict[str, str]]:
    """Bound optional inspection and charge only readable text to retention."""
    try:
        objects = pinned_context_objects(root, tree, paths)
        blobs = {path: oid.decode("ascii") for path, (mode, kind, oid) in objects.items()
                 if mode in (b"100644", b"100755") and kind == b"blob"}
        if not blobs:
            return []
        requested = set(blobs.values())
        report = _git(root, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                      data=("\n".join(sorted(requested)) + "\n").encode("ascii"), failure_code="git_source_mismatch")
    except (CodeSenseiError, UnicodeError):
        raise _Refusal("stale") from None
    sizes = {}
    for line in report.stdout.splitlines():
        fields = line.split()
        _require(len(fields) == 3 and fields[1] == b"blob" and fields[2].isdigit(), "stale")
        oid = fields[0].decode("ascii")
        _require(oid in requested and oid not in sizes, "stale")
        sizes[oid] = int(fields[2])
    _require(sizes.keys() == requested, "stale")

    readable = {path: oid for path, oid in blobs.items() if sizes[oid] <= MAX_DOCUMENT_BYTES}
    scan_bytes = sum(sizes[oid] for oid in readable.values())
    if scan_bytes > _MAX_DISCOVERY_SCAN_BYTES:
        raise capacity_error("source_scan_bytes", scan_bytes, _MAX_DISCOVERY_SCAN_BYTES)
    deadline = monotonic() + _DISCOVERY_BLOB_SCAN_SECONDS
    sources = []
    for path, oid in sorted(readable.items()):
        if monotonic() >= deadline:
            raise CodeSenseiError("git_unavailable", "Optional source inspection exceeded its time limit.")
        try:
            source = _read_source_blob(root, path, oid, sizes[oid], verify_oid=True)
        except CodeSenseiError as exc:
            if exc.code != "stage_source_unsupported":
                raise _Refusal("stale") from None
            continue
        used += sizes[oid]
        if used > budget:
            raise capacity_error("max_source_bytes", used, budget, lower_bound=True)
        sources.append(source)
    if monotonic() >= deadline:
        raise CodeSenseiError("git_unavailable", "Optional source inspection exceeded its time limit.")
    observed = {row["path"] for row in sources}
    verified_facts = [record for record in facts if record["path"] in observed]
    _require(all(blobs[row["path"]] == row["blob"] for row in verified_facts), "stale")
    _check_fact_sources(sources, verified_facts)
    return sources


def verify_snapshot(raw: bytes, *, grant: dict, roots: dict) -> dict[str, Any]:
    """Verify the standalone W1 projection and return a redacted status."""
    try:
        snapshot, pins, _ = _parse(raw, grant, roots)
        by_repo = defaultdict(list)
        for fact in snapshot["facts"]:
            by_repo[fact["repo"]].append(fact)
        with isolated_git():
            verified_roots = {repo: _root(roots[repo], pin) for repo, pin in pins.items()}
            budget = MAX_RETAINED_SOURCE_BYTES
            for repo, root in verified_roots.items():
                facts = by_repo[repo]
                sources = _sources(root, pins[repo]["tree"], {fact["path"] for fact in facts}, facts, budget)
                budget -= sum(len(row["content"].encode("utf-8")) for row in sources)
        return {"status": "verified" if snapshot["coverage"] == "complete" else "incomplete",
                "fact_count": len(snapshot["facts"]), "omissions": snapshot["omissions"]}
    except _Refusal as exc:
        return {"status": exc.status}
    except CodeSenseiError:
        return {"status": "invalid"}


@dataclass(frozen=True)
class ContextSnapshot:
    """Private product result with complete native source and separated fact classes."""

    sources: tuple[dict[str, str], ...]
    inventory: PinnedInventory
    observed: tuple[dict, ...]
    approved_rules: tuple[dict, ...]
    advisory: tuple[dict, ...]
    snapshot_digest: str | None = None


def _required_fact_error() -> CodeSenseiError:
    return CodeSenseiError("context_index_required_fact", "A mandatory index fact could not be corroborated.",
                           recovery=[{"action": "refresh_required_snapshot_evidence"}])


def _required_sources(subject: dict, root: Path, tree: str, paths: set[str]) -> tuple[dict[str, bytes], set[str]]:
    required = set(subject["required_reads"])
    directories = {path for path in required if path.endswith("/")}
    required.difference_update(directories)
    new = {row["path"] for row in subject["edit_targets"] if row["operation"] == "create"}
    required.update(row["path"] for row in subject["edit_targets"] if row["operation"] != "create")
    ancestors = {parent.as_posix() for path in new for parent in Path(path).parents} - {"."}
    try:
        entries = pinned_context_entries(
            root, tree, paths=set(subject["candidates"]) | required | new | ancestors,
            required_dirs=directories, approved_paths=paths, max_entries=subject["budget"]["max_evidence_items"],
        )
    except CodeSenseiError as exc:
        if exc.code == "stage_required_source_missing":
            raise _Refusal("required_source") from None
        raise
    _require(not new.intersection(entries) and all(entries.get(path, b"tree") == b"tree" for path in ancestors),
             "false_new_file")
    required.update(path for path, kind in entries.items()
                    if kind != b"tree" and any(path_in_scope(path, scope) for scope in directories))
    _require(required <= paths and required <= entries.keys()
             and all(any(path_in_scope(path, scope) for path in required) for scope in directories), "required_source")
    # Ancestor tree rows are only for verifying that create targets can be absent.
    return {path: kind for path, kind in entries.items() if path in subject["candidates"]}, required


def _context_projection(subject: dict, raw: bytes | None, grant: dict | None,
                        root: str | Path) -> tuple[dict, dict, set[str]]:
    index = subject["index"]
    _require(subject["mode"] == "selected" and index is not None, "not_requested")
    _require(raw is not None and grant is not None, "unavailable")
    repo, commit, tree = (subject[key] for key in ("repo", "base_commit", "base_tree"))
    snapshot, pins, allowed = _parse(raw, grant, {repo: root})
    _require(snapshot["producer"] == index["producer"] and snapshot["extractor"] == index["extractor"], "incompatible")
    _require(snapshot["digest"] == index["snapshot_digest"] and pins[repo] == {"id": repo, "commit": commit, "tree": tree},
             "stale")
    _require(snapshot["scope_digest"] == subject["policy"]["scope_digest"]
             and snapshot["policy_digest"] == subject["policy"]["digest"], "denied")
    candidates = set(subject["candidates"])
    _require(allowed[repo] <= candidates, "denied")
    return snapshot, pins[repo], allowed[repo]



def read_context_snapshot(
    request: ContextRequest, raw: bytes | None, *, grant: dict | None, root: str | Path,
    selected_paths: set[str] | None, required_fact_ids: frozenset[str] = frozenset(),
    approved_rule_ids: frozenset[str] = frozenset(),
) -> ContextSnapshot:
    """Verify selected bodies, or discover the approved pool when paths are None.

    Discovery bounds optional blob inspection separately from source retention.
    Unreadable optional candidates contribute no bodies or facts. Preflight
    applies the task budget to its selection.
    """
    subject = request.to_document()
    snapshot, pin, allowed = _context_projection(subject, raw, grant, root)
    repo, commit, tree = (pin[key] for key in ("id", "commit", "tree"))
    budget = subject["budget"]["max_source_bytes"]
    discover = selected_paths is None
    if selected_paths is None:
        selected_paths, budget = allowed, MAX_RETAINED_SOURCE_BYTES
    _require(selected_paths <= allowed, "denied")
    _require(all(_matches(_SHA, item) for item in required_fact_ids | approved_rule_ids))
    if snapshot["coverage"] != "complete" and required_fact_ids:
        raise _required_fact_error()
    _require(snapshot["coverage"] == "complete", "incomplete")
    facts = [fact for fact in snapshot["facts"] if fact["path"] in selected_paths]
    observed, approved, advisory = [], [], []
    for fact in facts:
        kind = fact["kind"]
        if kind == "rule" and fact["id"] in approved_rule_ids:
            approved.append(fact)
        elif kind in ("rule", "hint"):
            advisory.append(fact)
        else:
            observed.append(fact)
    if not required_fact_ids <= {fact["id"] for fact in observed + approved}:
        raise _required_fact_error()

    with isolated_git():
        checkout = _root(root, pin)
        try:
            entries, required = _required_sources(subject, checkout, tree, selected_paths)
            if discover:
                required.update(row["path"] for row in observed + approved
                                if row["id"] in required_fact_ids or row["kind"] == "rule")
                sources = _sources(checkout, tree, required, [row for row in facts if row["path"] in required], budget)
                used = sum(len(row["content"].encode("utf-8")) for row in sources)
                sources.extend(_optional_sources(checkout, tree, selected_paths - required, facts,
                                                 used=used, budget=budget))
                sources.sort(key=lambda row: row["path"])
            else:
                sources = _sources(checkout, tree, selected_paths, facts, budget)
        except CodeSenseiError as exc:
            if required_fact_ids and exc.code in {"context_index_stale", "context_index_required_source"}:
                raise _required_fact_error() from None
            raise
    inventory = dict.fromkeys(entries)
    inventory.update((row["path"], PinnedFile(row["sha256"], len(row["content"].encode("utf-8")))) for row in sources)
    return ContextSnapshot(
        tuple(sources), PinnedInventory(repo, commit, tree, inventory),
        tuple(row for row in observed if inventory.get(row["path"]) is not None),
        tuple(row for row in approved if inventory.get(row["path"]) is not None),
        tuple(row for row in advisory if inventory.get(row["path"]) is not None),
        snapshot_digest=snapshot["digest"],
    )
