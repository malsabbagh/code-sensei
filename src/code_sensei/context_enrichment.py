"""Consume reviewed local Core overlays as optional lexical hints."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from hashlib import sha256
from typing import Protocol

from .context_contracts import ContextRequest
from .context_profiles import SelectionPlan, _native_candidates
from .core_snapshot import ContextSnapshot
from .errors import CodeSenseiError
from .sanitization import SanitizationSession
from .validation import loads, safe_relative, screen_sensitive

OVERLAY_CAPABILITY = "sensei.architecture-overlay/1"
OVERLAY_PORT = "advisory.overlay"
_ANNOTATION = "sensei.architecture-annotation/1"
_LIMIT = 32768
_SHA = re.compile(r"[a-f0-9]{64}")
_ALIAS = re.compile(r"[a-z][a-z0-9-]{0,23}(?: [a-z][a-z0-9-]{0,23}){0,4}")
_REVIEWER = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
_CITATION = {"id", "repo", "path", "blob", "symbol", "start", "end"}


def _hold(code):
    raise CodeSenseiError(
        code, "The optional context overlay could not be verified.",
        recovery=[{"action": "check_original_overlay_and_native_policy"}],
    )


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _closed(value, keys):
    return type(value) is dict and value.keys() == keys


def _core_canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _core_digest(value):
    return sha256(_core_canonical(value)).hexdigest()


def _aliases(values):
    return (type(values) in (list, tuple) and len(values) <= 8
            and all(type(value) is str and _ALIAS.fullmatch(value) for value in values)
            and len(set(values)) == len(values))


@dataclass(frozen=True)
class OverlayBinding:
    """Trusted local pin for a reviewed K7 record and its creating context.

    The expected K7 key comes from the verified local preview. That key
    commits the source, policy and generating route in the Core contract.
    """

    snapshot_digest: str
    key: str
    overlay_digest: str
    annotation_digest: str
    policy_digest: str
    scope_digest: str
    route_digest: str
    target_path: str

    def __post_init__(self):
        if not all(_sha(value) for value in (
            self.snapshot_digest, self.key, self.overlay_digest, self.annotation_digest,
            self.policy_digest, self.scope_digest, self.route_digest,
        )):
            _hold("context_overlay_binding_invalid")
        safe_relative(self.target_path)


class OverlayReader(Protocol):
    """Offline read of a reviewed canonical Core record from an explicit grant."""

    capability: str

    def read(self, binding: OverlayBinding) -> bytes | None: ...


@dataclass(frozen=True, repr=False)
class VerifiedOverlay:
    digest: str
    path: str
    aliases: tuple[str, ...]


@dataclass(frozen=True, repr=False)
class EnrichedSelection:
    request: ContextRequest
    plan: SelectionPlan
    status: str
    overlay_digest: str | None = None

    def redacted(self):
        return {"status": self.status, "overlay_used": self.overlay_digest is not None}


def _citation_path(citation, fact, candidate, lines):
    if (candidate is None or fact is None
            or any(citation[key] != fact[source] for key, source in (
                ("id", "id"), ("repo", "repo"), ("path", "path"), ("blob", "blob"),
                ("symbol", "subject"), ("start", "start"), ("end", "end"),
            ))
            or fact["evidence_digest"] != candidate.evidence_digest or candidate.blob != citation["blob"]
            or type(citation["start"]) is not int or type(citation["end"]) is not int
            or not 1 <= citation["start"] <= citation["end"] <= lines):
        _hold("context_overlay_citation_unverified")


def _verify_citations(annotation, binding, subject, snapshot):
    candidates = _native_candidates(subject, snapshot.inventory, snapshot.sources)
    facts = {fact["id"]: fact for fact in (*snapshot.observed, *snapshot.approved_rules)
             if (fact["kind"], fact["origin"]) in {("symbol", "observed"), ("test", "observed"),
                                                  ("rule", "declared")}}
    line_counts = {row["path"]: len(row["content"].splitlines()) for row in snapshot.sources}
    citations = {}
    for citation in annotation["citations"]:
        if (not _closed(citation, _CITATION) or not _sha(citation["id"])
                or type(citation["path"]) is not str or citation["repo"] != subject["repo"]
                or citation["id"] in citations):
            _hold("context_overlay_citation_unverified")
        path = citation["path"]
        _citation_path(citation, facts.get(citation["id"]), candidates.get(path), line_counts.get(path, 0))
        citations[citation["id"]] = path
    if binding.target_path not in citations.values():
        _hold("context_overlay_citation_unverified")
    relationship = annotation["relationship"]
    if relationship is not None and (
        not _closed(relationship, {"kind", "target"})
        or relationship["kind"] not in ("supports", "relates_to", "contrasts_with")
        or not _sha(relationship["target"]) or relationship["target"] not in citations
        or citations[relationship["target"]] == binding.target_path
    ):
        _hold("context_overlay_citation_unverified")


def verify_reviewed_overlay(
    request: ContextRequest, snapshot: ContextSnapshot, *, binding: OverlayBinding,
    allowed_route_digest: str, reader: OverlayReader | None, blocked_aliases: tuple[str, ...] = (),
    frozen_digest: str | None = None,
) -> VerifiedOverlay | None:
    """Recheck a precomputed overlay locally. No generation capability is used."""
    subject = request.to_document()
    index = subject["index"]
    pinned = {ref["port"]: ref["digest"] for ref in subject["input_refs"]}.get(OVERLAY_PORT)
    required = frozen_digest if frozen_digest is not None else pinned
    if (
        type(binding) is not OverlayBinding or not _aliases(blocked_aliases)
        or type(snapshot) is not ContextSnapshot or subject["mode"] != "selected" or index is None
        or (binding.snapshot_digest, binding.policy_digest, binding.scope_digest, binding.route_digest)
        != (index["snapshot_digest"], subject["policy"]["digest"], subject["policy"]["scope_digest"],
            allowed_route_digest)
        or snapshot.snapshot_digest != index["snapshot_digest"]
        or (snapshot.inventory.repo, snapshot.inventory.commit, snapshot.inventory.tree)
        != (subject["repo"], subject["base_commit"], subject["base_tree"])
        or binding.target_path not in subject["candidates"]
        or required is not None and required != binding.overlay_digest
        or pinned is not None and pinned != binding.overlay_digest
    ):
        _hold("context_overlay_binding_mismatch")
    if reader is not None and (
        getattr(reader, "capability", None) != OVERLAY_CAPABILITY or not callable(getattr(reader, "read", None))
    ):
        _hold("context_overlay_incompatible")

    try:
        raw = None if reader is None else reader.read(binding)
    except (ImportError, FileNotFoundError):
        raw = None
    except (OSError, TypeError, ValueError, CodeSenseiError):
        _hold("context_overlay_unreadable")
    if raw is None:
        if required is not None:
            _hold("context_overlay_frozen_unavailable")
        return None

    if type(raw) is not bytes or len(raw) > _LIMIT:
        _hold("context_overlay_invalid")
    try:
        record = loads(raw, max_bytes=_LIMIT)
        screen_sensitive(record)
    except CodeSenseiError:
        _hold("context_overlay_invalid")
    if (
        not _closed(record, {"schema", "key", "reviewer", "annotation", "digest"})
        or record["schema"] != OVERLAY_CAPABILITY
        or record["key"] != binding.key or record["digest"] != binding.overlay_digest
        or type(record["reviewer"]) is not str or not _REVIEWER.fullmatch(record["reviewer"])
        or _core_canonical(record) != raw
        or _core_digest({key: value for key, value in record.items() if key != "digest"}) != record["digest"]
    ):
        _hold("context_overlay_invalid")
    annotation = record["annotation"]
    if (
        not _closed(annotation, {"schema", "summary", "aliases", "relationship", "uncertainty", "citations"})
        or annotation["schema"] != _ANNOTATION
        or _core_digest(annotation) != binding.annotation_digest
        or type(annotation["summary"]) is not str or not 1 <= len(annotation["summary"]) <= 400
        or any(ord(char) < 32 for char in annotation["summary"])
        or annotation["uncertainty"] not in ("low", "medium", "high")
        or type(annotation["citations"]) is not list or not 1 <= len(annotation["citations"]) <= 8
        or type(annotation["aliases"]) is not list or not _aliases(annotation["aliases"])
    ):
        _hold("context_overlay_invalid")
    blocked_words = {_words(alias) for alias in blocked_aliases}
    if any(_words(alias) in blocked_words for alias in annotation["aliases"]):
        _hold("context_overlay_policy_conflict")
    text = {"summary": annotation["summary"], "aliases": annotation["aliases"]}
    try:
        session = SanitizationSession(task_scope="offline-context-annotation")
        clean = session.sanitize_structure(text, path_label="reviewed-annotation")
    except CodeSenseiError:
        _hold("context_overlay_privacy_hold")
    if clean != text:
        _hold("context_overlay_privacy_hold")
    _verify_citations(annotation, binding, subject, snapshot)
    return VerifiedOverlay(binding.overlay_digest, binding.target_path, tuple(annotation["aliases"]))


def _words(value):
    return " " + " ".join(re.findall(r"[a-z0-9]+", value.lower())) + " "


def prioritize_optional(
    request: ContextRequest, plan: SelectionPlan, snapshot: ContextSnapshot, *, task: str,
    binding: OverlayBinding | None = None, allowed_route_digest: str | None = None,
    reader: OverlayReader | None = None, blocked_aliases: tuple[str, ...] = (),
) -> EnrichedSelection:
    """Move one already-ranked optional item forward when a reviewed alias matches."""
    subject = request.to_document()
    if plan.request_digest != subject["digest"] or plan.mode != subject["mode"]:
        _hold("context_overlay_binding_mismatch")
    if any(ref["port"] == OVERLAY_PORT for ref in subject["input_refs"]):
        _hold("context_overlay_frozen_selection")
    if binding is None or subject["mode"] == "full":
        return EnrichedSelection(request, plan, "disabled")
    if type(task) is not str or len(task) > 8192:
        _hold("context_overlay_task_invalid")
    overlay = verify_reviewed_overlay(
        request, snapshot, binding=binding, allowed_route_digest=allowed_route_digest,
        reader=reader, blocked_aliases=blocked_aliases,
    )
    if overlay is None:
        return EnrichedSelection(request, plan, "unavailable")
    query = _words(task)
    if (any(gap.required for gap in plan.gaps) or overlay.path in plan.required_paths
            or overlay.path not in plan.optional_paths or overlay.path == plan.optional_paths[0]
            or not any(_words(alias) in query for alias in overlay.aliases)):
        return EnrichedSelection(request, plan, "unused")

    subject["input_refs"].append({"port": OVERLAY_PORT, "digest": overlay.digest})
    del subject["digest"]
    bound = ContextRequest.seal(subject)
    promoted = (overlay.path, *(path for path in plan.optional_paths if path != overlay.path))
    explanations = tuple(
        replace(row, reasons=(*row.reasons, "reviewed_optional_alias")) if row.path == overlay.path else row
        for row in plan.explanations
    )
    return EnrichedSelection(bound, replace(plan, request_digest=bound.to_document()["digest"],
                                            optional_paths=promoted, explanations=explanations),
                             "applied", overlay.digest)
