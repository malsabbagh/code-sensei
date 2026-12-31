"""Code-owned authorization and native evidence checks at the offline K4 boundary."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from typing import TYPE_CHECKING, Any, Protocol

from .context_contracts import ContextRequest, PinnedInventory, path_in_scope
from .errors import CodeSenseiError

if TYPE_CHECKING:
    from .core_snapshot import ContextSnapshot

RANKING_CAPABILITY = "sensei.core.rank/1"
_PROFILES = {
    "bug": "bug", "bug-fix": "bug", "feature": "feature", "refactor": "refactor",
    "regression": "regression", "architecture": "architecture_repair", "architecture-repair": "architecture_repair",
    "performance": "performance",
}
_ROLES = {"ImplementationPlanner": "planning", "Coder": "implementation", "SelfReviewer": "review"}
_ADVISORY_ROLES = frozenset((*_ROLES.values(), "test_design"))
_SCORES = frozenset({"explicit", "symbol", "dependency", "test", "applicability", "lexical", "history"})
_GAPS = frozenset({
    "mandatory_unavailable", "binary", "invalid_utf8", "unsupported_language", "unsupported_type", "symlink",
    "submodule", "blob_unavailable", "unmapped_module", "parse_limit", "invalid_syntax", "byte_limit",
    "fact_limit", "graph_limit", "file_limit", "unavailable_document_target", "unavailable_document",
    "unavailable_scope", "invalid_pin", "invalid_tree", "git_unavailable", "ambiguous_import",
    "unresolved_import", "ambiguous_call", "unresolved_call", "ambiguous_module", "ambiguous_symbol",
    "dynamic_reference", "missing_peer",
})
_SHA = re.compile(r"[0-9a-f]{64}")
_SYMBOL = re.compile(r"(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*", re.ASCII)


def _refuse(code: str, message: str) -> None:
    raise CodeSenseiError(code, message, effect_outcome="not_sent")


def _invalid_reply() -> None:
    _refuse("context_ranking_invalid", "The ranker result failed the local ranking contract.")


def _sha(value: object) -> bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _identity(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class NativeReference:
    """An approved rule or verified diagnostic bound to a complete native file."""

    id: str
    path: str
    source_sha256: str


@dataclass(frozen=True)
class TaskSignals:
    category: str
    task: str
    acceptance: tuple[str, ...]
    target_paths: tuple[str, ...] = ()
    qualified_symbols: tuple[str, ...] = ()
    diagnostics: tuple[NativeReference, ...] = ()
    required_rule_ids: tuple[str, ...] = ()
    advisory_role: str | None = None


@dataclass(frozen=True)
class Candidate:
    id: str
    path: str
    blob: str
    evidence_digest: str


@dataclass(frozen=True)
class RankInput:
    """Revision-bound arguments for a local adapter to K4. Contains no source bodies."""

    request_digest: str
    graph_identity: str
    profile: str
    role: str
    task: str
    acceptance: tuple[str, ...]
    paths: tuple[str, ...]
    symbols: tuple[str, ...]
    failure_paths: tuple[str, ...]
    finding_ids: tuple[str, ...]
    mandatory_ids: tuple[str, ...]
    candidates: tuple[Candidate, ...]
    max_optional: int


class Ranker(Protocol):
    capability: str

    def rank(self, request: RankInput) -> Mapping[str, Any]:
        """Return the K4 Ranking.to_dict() structure."""


@dataclass(frozen=True, order=True)
class Gap:
    code: str
    path: str = ""
    required: bool = False


@dataclass(frozen=True)
class Explanation:
    path: str
    disposition: str
    reasons: tuple[str, ...]
    confidence: str
    rank: int | None = None
    reference: str | None = None


@dataclass(frozen=True)
class SelectionPlan:
    request_digest: str
    mode: str
    profile: str | None
    role: str | None
    ranking_input_digest: str | None
    required_paths: tuple[str, ...]
    optional_paths: tuple[str, ...]
    new_targets: tuple[str, ...]
    explanations: tuple[Explanation, ...]
    gaps: tuple[Gap, ...]

    @property
    def identity(self) -> str:
        return _identity(asdict(self))

    def redacted(self) -> dict:
        return {
            "mode": self.mode, "profile": self.profile, "role": self.role,
            "required": len(self.required_paths), "optional": len(self.optional_paths),
            "new_targets": len(self.new_targets), "gaps": sorted({gap.code for gap in self.gaps}),
            "hold": any(gap.required for gap in self.gaps),
        }


def _required(subject: dict, inventory: PinnedInventory) -> tuple[dict[str, set[str]], set[Gap]]:
    obligations, gaps = {}, set()
    for scope in subject["required_reads"]:
        paths = [path for path in inventory.files if path_in_scope(path, scope)]
        if not paths:
            gaps.add(Gap("required_read_unavailable", scope, True))
        for path in paths:
            obligations.setdefault(path, set()).add("required_read")
    for edit in subject["edit_targets"]:
        if edit["operation"] != "create":
            obligations.setdefault(edit["path"], set()).add("edit_baseline")
    return obligations, gaps


def _native_candidates(subject: dict, inventory: PinnedInventory, sources: Sequence[Mapping]) -> dict[str, Candidate]:
    paths = set(subject["candidates"])
    by_path = {}
    for source in sources:
        path = source["path"]
        if path not in paths:
            continue
        content = source["content"].encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()
        pin = inventory.files.get(path)
        if path in by_path or pin is None or (pin.sha256, pin.bytes) != (sha, len(content)) or source["sha256"] != sha:
            _refuse("context_source_mismatch", "Candidate source differs from the complete native pin.")
        oid = hashlib.sha1(usedforsecurity=False) if len(inventory.commit) == 40 else hashlib.sha256()
        oid.update(f"blob {len(content)}\0".encode())
        oid.update(content)
        blob = oid.hexdigest()
        # The K4 file id uses the ASCII JSON spelling of [path, blob].
        identifier = hashlib.sha256(json.dumps([path, blob], ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
        by_path[path] = Candidate(identifier, path, blob, sha)
    return by_path


def _references(rows: Sequence[NativeReference], candidates: dict[str, Candidate]) -> dict[str, NativeReference]:
    result = {}
    for row in rows:
        candidate = candidates.get(row.path)
        if (not _sha(row.id) or row.id in result or candidate is None
                or candidate.evidence_digest != row.source_sha256):
            _refuse("context_reference_invalid", "An approved rule or diagnostic lacks its current native pin.")
        result[row.id] = row
    return result


def _signal_text(values: tuple[str, ...]) -> bool:
    return (type(values) is tuple and len(values) <= 128 and
            all(type(value) is str and 0 < len(value) <= 512 for value in values))


def _reply_rows(row_group: Any, allowed: dict[str, Candidate], required_ids: set[str], *, required: bool):
    if not isinstance(row_group, (list, tuple)) or len(row_group) > len(allowed):
        _invalid_reply()
    previous = None
    for position, row in enumerate(row_group, 1):
        if not isinstance(row, Mapping) or set(row) != {
            "id", "path", "blob", "evidence_digest", "status", "scores", "reasons", "related_ids",
        } or not _sha(row["id"]):
            _invalid_reply()
        key = row["id"]
        candidate = allowed.get(key)
        if candidate is None or ((key in required_ids) != required) or (
            row["path"], row["blob"], row["evidence_digest"]
        ) != (candidate.path, candidate.blob, candidate.evidence_digest):
            _invalid_reply()
        scores, reasons, related = row["scores"], row["reasons"], row["related_ids"]
        status = row["status"]
        if (not isinstance(scores, Mapping) or set(scores) != _SCORES
                or any(type(score) is not int or not 0 <= score <= 10_000 for score in scores.values())
                or not isinstance(related, (list, tuple)) or len(related) > 64
                or any(not _sha(peer) or peer not in allowed or peer == key for peer in related)
                or len(set(related)) != len(related) or status not in ("covered", "incomplete", "unsupported")):
            _invalid_reply()
        expected = {name for name in _SCORES if scores[name]}
        if required:
            expected.add("required")
        if status != "covered":
            expected.add("incomplete_coverage")
        if (not isinstance(reasons, (list, tuple)) or any(type(reason) is not str for reason in reasons)
                or len(reasons) != len(expected) or set(reasons) != expected
                or (not required and not sum(scores.values()))):
            _invalid_reply()
        order = (-sum(scores.values()), candidate.path, key)
        if previous is not None and order <= previous:
            _invalid_reply()
        previous = order
        yield key, Explanation(candidate.path, "required" if required else "ranked", tuple(sorted(expected)),
                               "corroborated_source" if status == "covered" else "incomplete_graph",
                               position, _identity({"id": key, "scores": dict(scores), "related": sorted(related)}))


def _validated_reply(profile: RankInput, reply: Mapping) -> tuple[tuple[str, ...], list[Explanation], set[Gap]]:
    if (not isinstance(reply, Mapping) or set(reply) != {
        "version", "role", "profile", "graph_identity", "required", "optional", "exclusions", "gaps", "ordered_ids",
    } or type(reply["version"]) is not int or reply["version"] != 1
            or (reply["role"], reply["profile"], reply["graph_identity"]) != (
                profile.role, profile.profile, profile.graph_identity)):
        _invalid_reply()
    allowed = {candidate.id: candidate for candidate in profile.candidates}
    required = set(profile.mandatory_ids)
    known = list(_reply_rows(reply["required"], allowed, required, required=True))
    optional = list(_reply_rows(reply["optional"], allowed, required, required=False))
    ordered = [key for key, _ in known + optional]
    if (not isinstance(reply["ordered_ids"], (list, tuple)) or list(reply["ordered_ids"]) != ordered
            or len(ordered) != len(set(ordered))
            or {key for key, _ in known} != required or len(optional) > profile.max_optional):
        _invalid_reply()
    by_id = dict(known + optional)
    if not isinstance(reply["exclusions"], (list, tuple)) or len(reply["exclusions"]) > len(allowed):
        _invalid_reply()
    for row in reply["exclusions"]:
        if (not isinstance(row, Mapping) or set(row) != {"id", "reason"} or not _sha(row["id"])
                or row["id"] not in allowed or row["id"] in by_id or row["reason"] not in ("no_relevance", "optional_limit")):
            _invalid_reply()
        by_id[row["id"]] = Explanation(allowed[row["id"]].path, "excluded", (row["reason"],), "unranked")
    if by_id.keys() != allowed.keys():
        _invalid_reply()
    gaps = set()
    if not isinstance(reply["gaps"], (list, tuple)) or len(reply["gaps"]) > 128:
        _invalid_reply()
    for row in reply["gaps"]:
        if (not isinstance(row, Mapping) or set(row) != {"code", "file", "fact"}
                or type(row["code"]) is not str or row["code"] not in _GAPS
                or type(row["file"]) is not str or (row["file"] and row["file"] not in allowed)
                or (row["fact"] != "" and not _sha(row["fact"]))):
            _invalid_reply()
        # Fact identifiers from a ranker are diagnostic only. The local reader
        # supplies separately corroborated rule/diagnostic evidence.
        path = allowed[row["file"]].path if row["file"] else ""
        gaps.add(Gap(row["code"], path, row["code"] == "mandatory_unavailable" and row["file"] in required))
    return tuple(explanation.path for _, explanation in optional), list(by_id.values()), gaps


def select_context(
    request: ContextRequest, inventory: PinnedInventory, *, signals: TaskSignals | None = None,
    sources: Sequence[Mapping] = (), approved_rules: Sequence[NativeReference] = (),
    graph_identity: str | None = None, ranker: Ranker | None = None,
) -> SelectionPlan:
    """Return a local ranking proposal. The native preflight still owns admission."""
    subject = request.to_document()
    if (inventory.repo, inventory.commit, inventory.tree) != (subject["repo"], subject["base_commit"], subject["base_tree"]):
        _refuse("context_subject_mismatch", "The inventory differs from the pinned request subject.")
    obligations, gaps = _required(subject, inventory)
    targets = tuple(edit["path"] for edit in subject["edit_targets"] if edit["operation"] == "create")
    if any(path == target or path.startswith(target + "/") or target.startswith(path + "/")
           for target in targets for path in inventory.files):
        _refuse("context_false_new_file", "A create target conflicts with the pinned inventory.")
    if subject["mode"] == "full":
        paths = sorted(path for path in inventory.files if any(
            path_in_scope(path, scope) for scope in subject["read_scopes"] + subject["write_scopes"]))
        gaps.update(Gap("required_read_unavailable", path, True) for path in set(paths) | obligations.keys()
                    if inventory.files.get(path) is None)
        return SelectionPlan(subject["digest"], "full", None, None, None, tuple(paths), (), targets, (),
                             tuple(sorted(gaps)))

    if ranker is None:
        _refuse("context_ranker_unavailable", "Selected mode requires an explicitly supplied local ranker.")
    if getattr(ranker, "capability", None) != RANKING_CAPABILITY or not callable(getattr(ranker, "rank", None)):
        _refuse("context_ranker_incompatible", "The configured ranker lacks the required ranking capability.")
    if signals is None or type(signals.category) is not str or signals.category not in _PROFILES or not _sha(graph_identity):
        _refuse("context_profile_invalid", "Selected mode needs a supported task category and pinned graph identity.")
    role = _ROLES.get(subject["stage"], signals.advisory_role)
    if (role not in _ADVISORY_ROLES or (signals.advisory_role is not None and role != signals.advisory_role)
            or type(signals.task) is not str or not 0 < len(signals.task) <= 8192
            or not all(_signal_text(values) for values in (signals.acceptance, signals.target_paths,
                                                            signals.qualified_symbols, signals.required_rule_ids))
            or len(signals.diagnostics) > 128
            or not all(_SYMBOL.fullmatch(symbol) for symbol in signals.qualified_symbols)):
        _refuse("context_profile_invalid", "Task signals or stage role violate the local profile limits.")
    paths = set(subject["candidates"])
    if not set(signals.target_paths) <= paths | set(targets):
        _refuse("context_scope_denied", "A task signal names a target outside approved candidates or edits.")
    refs = {row["port"]: row["digest"] for row in subject["input_refs"]}
    if "ranking.graph" in refs and refs["ranking.graph"] != graph_identity:
        _refuse("context_subject_mismatch", "The ranking graph differs from the pinned input reference.")

    candidates = _native_candidates(subject, inventory, sources)
    rules = _references(approved_rules, candidates)
    diagnostics = _references(signals.diagnostics, candidates)
    for identifier in set(signals.required_rule_ids):
        rule = rules.get(identifier)
        if rule is None:
            gaps.add(Gap("approved_rule_unavailable", required=True))
        else:
            obligations.setdefault(rule.path, set()).add("approved_rule")
    explanations = [Explanation(path, "unavailable", ("source_unavailable",), "unverified")
                    for path in sorted(paths - candidates.keys())]
    gaps.update(Gap("candidate_unavailable", path, path in obligations) for path in paths - candidates.keys())
    gaps.update(Gap("required_source_unavailable", path, True) for path in obligations.keys() - candidates.keys())
    profile = RankInput(
        subject["digest"], graph_identity, _PROFILES[signals.category], role, signals.task,
        tuple(sorted(set(signals.acceptance))), tuple(sorted((set(signals.target_paths) | set(subject["include_hints"])) & paths)),
        tuple(sorted(set(signals.qualified_symbols))), tuple(sorted({row.path for row in diagnostics.values()})),
        tuple(sorted({candidates[row.path].id for row in diagnostics.values()})),
        tuple(sorted(candidates[path].id for path in obligations.keys() & candidates.keys())),
        tuple(candidates[path] for path in sorted(candidates)),
        min(1024, max(0, subject["budget"]["max_evidence_items"] - len(obligations) - len(targets))),
    )
    optional = ()
    if not any(gap.required for gap in gaps):
        try:
            reply = ranker.rank(profile)
        except (ImportError, OSError, TypeError, ValueError):
            _refuse("context_ranker_unavailable", "The configured local ranker could not produce a result.")
        optional, ranked, rank_gaps = _validated_reply(profile, reply)
        explanations.extend(replace(row, reasons=tuple(sorted(set(row.reasons) | obligations.get(row.path, set()))))
                            for row in ranked)
        gaps.update(rank_gaps)
    private_identity = _identity({"profile": asdict(profile), "obligations": sorted(
        (path, sorted(kinds)) for path, kinds in obligations.items()),
        "rules": sorted((row.id, row.path, row.source_sha256) for row in rules.values()),
        "diagnostics": sorted((row.id, row.path, row.source_sha256) for row in diagnostics.values())})
    return SelectionPlan(subject["digest"], "selected", profile.profile, profile.role, private_identity,
                         tuple(sorted(obligations)), optional, targets,
                         tuple(sorted(explanations, key=lambda row: row.path)), tuple(sorted(gaps)))


def select_snapshot_context(
    request: ContextRequest, snapshot: ContextSnapshot, *, signals: TaskSignals,
    graph_identity: str, ranker: Ranker,
) -> SelectionPlan:
    """Use the native snapshot reader's approved rule channel, excluding advisory facts."""
    rules = tuple(NativeReference(row["id"], row["path"], row["evidence_digest"])
                  for row in snapshot.approved_rules)
    return select_context(request, snapshot.inventory, signals=signals, sources=snapshot.sources,
                          approved_rules=rules, graph_identity=graph_identity, ranker=ranker)
