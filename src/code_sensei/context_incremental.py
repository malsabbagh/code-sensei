"""Conservative selection invalidation from authorized, pinned index impact."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from .context_contracts import ContextRequest, SelectionManifest, path_in_scope
from .context_index import IndexCache, IndexQuery, _checked_cache, _error, _validated_query
from .context_operations import _bound_grant
from .core_snapshot import _context_projection, _matches, _root, _SHA, read_context_snapshot
from .errors import CodeSenseiError
from .staged_evidence import pinned_context_objects
from .workspace import isolated_git

IMPACT = "context.index.impact.v1"


@dataclass(frozen=True)
class Revision:
    commit: str
    tree: str


@dataclass(frozen=True, repr=False)
class ImpactQuery:
    """The host authorizes both pins under their respective exact path grants."""

    base: Revision
    target: Revision
    access: IndexQuery
    base_grant: dict


@dataclass(frozen=True, repr=False)
class IndexImpact:
    """An available comparison identifies the two snapshots it actually compared."""

    base: Revision
    target: Revision
    status: str
    changed_paths: tuple[str, ...] = ()
    affected_paths: tuple[str, ...] = ()
    callers: tuple[str, ...] = ()
    tests: tuple[str, ...] = ()
    policy_ids: tuple[str, ...] = ()
    unresolved_paths: tuple[str, ...] = ()
    has_unscoped_gap: bool = False
    syntax_hits: int = 0
    base_snapshot_digest: str | None = None
    target_snapshot_digest: str | None = None


class ContextImpactClient(Protocol):
    capabilities: frozenset[str]

    def impact(self, query: ImpactQuery) -> IndexImpact: ...


class SelectionChooser(Protocol):
    def __call__(self, request: ContextRequest, *, impact: IndexImpact | None) -> list[dict]: ...


@dataclass(frozen=True, repr=False)
class SelectionRefresh:
    """An inspection result for a new plan. Prior manifest identity is retained."""

    status: str
    reasons: tuple[str, ...]
    previous_digest: str | None = None
    manifest: SelectionManifest | None = None
    changed_required_reads: tuple[str, ...] = ()
    removed_required_read_count: int = 0
    syntax_hits: int = 0
    reused_plan: bool = False

    def redacted(self) -> dict:
        return {
            "status": self.status, "reasons": list(self.reasons),
            "changed_required_reads": len(self.changed_required_reads),
            "removed_required_reads": self.removed_required_read_count,
            "syntax_hits": self.syntax_hits, "reused_plan": self.reused_plan,
        }


def _semantic_changes(previous: dict, current: dict) -> list[str]:
    reasons = [reason for fields, reason in (
        (("repo",), "repository_changed"),
        (("policy",), "policy_or_scope_changed"),
        (("read_scopes", "candidates"), "read_scope_changed"),
        (("required_reads",), "required_reads_changed"),
        (("write_scopes", "edit_targets"), "edit_scope_changed"),
        (("stage", "attempt"), "stage_or_attempt_changed"),
        (("task_digest", "acceptance_digest", "input_refs", "include_hints", "allow_partial"), "task_inputs_changed"),
        (("budget",), "budget_changed"),
        (("algorithms",), "algorithm_changed"),
    ) if any(previous[key] != current[key] for key in fields)]
    old_index, new_index = previous["index"], current["index"]
    if old_index is None or any(old_index[key] != new_index[key] for key in ("interface", "producer", "extractor")):
        reasons.append("index_identity_changed")
    return reasons


def _checked_impact(report: IndexImpact, query: ImpactQuery, allowed: set[str],
                    changed: set[str]) -> tuple[str | None, IndexImpact | None]:
    if not isinstance(report, IndexImpact) or (report.base, report.target) != (query.base, query.target):
        return "impact_pin_mismatch", None
    if report.status != "available":
        return "impact_incomplete", None
    snapshots = (report.base_snapshot_digest, report.target_snapshot_digest)
    if (any(type(digest) is not str for digest in snapshots)
            or snapshots != (query.base_grant["snapshot_digest"], query.access.grant["snapshot_digest"])):
        return "impact_snapshot_mismatch", None
    for paths in (report.changed_paths, report.affected_paths, report.callers, report.tests, report.unresolved_paths):
        if (type(paths) is not tuple or len(paths) > len(allowed)
                or any(type(path) is not str or path not in allowed for path in paths)
                or len(paths) != len(set(paths))):
            return "impact_outside_grant", None
    ids = report.policy_ids
    if (type(ids) is not tuple or len(ids) > 2048 or not all(_matches(_SHA, value) for value in ids)
            or type(report.has_unscoped_gap) is not bool or type(report.syntax_hits) is not int
            or not 0 <= report.syntax_hits <= 2**53 - 1):
        return "impact_invalid", None
    if set(report.changed_paths) != changed or not changed <= set(report.affected_paths):
        return "inventory_disagrees", None
    if report.unresolved_paths or report.has_unscoped_gap:
        return "unresolved_links", None
    return None, report


def _index_impact(
    client: ContextImpactClient | None, previous: dict, current: dict, access: IndexQuery, allowed: set[str],
    *, previous_grant: dict | None, cache: IndexCache | None, protected_roots: tuple,
) -> tuple[str | None, IndexImpact | None, set[str]]:
    if allowed != set(current["candidates"]):
        return "projection_scope_changed", None, set()
    base = Revision(previous["base_commit"], previous["base_tree"])
    target = Revision(current["base_commit"], current["base_tree"])
    repo = current["repo"]
    checkout = access.roots[repo]
    if base == target and previous["index"]["snapshot_digest"] == current["index"]["snapshot_digest"]:
        base_grant = access.grant
    else:
        if previous_grant is None:
            return "base_grant_unavailable", None, set()
        try:
            base_grant = _bound_grant(previous, checkout, previous_grant)
        except CodeSenseiError:
            return "base_grant_invalid", None, set()
    with isolated_git():
        try:
            _root(checkout, {"commit": base.commit, "tree": base.tree})
            old = pinned_context_objects(checkout, base.tree, allowed)
            new = pinned_context_objects(checkout, target.tree, allowed)
        except CodeSenseiError:
            return "base_inventory_unavailable", None, set()
    changed = {path for path in allowed if old.get(path) != new.get(path)}

    # The native comparison also supplies diagnostics for cold selection.
    if client is None:
        return "index_client_unavailable", None, changed
    features = getattr(client, "capabilities", None)
    if not isinstance(features, frozenset) or IMPACT not in features:
        return "index_client_incompatible", None, changed
    if not access.no_cache:
        if cache is None:
            return "index_cache_unconfigured", None, changed
        try:
            access = replace(access, cache=_checked_cache(cache, access.roots, protected_roots=protected_roots))
        except CodeSenseiError:
            return "index_cache_unavailable", None, changed
    query = ImpactQuery(base, target, access, base_grant)
    try:
        impact = getattr(client, "impact", None)
        if not callable(impact):
            return "impact_unavailable", None, changed
        report = impact(deepcopy(query))
    except (AttributeError, CodeSenseiError, OSError, TypeError, ValueError):
        return "impact_unavailable", None, changed
    reason, checked = _checked_impact(report, query, allowed, changed)
    return reason, checked, changed


def refresh_context_selection(
    request: ContextRequest, *, previous_request: ContextRequest, previous_manifest: SelectionManifest,
    raw: bytes | None = None, grant: dict | None = None, root: str | Path | None = None,
    previous_grant: dict | None = None,
    select: SelectionChooser | None = None, client: ContextImpactClient | None = None,
    cache: IndexCache | None = None, no_cache: bool = False, protected_roots: tuple = (),
    required_fact_ids: frozenset[str] = frozenset(), approved_rule_ids: frozenset[str] = frozenset(),
) -> SelectionRefresh:
    """Refresh with validated impact or select cold.

    A distinct prior Git revision or index snapshot requires an independently
    supplied trusted `previous_grant` for the exact prior request and scope.
    """
    current, prior = request.to_document(), previous_request.to_document()
    admitted = previous_manifest.to_document()
    if admitted["request_digest"] != prior["digest"]:
        raise _error("stale", "The prior selection belongs to a different context request.")
    previous_digest = admitted["digest"]
    if current["mode"] == "full":
        return SelectionRefresh("standalone", ("full_source_mode",), previous_digest)
    snapshot, pin, allowed = _context_projection(current, raw, grant, root)
    if snapshot["coverage"] != "complete":
        return SelectionRefresh("cold_required", ("snapshot_incomplete",), previous_digest)
    # Validate the current grant and pin before selecting or comparing revisions.
    access = _validated_query(grant, {pin["id"]: root}, cache=None, no_cache=no_cache,
                              protected_roots=protected_roots)

    def source_for(rows: list[dict]):
        if (type(rows) is not list or len(rows) > 4096 or any(
            type(row) is not dict or type(row.get("path")) is not str
            or row.get("disposition") not in ("selected", "excluded", "missing") for row in rows
        )):
            raise _error("invalid_selection", "The selector must return bounded source evidence rows.")
        paths = {row["path"] for row in rows if row["disposition"] == "selected"}
        return read_context_snapshot(
            request, raw, grant=access.grant, root=access.roots[pin["id"]], selected_paths=paths,
            required_fact_ids=required_fact_ids, approved_rule_ids=approved_rule_ids,
        )

    prior_ready = admitted["outcome"] == "ready"
    if prior_ready and current["digest"] == prior["digest"]:
        source = source_for(admitted["evidence"])
        verified = SelectionManifest(admitted, request=request, inventory=source.inventory)
        return SelectionRefresh("reused", ("same_request",), previous_digest, verified, reused_plan=True)

    reasons = _semantic_changes(prior, current)
    if not prior_ready:
        reasons.append("prior_coverage_incomplete")
    footprint = set()
    impact = None
    if not reasons:
        reason, impact, footprint = _index_impact(
            client, prior, current, access, allowed, previous_grant=previous_grant,
            cache=cache, protected_roots=protected_roots,
        )
        if reason:
            reasons.append(reason)
    if impact is not None:
        reasons.append("authorized_impact" if impact.affected_paths else "unchanged_scoped_inventory")

    old_reads, new_reads = set(prior["required_reads"]), set(current["required_reads"])
    changes = tuple(sorted(scope for scope in new_reads if any(path_in_scope(path, scope) for path in allowed)
                           and (scope not in old_reads or any(path_in_scope(path, scope) for path in footprint))))
    diagnostics = {"changed_required_reads": changes, "removed_required_read_count": len(old_reads - new_reads),
                   "syntax_hits": impact.syntax_hits if impact is not None else 0}
    if select is None:
        return SelectionRefresh("recompute_required" if impact is not None else "cold_required",
                                tuple(reasons), previous_digest, **diagnostics)
    # The chooser receives only current task inputs and validated invalidation
    # hints. The product independently reopens selected blobs and checks coverage.
    rows = select(request, impact=impact)
    source = source_for(rows)
    proposed = SelectionManifest.seal(rows, request=request, inventory=source.inventory)
    if proposed.to_document()["outcome"] != "ready":
        return SelectionRefresh("not_ready", tuple(reasons + ["selection_coverage_incomplete"]),
                                previous_digest, **diagnostics)
    return SelectionRefresh("refreshed" if impact is not None else "cold_selected",
                            tuple(reasons), previous_digest, proposed, **diagnostics)
