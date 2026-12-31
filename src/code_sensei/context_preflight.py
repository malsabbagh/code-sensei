"""Complete-file coverage and wire sizing before ordinary stage admission."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from fractions import Fraction

from .context_contracts import ContextRequest, PinnedInventory, SelectionManifest, path_in_scope
from .context_profiles import SelectionPlan
from .errors import CodeSenseiError
from .sanitization import SanitizationSession
from .staged_evidence import COMPACT_SOURCE_COVERAGE, StageInputBudget, capacity_error
from .validation import MAX_DOCUMENT_BYTES, digest, stage_projection_digest, stage_wire_bytes

_SHA = re.compile(r"[a-f0-9]{64}")
_MAX_PROBES = 64
_REMEDIATION = {
    "scope_denied": "review_original_read_scope",
    "missing": "supply_required_evidence",
    "ambiguous": "disambiguate_required_evidence",
    "contradiction": "reconcile_conflicting_requirements",
    "stale": "refresh_pinned_evidence",
    "unsupported": "supply_supported_complete_source",
    "capacity": "review_stage_budget",
    "sanitization": "review_local_sanitization_policy",
    "projection": "rebuild_native_stage_projection",
}
Projection = Callable[[list[dict[str, str]], tuple[str, ...], SanitizationSession, StageInputBudget], dict]
Frame = Callable[[dict], bytes]


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _refuse(code: str, message: str, *, action: str = "rebuild_stage_preflight") -> None:
    raise CodeSenseiError(code, message, effect_outcome="not_sent", recovery=[{"action": action}])


@dataclass(frozen=True)
class Obligation:
    """Host-verified requirement and its eligible whole-file alternatives."""

    id: str
    paths: tuple[str, ...]
    quality: str = "verified"


@dataclass(frozen=True)
class Coverage:
    id: str
    quality: str
    evidence_id: str | None


@dataclass(frozen=True)
class ExistingFix:
    request_digest: str
    commit: str
    tree: str
    receipt_digest: str


@dataclass(frozen=True)
class StagePacket:
    """Caller-owned native envelope builder and exact route renderer."""

    route: str
    budget: StageInputBudget
    project: Projection
    render: Frame
    advisory: bool = False
    provisional: bool = False
    max_file_bytes: int = MAX_DOCUMENT_BYTES


@dataclass(frozen=True)
class Sizing:
    source_bytes: int
    max_source_bytes: int
    input_bytes: int | None
    max_input_bytes: int
    envelope_bytes: int | None
    evidence_items: int
    max_evidence_items: int
    max_file_bytes: int


@dataclass(frozen=True)
class Preflight:
    """A ready preview identifies its manifest and retains selector provenance."""

    request_digest: str
    selection_digest: str
    stage: str
    route: str
    status: str
    coverage: tuple[Coverage, ...]
    selected: tuple[str, ...]
    new_targets: tuple[str, ...]
    omitted: tuple[tuple[str, str], ...]
    reasons: tuple[str, ...]
    sizing: Sizing
    wire_digest: str | None
    manifest: SelectionManifest | None
    token_estimate: tuple[str, int] | None = None
    failure_bytes: tuple[int, int] | None = None
    selector_digest: str | None = None

    def redacted(self) -> dict:
        return {
            "stage": self.stage, "status": self.status, "coverage": len(self.coverage),
            "selected": len(self.selected), "new_targets": len(self.new_targets),
            "omitted": len(self.omitted), "reasons": list(self.reasons),
            "remediation": [_REMEDIATION[reason] for reason in self.reasons],
            "sizing": asdict(self.sizing),
            "token_estimate": None if self.token_estimate is None else {
                "estimator": self.token_estimate[0], "tokens": self.token_estimate[1],
            },
            "failure_bytes": self.failure_bytes,
        }


@dataclass(frozen=True)
class FinalPacket:
    envelope: dict
    wire: bytes


def _check_packet(subject: dict, packet: StagePacket) -> int:
    if (type(packet.route) is not str or not packet.route
            or type(packet.budget.framing_bytes) is not int or packet.budget.framing_bytes < 0
            or packet.budget.lower_bound
            or type(packet.max_file_bytes) is not int or not 1 <= packet.max_file_bytes <= MAX_DOCUMENT_BYTES):
        _refuse("context_packet_invalid", "An exact route, complete-file limit and stage budget are required.")
    cap = packet.budget.max_input_bytes
    if cap is not None and (type(cap) is not int or cap < 1):
        _refuse("context_packet_invalid", "The stage wire limit is invalid.")
    limit = subject["budget"]["max_input_bytes"]
    return min(limit, cap) if cap is not None else limit


def _verify_pages(envelope: dict, snippets: list[dict[str, str]], subject: dict, advisory: bool) -> None:
    stage = subject["stage"]
    try:
        if (envelope["stage"] != stage or envelope["subject"]["repo"] != subject["repo"]
                or envelope["subject"]["base"] != subject["base_commit"]
                or stage_projection_digest({key: value for key, value in envelope.items()
                                            if key != "request_digest"}) != envelope["request_digest"]):
            raise ValueError
        payload = envelope["payload"]
        if stage == "Coder" and not advisory and subject["mode"] == "selected":
            if set(payload["writable_outputs"]) != {row["path"] for row in subject["edit_targets"]}:
                raise ValueError
        if advisory:
            parts = payload["projected_reads"].get("source.snippets", [])
        else:
            port = "source_snippets" if stage == "ImplementationPlanner" else "read_context"
            parts = payload.get(port, [])
        if not snippets and not parts and "source_coverage" not in payload:
            return
        coverage = payload["source_coverage"]
        entries = coverage["entries"]
        compact = coverage.get("encoding") == COMPACT_SOURCE_COVERAGE
        if "encoding" in coverage and not compact:
            raise ValueError
        if (coverage["complete"] is not True or coverage["files"] != len(snippets) or len(entries) != len(snippets)
                or digest(coverage) != coverage["digest"]):
            raise ValueError
        cursor, projected_bytes = 0, 0
        for row, entry in zip(snippets, entries, strict=True):
            stop = entry["stop"]
            if (entry["start"] != cursor or type(stop) is not int or not cursor < stop <= len(parts)
                    or entry["source_sha256"] != row["sha256"]):
                raise ValueError
            raw = bytearray()
            for piece in parts[cursor:stop]:
                content = piece["content"].encode("utf-8")
                if piece["path"] != row["path"] or _hash(content) != piece["sha256"]:
                    raise ValueError
                raw.extend(content)
            # The marked encoding inherits the source hash only when the explicit
            # projected hash is absent. The actual concatenated bytes must match.
            projected = (entry["source_sha256"] if compact and "projected_sha256" not in entry
                         else entry["projected_sha256"])
            if (projected != _hash(raw) or entry["bytes"] != len(raw)
                    or (compact and "projected_sha256" in entry and projected == entry["source_sha256"])):
                raise ValueError
            cursor = stop
            projected_bytes += len(raw)
        if cursor != len(parts) or projected_bytes != coverage["source_bytes"]:
            raise ValueError
    except (TypeError, ValueError, KeyError, AttributeError):
        _refuse("context_projection_mismatch", "The native stage projection changed its subject or whole-file coverage.")


def _project(
    subject: dict, packet: StagePacket, session: SanitizationSession, rows: list[dict[str, str]],
    new_targets: tuple[str, ...], limit: int,
) -> tuple[FinalPacket, int]:
    budget = replace(packet.budget, max_input_bytes=limit)
    envelope = packet.project([dict(row) for row in rows], new_targets, session, budget)
    _verify_pages(envelope, rows, subject, packet.advisory)
    budget.require(subject["stage"], envelope)
    envelope_size = len(stage_wire_bytes(envelope))
    wire = packet.render(envelope)
    if type(wire) is not bytes or len(wire) < envelope_size + budget.framing_bytes:
        _refuse("context_projection_mismatch", "The route renderer omitted the complete packet or framing.")
    if len(wire) > limit:
        raise capacity_error("max_input_bytes", len(wire), limit, stage=subject["stage"])
    return FinalPacket(envelope, wire), envelope_size


def _native_rows(
    inventory: PinnedInventory, sources: Sequence[Mapping], authorized: set[str], max_file_bytes: int,
) -> tuple[dict[str, dict[str, str]], dict[str, tuple[str, int | None]]]:
    rows, absent = {}, {}
    for value in sources:
        path = value["path"]
        if path not in authorized:
            continue
        if path in rows or path in absent:
            _refuse("context_source_mismatch", "The local source inventory repeats a selected path.")
        try:
            raw = value["content"].encode("utf-8")
        except (UnicodeError, AttributeError):
            absent[path] = ("unsupported", None)
            continue
        pin = inventory.files.get(path)
        if pin is None or len(raw) != pin.bytes or _hash(raw) != pin.sha256 or value["sha256"] != pin.sha256:
            absent[path] = ("stale", None)
        elif b"\x00" in raw:
            absent[path] = ("unsupported", None)
        elif len(raw) > max_file_bytes:
            absent[path] = ("capacity", len(raw))
        else:
            rows[path] = {"path": path, "content": value["content"], "sha256": pin.sha256}
    return rows, absent


def _native_requirements(subject: dict, inventory: PinnedInventory, plan: SelectionPlan) -> tuple[set[str], set[str]]:
    required, reasons = set(plan.required_paths), set()
    for scope in subject["required_reads"]:
        matches = {path for path in inventory.files if path_in_scope(path, scope)}
        if not matches:
            reasons.add("missing")
        required.update(matches)
    required.update(row["path"] for row in subject["edit_targets"] if row["operation"] != "create")
    if subject["mode"] == "full":
        required.update(path for path in inventory.files if any(
            path_in_scope(path, scope) for scope in subject["read_scopes"] + subject["write_scopes"]))
    for gap in plan.gaps:
        if gap.required:
            reasons.add("missing")
    return required, reasons


def _manifest(subject: dict, request: ContextRequest, inventory: PinnedInventory,
              rows: dict[str, dict], picked: set[str], authorized: set[str]) -> SelectionManifest:
    targets = {row["path"] for row in subject["edit_targets"] if row["operation"] != "create"}
    evidence = []
    for path in sorted(authorized):
        selected = path in picked
        reason = ("edit_baseline" if path in targets else
                  "required_read" if any(path_in_scope(path, scope) for scope in subject["required_reads"]) else
                  "full_inventory" if subject["mode"] == "full" else "selected_for_task")
        evidence.append({
            "path": path, "sha256": rows[path]["sha256"] if selected else None,
            "bytes": inventory.files[path].bytes if selected else 0, "origin": "observed",
            "provenance": "pinned_git", "confidence": "exact", "reference_digest": None,
            "reason": reason if selected else "not_selected", "coverage": "complete" if selected else "omitted",
            "disposition": "selected" if selected else "excluded",
        })
    return SelectionManifest.seal(evidence, request=request, inventory=inventory)


def _fit_shared_coverage(
    required: set[str], alternatives: Mapping[str, set[str]], inventory: PinnedInventory, limit: int,
) -> tuple[set[str], int] | None:
    """Try a cover by lowest source bytes per newly covered obligation."""
    picked = required.copy()
    size = sum(inventory.files[path].bytes for path in picked)
    if size > limit:
        return None

    coverage_by_path: dict[str, set[str]] = {}
    for identifier, paths in alternatives.items():
        if paths.isdisjoint(required):
            for path in paths:
                coverage_by_path.setdefault(path, set()).add(identifier)

    # Each pass consumes a path from the accounted native inventory. Updating
    # its neighbors visits each covered obligation's alternatives only once.
    while coverage_by_path:
        affordable = (path for path in coverage_by_path if inventory.files[path].bytes <= limit - size)
        path = min(affordable, key=lambda item: (
            Fraction(inventory.files[item].bytes, len(coverage_by_path[item])),
            inventory.files[item].bytes, item,
        ), default=None)
        if path is None:
            return None
        size += inventory.files[path].bytes
        picked.add(path)
        for identifier in coverage_by_path.pop(path):
            for other in alternatives[identifier] & coverage_by_path.keys():
                remaining = coverage_by_path[other]
                remaining.remove(identifier)
                if not remaining:
                    del coverage_by_path[other]
    return picked, size


def preflight_context(
    request: ContextRequest, inventory: PinnedInventory, plan: SelectionPlan, *, sources: Sequence[Mapping],
    packet: StagePacket, sanitizer: SanitizationSession, obligations: Sequence[Obligation] = (),
    fix: ExistingFix | None = None, verify_fix: Callable[[ExistingFix], bool] | None = None,
    estimate_tokens: tuple[str, Callable[[bytes], int]] | None = None,
) -> Preflight:
    """Reserve mandatory inputs and fit optional files under the exact native renderer."""
    subject = request.to_document()
    mode = subject["mode"]
    if ((subject["digest"], mode) != (plan.request_digest, plan.mode)
            or (subject["repo"], subject["base_commit"], subject["base_tree"]) != (
                inventory.repo, inventory.commit, inventory.tree)):
        _refuse("context_preflight_subject", "The request, selection and native inventory do not share a pin.")
    limit = _check_packet(subject, packet)
    max_source, max_items = (subject["budget"][key] for key in ("max_source_bytes", "max_evidence_items"))
    targets = tuple(row["path"] for row in subject["edit_targets"] if row["operation"] == "create")
    if plan.new_targets != targets or any(path == target or path.startswith(target + "/") or target.startswith(path + "/")
                                          for path in inventory.files for target in targets):
        _refuse("context_false_new_file", "The plan does not preserve verified new-target absence.")
    required, reasons = _native_requirements(subject, inventory, plan)
    authorized = set(subject["candidates"]) if mode == "selected" else {
        path for path in inventory.files if any(
            path_in_scope(path, scope) for scope in subject["read_scopes"] + subject["write_scopes"])
    }
    if not required <= authorized or not set(plan.optional_paths) <= authorized or (mode == "full" and plan.optional_paths):
        reasons.add("scope_denied")
    rows, absent = _native_rows(inventory, sources, authorized, packet.max_file_bytes)
    native_required = required.copy()
    alternatives: dict[str, set[str]] = {}
    coverage = []
    identifiers = set()
    for obligation in obligations:
        if (type(obligation.id) is not str or not _SHA.fullmatch(obligation.id) or obligation.id in identifiers
                or obligation.quality not in ("verified", "missing", "ambiguous", "contradiction", "stale", "unsupported")
                or len(set(obligation.paths)) != len(obligation.paths)):
            _refuse("context_obligation_invalid", "The native coverage obligations are ill-formed.")
        identifiers.add(obligation.id)
        acceptable = set(obligation.paths) & authorized
        available = acceptable & rows.keys()
        quality, evidence_id = obligation.quality, None
        if quality == "verified":
            if available:
                alternatives[obligation.id] = available
                path = min(available, key=lambda item: (item not in required, inventory.files[item].bytes, item))
                required.add(path)
                evidence_id = digest({"path": path, "sha256": rows[path]["sha256"]})
            elif not acceptable and obligation.paths:
                quality = "scope_denied"
            else:
                quality = next((state for state in ("stale", "unsupported", "capacity")
                                if any(absent.get(path, ("missing",))[0] == state for path in acceptable)), "missing")
        if quality != "verified":
            reasons.add(quality)
        coverage.append(Coverage(obligation.id, quality, evidence_id))

    picked = required & rows.keys()
    for path in required - picked:
        if path in authorized:
            reasons.add(absent.get(path, ("missing",))[0])
    failures = [(size, packet.max_file_bytes) for path, (reason, size) in absent.items()
                if path in required and reason == "capacity" and size is not None]
    failure = max(failures, default=None)
    omitted = {row.path: row.reasons[0] for row in plan.explanations
               if row.disposition in ("excluded", "unavailable") and row.reasons}
    source_size = sum(inventory.files[path].bytes for path in picked)
    # CE01 bounds the entire accounted candidate inventory. Create markers also
    # reserve capacity even though they carry no source bytes.
    if len(authorized) + len(targets) > max_items:
        reasons.add("capacity")
    if source_size > max_source and not reasons:
        shared = _fit_shared_coverage(native_required, alternatives, inventory, max_source)
        if shared is not None:
            picked, source_size = shared
            for index, row in enumerate(coverage):
                path = min(alternatives[row.id] & picked, key=lambda item: (inventory.files[item].bytes, item))
                coverage[index] = replace(row, evidence_id=digest({"path": path, "sha256": rows[path]["sha256"]}))
    if source_size > max_source:
        reasons.add("capacity")
        failure = (source_size, max_source)

    final, envelope_size, estimated, manifest = None, None, None, None
    status = "hold"
    if not reasons:
        observed_fix = (fix is not None and verify_fix is not None and _SHA.fullmatch(fix.receipt_digest)
                        and (fix.request_digest, fix.commit, fix.tree) == (
                            subject["digest"], inventory.commit, inventory.tree)
                        and verify_fix(fix) is True)
        if observed_fix:
            status = "no_change"
        else:
            def project(paths: set[str]):
                return _project(subject, packet, sanitizer.preview_copy(), [rows[path] for path in sorted(paths)],
                                targets, limit)

            try:
                final, envelope_size = project(picked)
            except CodeSenseiError as error:
                if error.code == "stage_input_capacity":
                    reasons.add("capacity")
                    if error.recovery:
                        details = error.recovery[0]
                        failure = (details["required_bytes"], details["allowed_bytes"])
                else:
                    reasons.add("sanitization" if error.code.startswith("sanitization_") or error.code == "sensitive_input" else "projection")

            if final is not None:
                for index, path in enumerate(plan.optional_paths):
                    if path in picked:
                        continue
                    if index >= _MAX_PROBES:
                        omitted[path] = "probe_limit"
                    elif path not in rows:
                        omitted[path] = absent.get(path, ("missing",))[0]
                    elif source_size + inventory.files[path].bytes > max_source:
                        omitted[path] = "source_capacity"
                    else:
                        candidate_paths = picked | {path}
                        try:
                            candidate, candidate_size = project(candidate_paths)
                        except CodeSenseiError as error:
                            if error.code == "stage_input_capacity":
                                omitted[path] = "wire_capacity"
                                continue
                            reasons.add("sanitization" if error.code.startswith("sanitization_") or error.code == "sensitive_input" else "projection")
                            final, envelope_size = None, None
                            break
                        final, envelope_size = candidate, candidate_size
                        source_size += inventory.files[path].bytes
                        picked = candidate_paths

            if final is not None:
                manifest = _manifest(subject, request, inventory, rows, picked, authorized)
                manifest.require_ready()
                status = "provisional" if packet.provisional else "ready"
                if estimate_tokens is not None:
                    name, estimator = estimate_tokens
                    value = estimator(final.wire)
                    if type(name) is not str or not name or type(value) is not int or value < 0:
                        _refuse("context_estimator_invalid", "The token estimator returned an invalid estimate.")
                    estimated = (name, value)

    if status in ("hold", "no_change"):
        # No packet was built for an authorized stage dispatch.
        final, envelope_size = None, None
    omitted.update((path, "not_selected") for path in authorized - picked - omitted.keys())
    selector_digest = plan.identity
    selection_digest = manifest.to_document()["digest"] if manifest is not None else selector_digest
    return Preflight(subject["digest"], selection_digest, subject["stage"], packet.route, status,
                     tuple(sorted(coverage, key=lambda row: row.id)), tuple(sorted(picked)), targets,
                     tuple(sorted((path, reason) for path, reason in omitted.items() if path not in picked)),
                     tuple(sorted(reasons)), Sizing(source_size, max_source, len(final.wire) if final else None,
                                                    limit, envelope_size, len(authorized) + len(targets), max_items,
                                                    packet.max_file_bytes),
                     _hash(final.wire) if final else None, manifest, estimated, failure,
                     selector_digest=selector_digest)


def finalize_context(
    request: ContextRequest, inventory: PinnedInventory, preview: Preflight, *, packet: StagePacket,
    sources: Sequence[Mapping], sanitizer: SanitizationSession,
) -> FinalPacket:
    """Rebuild and verify the same packet with the live task session, immediately before dispatch."""
    subject = request.to_document()
    limit = _check_packet(subject, packet)
    if (preview.status != "ready" or packet.provisional or preview.manifest is None
            or (subject["digest"], subject["stage"], packet.route, limit, packet.max_file_bytes) != (
                preview.request_digest, preview.stage, preview.route, preview.sizing.max_input_bytes,
                preview.sizing.max_file_bytes)):
        _refuse("context_preview_not_final", "The stage needs a ready preview for its exact route and limits.")
    manifest = SelectionManifest(preview.manifest.to_document(), request=request, inventory=inventory)
    manifest.require_ready()
    selected = tuple(sorted(row["path"] for row in manifest.to_document()["evidence"]
                            if row["disposition"] == "selected"))
    targets = tuple(row["path"] for row in subject["edit_targets"] if row["operation"] == "create")
    if selected != preview.selected or targets != preview.new_targets:
        _refuse("context_projection_mismatch", "The final evidence differs from the ready preview.")
    rows, absent = _native_rows(inventory, sources, set(selected), packet.max_file_bytes)
    if absent or rows.keys() != set(selected):
        _refuse("context_projection_mismatch", "Final source is unavailable or differs from the pinned preview.")
    ordered = [rows[path] for path in selected]
    for session in (sanitizer.preview_copy(), sanitizer):
        final, envelope_size = _project(subject, packet, session, ordered, targets, limit)
        if (_hash(final.wire), len(final.wire), envelope_size) != (
            preview.wire_digest, preview.sizing.input_bytes, preview.sizing.envelope_bytes,
        ):
            _refuse("context_projection_mismatch", "Final stage bytes differ from the ready preview.")
    return final
