"""Explicit, product-owned context admission for the live staged runner."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from hashlib import sha256
from itertools import pairwise
from pathlib import Path

from .context_contracts import ContextRequest, PinnedInventory, path_in_scope
from .context_preflight import (
    Obligation,
    StagePacket,
    _native_requirements,
    _native_rows,
    _project,
    finalize_context,
    preflight_context,
)
from .context_profiles import _ADVISORY_ROLES, _ROLES, SelectionPlan
from .context_repair import FailureSubject, PeerReference
from .errors import CodeSenseiError
from .persona_workflow import (
    ADVISORY_KIND,
    ADVISORY_OUTPUT_WIRE_SCHEMA,
    project_advisory_reads,
)
from .sanitization import SanitizationSession
from .staged_api import API_ROUTES
from .staged_evidence import (
    MAX_RETAINED_SOURCE_BYTES,
    StageInputBudget,
    capacity_error,
    pinned_context_entries,
    project_source_batches,
    read_exact_pinned_sources,
)
from .staged_workflow import (
    PREPARED_TASK_SCHEMA,
    _build_envelope,
    preflight_source_input,
)
from .validation import (
    MAX_DOCUMENT_BYTES,
    digest,
    screen_sensitive_text,
    stage_projection_digest,
    stage_wire_size,
)


@dataclass(frozen=True)
class StageTarget:
    """Native identity and ceilings passed to the host's approved local selector."""

    repo: str
    base_commit: str
    base_tree: str
    task_digest: str
    acceptance_digest: str
    stage: str
    attempt: int
    route: str
    max_source_bytes: int
    max_input_bytes: int


@dataclass(frozen=True, repr=False)
class StageEvidence:
    """A stage request, complete pinned inputs and the independently approved plan."""

    request: ContextRequest
    inventory: PinnedInventory
    selection: SelectionPlan
    sources: tuple[Mapping, ...]
    obligations: tuple[Obligation, ...] = ()


@dataclass(frozen=True, repr=False)
class SelectedContext:
    """Explicit local selector and the original product's current authority."""

    authority: object
    select: Callable[[StageTarget], StageEvidence]
    repair_observations: Callable[[FailureSubject], tuple[PeerReference, ...]] | None = None


def _hold(code, message):
    raise CodeSenseiError(code, message, effect_outcome="not_sent",
                          recovery=[{"action": "review_selected_stage_context"}])


def _within(path, scopes):
    # A trailing slash declares a directory. Exact file permissions cannot
    # be extended to descendants with a similarly named directory.
    return any(path == scope or path_in_scope(path, scope) for scope in scopes)


def _known_mandatory_sources(required, alternatives, sizes, ceiling, stage):
    """Prove a source floor without choosing among feasible whole-file covers."""
    required_bytes = sum(sizes[path] for path in required)
    if required_bytes > ceiling:
        raise capacity_error("max_source_bytes", required_bytes, ceiling, files=len(required), stage=stage)
    remaining = ceiling - required_bytes
    groups = set()
    filtered = False
    impossible = 0
    for paths in alternatives:
        if not paths.isdisjoint(required):
            continue
        affordable = frozenset(path for path in paths if sizes[path] <= remaining)
        if not affordable:
            impossible = max(impossible, min(sizes[path] for path in paths))
            continue
        groups.add(affordable)
        filtered |= affordable != paths
    if impossible:
        raise capacity_error("max_source_bytes", required_bytes + impossible, ceiling,
                             stage=stage, lower_bound=True)

    mandatory = required | {next(iter(group)) for group in groups if len(group) == 1}
    needed = sum(sizes[path] for path in mandatory)
    # Disjoint groups cannot share a file. Overlapping groups add no proven cost.
    seen = mandatory.copy()
    floors = sorted(
        ((min(sizes[path] for path in group), tuple(sorted(group))) for group in groups),
        key=lambda item: (-item[0], item[1]),
    )
    for size, paths in floors:
        if seen.isdisjoint(paths):
            seen.update(paths)
            needed += size
    if needed > ceiling:
        # Filtering proves infeasibility at this ceiling. A discarded shared
        # alternative may make a larger ceiling feasible before the filtered sum.
        raise capacity_error("max_source_bytes", ceiling + 1 if filtered else needed,
                             ceiling, stage=stage, lower_bound=True)
    return mandatory


def verify_stage_evidence(
    value, target: StageTarget, authority: dict, *, repository: Path,
    read_scopes: tuple[str, ...], write_scopes: tuple[str, ...],
    writable_outputs: tuple[str, ...], permitted_effects: tuple[str, ...], has_source_port: bool,
) -> tuple[StageEvidence, list[dict[str, str]]]:
    """Check identity, scope and known mandatory whole files before any send."""
    if (type(value) is not StageEvidence or type(value.request) is not ContextRequest
            or type(value.inventory) is not PinnedInventory or type(value.selection) is not SelectionPlan
            or type(value.sources) is not tuple or type(value.obligations) is not tuple):
        _hold("selected_context_unavailable", "A complete approved context selection is required for each stage.")
    subject = value.request.to_document()
    if (subject["mode"], subject["repo"], subject["base_commit"], subject["base_tree"],
        subject["task_digest"], subject["acceptance_digest"], subject["stage"], subject["attempt"],
        subject["policy"]["digest"], subject["policy"]["scope_digest"]) != (
        "selected", target.repo, target.base_commit, target.base_tree, target.task_digest,
        target.acceptance_digest, target.stage, target.attempt,
        authority["policy_digest"], authority["scope_digest"],
    ) or subject["index"] is None or value.selection.request_digest != subject["digest"]:
        _hold("selected_context_stale", "The stage context is not bound to this task, policy and base.")
    if (value.selection.mode != "selected" or value.selection.role not in _ADVISORY_ROLES
            or (target.stage in _ROLES and value.selection.role != _ROLES[target.stage])
            or type(value.selection.ranking_input_digest) is not str
            or not re.fullmatch(r"[a-f0-9]{64}", value.selection.ranking_input_digest)):
        _hold("selected_context_unavailable", "The requested role lacks a compatible ranked selection.")
    if ((value.inventory.repo, value.inventory.commit, value.inventory.tree)
            != (target.repo, target.base_commit, target.base_tree)):
        _hold("selected_context_stale", "The complete-source inventory differs from the staged base.")
    if (any(not _within(scope, read_scopes) for scope in subject["read_scopes"])
            or any(not _within(scope, write_scopes) for scope in subject["write_scopes"])
            or any(not _within(path, read_scopes) and path not in writable_outputs
                   for path in subject["candidates"])):
        _hold("selected_context_scope_denied", "Stage context exceeds the original product read or write grant.")
    targets = {row["path"] for row in subject["edit_targets"]}
    if any(row["operation"] not in permitted_effects for row in subject["edit_targets"]):
        _hold("selected_context_scope_denied", "The selected edit operation is outside the original effects.")
    if ((target.stage == "Coder" and targets != set(writable_outputs))
            or (target.stage != "Coder" and targets)
            or (not has_source_port and (subject["candidates"] or subject["required_reads"]))):
        _hold("selected_context_scope_denied", "The stage context does not match its native source and write ports.")
    if (subject["budget"]["max_source_bytes"] > target.max_source_bytes
            or subject["budget"]["max_input_bytes"] > target.max_input_bytes):
        _hold("selected_context_budget_conflict", "The requested context exceeds the native route ceilings.")

    candidates = set(subject["candidates"])
    if len(value.sources) > 4096 or any(
        not isinstance(row, Mapping) or not {"path", "content", "sha256"} <= row.keys()
        or any(type(row[key]) is not str for key in ("path", "content", "sha256"))
        or row["path"] not in candidates
        for row in value.sources
    ):
        _hold("selected_context_scope_denied", "The complete-source rows differ from the approved candidates.")
    required_scopes = set(subject["required_reads"])
    directories = {path for path in required_scopes if path.endswith("/")}
    new = {row["path"] for row in subject["edit_targets"] if row["operation"] == "create"}
    max_items = subject["budget"]["max_evidence_items"]
    if len(candidates) + len(new) > max_items:
        _hold("selected_context_coverage_hold", "The complete context inventory exceeds the stage item ceiling.")
    parents = {parent.as_posix() for path in new for parent in Path(path).parents} - {"."}
    try:
        occupied = pinned_context_entries(
            repository, target.base_tree, paths=candidates | new | parents | (required_scopes - directories),
            required_dirs=directories, approved_paths=candidates, max_entries=max_items - len(new),
        )
    except CodeSenseiError as exc:
        if exc.code == "stage_required_source_missing":
            _hold("selected_context_scope_denied", "A required directory contains a file outside the approved candidates.")
        raise
    if (new.intersection(occupied) or any(occupied.get(path, b"tree") != b"tree" for path in parents)
            or any(not any(kind != b"tree" and path_in_scope(path, scope)
                           for path, kind in occupied.items()) for scope in required_scopes)):
        _hold("selected_context_scope_denied", "Required reads or new edit markers differ from the pinned tree.")
    if any(type(row) is not Obligation for row in value.obligations):
        _hold("selected_context_coverage_hold", "A mandatory evidence obligation has no supported verification.")
    available, _ = _native_rows(value.inventory, value.sources, candidates, MAX_DOCUMENT_BYTES)
    required, reasons = _native_requirements(subject, value.inventory, value.selection)
    alternatives = set()
    pinned = {path for path in available if occupied.get(path) == b"blob"}
    for link in value.obligations:
        choices = frozenset(link.paths) & pinned
        if link.quality != "verified" or not choices:
            _hold("selected_context_coverage_hold", "A mandatory evidence obligation is unavailable.")
        alternatives.add(choices)
    if (reasons or not required <= candidates or not required <= available.keys()
            or not set(value.selection.optional_paths) <= candidates
            or any(path not in occupied for path in required)):
        _hold("selected_context_coverage_hold", "Mandatory whole-source context is unavailable or outside the stage grant.")
    ceiling = subject["budget"]["max_source_bytes"]
    sizes = {path: pin.bytes for path, pin in value.inventory.files.items() if path in available and pin is not None}
    required = _known_mandatory_sources(required, alternatives, sizes, ceiling, target.stage)
    local = read_exact_pinned_sources(repository, target.base_tree, required, max_source_bytes=ceiling,
                                      expected_blobs={})
    if any(available[row["path"]]["sha256"] != row["sha256"] for row in local):
        _hold("selected_context_stale", "A mandatory source differs from the independently observed pinned blob.")
    return value, [available[path] for path in sorted(required)]


def _fit_stage(
    stage, evidence: StageEvidence, packet: StagePacket, sanitizer: SanitizationSession,
    *, repair_priority_paths: tuple[str, ...] = (),
):
    """Fit and seal the exact stage envelope with the admitted native inputs."""
    selection = evidence.selection
    if repair_priority_paths:
        authorized = set(evidence.request.to_document()["candidates"])
        prioritized = tuple(dict.fromkeys(path for path in repair_priority_paths if path in authorized))
        selection = replace(selection, optional_paths=tuple(dict.fromkeys((*prioritized, *selection.optional_paths))))
    preview = preflight_context(
        evidence.request, evidence.inventory, selection, sources=evidence.sources,
        packet=packet, sanitizer=sanitizer, obligations=evidence.obligations,
    )
    if preview.status != "ready":
        if preview.failure_bytes is not None:
            needed, ceiling = preview.failure_bytes
            raise capacity_error("max_input_bytes", needed, ceiling, stage=stage)
        _hold("selected_context_coverage_hold", "The complete input cannot be admitted for this role.")
    final = finalize_context(evidence.request, evidence.inventory, preview, packet=packet,
                             sources=evidence.sources, sanitizer=sanitizer)
    return preview, final


def acceptance_identity(task_input):
    return digest(task_input["acceptance_criteria"], exclude_digest=False)


_SHORTEST_SANITIZATION_LABEL = len("<<CS_SSN_1>>")


def _surviving_source_floor(text: str, projected: str) -> int:
    """Count lines that cannot disappear into a multiline substitution."""
    if text.count("\n") != projected.count("\n"):
        return 0
    original_lines = text.split("\n")

    # A learned phone value can replace text across a newline between number
    # groups. Digits elsewhere and quotes do not make a line span multiple lines.
    phone_lines = set()
    for index, (left, right) in enumerate(pairwise(original_lines)):
        if re.search(r"[\d)]$", left) and re.match(r"\(?\d", right):
            phone_lines.update((index, index + 1))

    total = 0
    for index, line in enumerate(original_lines):
        # Dense credentials can also span lines. An otherwise eligible line
        # can still shrink to a single learned label. Even a screened line
        # contributes that minimum, since redaction substitutes a nonempty label.
        if index in phone_lines or re.search(r'[\\\x00-\x1f]|[A-Za-z0-9+/=_-]{40}', line):
            continue
        total += min(len(line.strip().encode("utf-8")), _SHORTEST_SANITIZATION_LABEL)
    return total


class _CompactSourcePreview(SanitizationSession):
    """Preserve a byte floor for variable source without retaining preview labels."""

    def __init__(self, *, task_scope):
        super().__init__(task_scope=task_scope)
        self.stable_bytes = 0

    def sanitize_text(self, text, *, path_label, field_name=None):
        projected = super().sanitize_text(text, path_label=path_label, field_name=field_name)
        if field_name == "content":
            if projected == text:
                try:
                    screen_sensitive_text(projected)
                except CodeSenseiError as exc:
                    if exc.code != "sensitive_input":
                        raise
                    # A later stage may already know a substitution for this
                    # text. The real packet still has to pass the native screen.
                    return ""
            self.stable_bytes += _surviving_source_floor(text, projected)
            return ""
        return projected


@dataclass(frozen=True)
class _CompactSourceLowerBound(StageInputBudget):
    """Charge the native preview's stable source bytes and minimum compact metadata."""

    preview: _CompactSourcePreview = field(kw_only=True)

    def require(self, stage, envelope):
        payload = envelope["payload"]
        coverage = payload["source_coverage"]
        reads = payload.get("projected_reads", payload)
        port, = reads.keys() & {"source.snippets", "source_snippets", "read_context"}
        empty_sha = sha256(b"").hexdigest()
        # One piece per file in a single batch bounds the metadata even when
        # live pagination changes. The compact marker costs less than the
        # extra hash present if the live packet omits the marker entirely.
        empty_pieces, minimum_coverage = project_source_batches([
            {"path": reads[port][entry["start"]]["path"], "content": "", "sha256": empty_sha}
            for entry in coverage["entries"]
        ], compact_coverage=True)
        minimum_payload = {**payload, "source_coverage": minimum_coverage}
        if "projected_reads" in payload:
            minimum_payload["projected_reads"] = {**reads, port: empty_pieces}
        else:
            minimum_payload[port] = empty_pieces
        # JSON can expand the nonempty text, so count only its raw byte floor.
        stable_bytes = coverage["source_bytes"] + self.preview.stable_bytes
        budget = StageInputBudget(self.max_input_bytes, self.framing_bytes + stable_bytes, lower_bound=True)
        budget.require(stage, {**envelope, "payload": minimum_payload})


def _alternative_input_floor(evidence, subject, mandatory, *, compact, task_scope):
    """Bound one additional file per uncovered obligation without choosing a cover."""
    obligations = getattr(evidence, "obligations", ())
    if not obligations:
        return 0
    required = {row["path"] for row in mandatory}
    pins = evidence.inventory.files
    remaining = subject["budget"]["max_source_bytes"] - sum(pins[path].bytes for path in required)
    rows, _ = _native_rows(evidence.inventory, evidence.sources, set(subject["candidates"]), MAX_DOCUMENT_BYTES)
    groups = [
        {path for path in obligation.paths if path in rows and pins[path].bytes <= remaining}
        for obligation in obligations if required.isdisjoint(obligation.paths)
    ]
    empty_sha = sha256(b"").hexdigest()
    preview = _CompactSourcePreview(task_scope=task_scope)
    floors = {}
    # Bound content analysis across all alternatives at the native read cap. An
    # unexamined file still has a known metadata cost.
    read_remaining = MAX_RETAINED_SOURCE_BYTES
    for path in sorted(set().union(*groups)):
        parts, coverage = project_source_batches([
            {"path": path, "content": "", "sha256": empty_sha},
        ], compact_coverage=compact)
        floors[path] = stage_wire_size(parts[0]) + stage_wire_size(coverage["entries"][0])
        if pins[path].bytes <= read_remaining:
            read_remaining -= pins[path].bytes
            preview.stable_bytes = 0
            preview.sanitize_text(rows[path]["content"], path_label=path, field_name="content")
            floors[path] += preview.stable_bytes
    # Groups may share a file, so summing their costs could reject a valid cover.
    return max((min(floors[path] for path in group) for group in groups if group), default=0)


def _minimum_projected_value(value):
    # Native sanitization preserves the structure of these prepared ports.
    # A string can shrink if a previous stage has already learned its value.
    if type(value) is str:
        return " " * min(len(value.encode("utf-8")), _SHORTEST_SANITIZATION_LABEL)
    if type(value) is list:
        return [_minimum_projected_value(item) for item in value]
    if type(value) is dict:
        return {key: _minimum_projected_value(item) for key, item in value.items()}
    return value


def _known_advisory_reads(reads, task_input):
    prepared_ports = {"prepared.task", "prepared.acceptance", "prepared.scope"}
    known = tuple(port for port in reads if port in prepared_ports)
    if not known:
        return {}
    projected = project_advisory_reads(known, prepared_task={**task_input, "schema": PREPARED_TASK_SCHEMA})
    # Preparation deduplicates these fields before building the actual inputs.
    for port, fields in (
        ("prepared.task", ("data_restrictions",)),
        ("prepared.acceptance", ("developer_checks",)),
        ("prepared.scope", ("read_scope", "permitted_write_scope", "permitted_effects")),
    ):
        if port in projected:
            for field in fields:
                projected[port][field] = sorted(set(projected[port][field]))
    return _minimum_projected_value(projected)


class SelectedExecution:
    """Task-local stage evidence and admissions, with no cross-run cache."""

    def __init__(
        self, context: SelectedContext, *, repository: Path, base_commit: str, base_tree: str,
        task_input: dict, task_digest: str, writable_outputs: list[str], write_scopes: tuple[str, ...],
        specifications: dict, runtime: dict, packet_budget: Callable,
    ):
        self.context = context
        self.repository = repository
        self.base_commit = base_commit
        self.base_tree = base_tree
        self.task_input = task_input
        self.task_digest = task_digest
        self.writable_outputs = tuple(writable_outputs)
        self.write_scopes = write_scopes
        self.specifications = specifications
        self.runtime = runtime
        self.packet_budget = packet_budget
        self.journal = {}
        self.evidence = {}
        self.admissions = {}
        self.metrics = {}

    def _stage_key(self, stage, attempt):
        if stage == "ImplementationPlanner":
            return "plan"
        if stage == "Coder":
            return f"attempt:{attempt}"
        if stage == "SelfReviewer":
            return f"self-review:{attempt}"
        return f"advisory:{stage}:{attempt}"

    def _evidence(self, stage, attempt):
        key = (stage, attempt)
        if key not in self.evidence:
            route = self.runtime[stage]["resolved_route"]
            target = StageTarget(
                self.task_input["repository"], self.base_commit, self.base_tree,
                self.task_digest, acceptance_identity(self.task_input),
                stage, attempt + 1, route["route_id"],
                route["budget"]["max_source_bytes"]["effective"],
                route["budget"]["max_input_bytes"]["effective"],
            )
            spec = self.specifications[stage]
            has_source_port = stage in ("ImplementationPlanner", "Coder", "SelfReviewer") or (
                "source.snippets" in spec.get("reads", ())
            )
            if not callable(self.context.select):
                _hold("selected_context_unavailable", "The approved local stage selector is unavailable.")
            value = self.context.select(target)
            self.evidence[key] = verify_stage_evidence(
                value, target, self.context.authority.document(), repository=self.repository,
                read_scopes=tuple(self.task_input.get("read_scope", [])), write_scopes=self.write_scopes,
                writable_outputs=self.writable_outputs, has_source_port=has_source_port,
                permitted_effects=tuple(self.task_input["permitted_effects"]),
            )
        return self.evidence[key]

    def verify_known(self, *, existing, run_id):
        """Hold before the first call if any already-known mandatory input is unavailable."""
        from .staged_runner import _render_context_wire

        for stage, spec in self.specifications.items():
            stage_key = self._stage_key(stage, 0)
            if stage_key in (existing or {}).get("stages", {}):
                continue
            evidence, mandatory = self._evidence(stage, 0)
            runtime = self.runtime[stage]
            route = runtime["resolved_route"]
            budget = self.packet_budget(stage, route, runtime, lower_bound=True)
            subject = evidence.request.to_document()
            approved = subject["budget"]["max_input_bytes"]
            ceiling = min(approved, budget.max_input_bytes)
            is_advisory = spec["kind"] == ADVISORY_KIND
            if route.get("provider") in API_ROUTES:
                empty_wire = _render_context_wire(
                    stage, route, {}, runtime["prompt_text"],
                    ADVISORY_OUTPUT_WIRE_SCHEMA if is_advisory else None,
                )
                # Replacing {} with the stage envelope adds at least its raw
                # JSON byte length. Quoting inside the API prompt can add bytes.
                budget = replace(budget, framing_bytes=len(empty_wire) - len(b"{}"))
            budget = replace(budget, max_input_bytes=ceiling)
            reads = spec.get("reads", ())
            known_reads = _known_advisory_reads(reads, self.task_input) if is_advisory else {}
            if is_advisory and "source.snippets" not in reads:
                _build_envelope(
                    stage=stage, upstream=[], input_version=2, is_advisory=True,
                    subject={"repo": self.task_input["repository"], "base": self.base_commit, "head": None},
                    payload={"chat_history_included": False, "projected_reads": known_reads},
                    sanitizer=None, _packet_budget=budget,
                )
                continue
            task_scope = f"staged-run:{run_id}:preview:{stage}"
            extra = _alternative_input_floor(evidence, subject, mandatory, compact=budget.compact_coverage,
                                             task_scope=task_scope)
            if known_reads:
                # The source preview already has the projected_reads object.
                # Its prepared entries add their JSON bytes and one comma, without braces.
                extra += stage_wire_size(known_reads) - 1
            budget = replace(budget, framing_bytes=budget.framing_bytes + extra)
            if budget.compact_coverage:
                preview_session = _CompactSourcePreview(task_scope=task_scope)
                budget = _CompactSourceLowerBound(ceiling, budget.framing_bytes,
                                                  lower_bound=True, compact_coverage=True,
                                                  preview=preview_session)
            else:
                preview_session = SanitizationSession(task_scope=task_scope)
            preflight_source_input(
                stage, mandatory, is_advisory=is_advisory, sanitizer=preview_session, budget=budget,
            )

    def admit(self, stage_input):
        admission = self.admissions.get((stage_input.stage, stage_input.attempt - 1))
        if admission is None:
            _hold("selected_context_unavailable", "The exact native stage has no approved selection.")
        return admission

    def project(
        self, store, stage, attempt, *, packet: StagePacket,
        sanitizer: SanitizationSession, repair_priority_paths=(),
    ):
        from .context_checkpoint import ContextAdmission, _inventory, _load

        stage_key = self._stage_key(stage, attempt)
        entry = self.journal["stages"].get(stage_key)
        if entry is not None:
            record = _load(store, self.journal, stage_key, entry, base_tree=self.base_tree)
            request = ContextRequest(record["request"])
            subject = request.to_document()
            _inventory_record, rows = _inventory(self.repository, subject, record["manifest"])
            new_targets = tuple(row["path"] for row in subject["edit_targets"] if row["operation"] == "create")
            # Rebuild only the original pinned selection. Never rerank a possible
            # prior effect, even if the user has supplied a different selector.
            limits = StageInputBudget(packet.budget.max_input_bytes, packet.budget.framing_bytes)
            input_limit = min(subject["budget"]["max_input_bytes"], limits.max_input_bytes)
            for session in (sanitizer.preview_copy(), sanitizer):
                final, _ = _project(subject, packet, session, rows, new_targets, input_limit)
                if (sha256(final.wire).hexdigest(), stage_projection_digest(final.envelope)) != (
                    record["input"]["wire_digest"], record["input"]["envelope_digest"],
                ):
                    _hold("context_input_changed", "The rebuilt stage differs from the frozen request.")
            self.metrics[stage_key] = {
                "status": "frozen", "wire_sha256": record["input"]["wire_digest"],
                "manifest_digest": record["manifest"]["digest"], "wire_bytes": len(final.wire),
                "selected": sum(row["disposition"] == "selected" for row in record["manifest"]["evidence"]),
            }
            return final

        evidence, _mandatory = self._evidence(stage, attempt)
        preview, final = _fit_stage(stage, evidence, packet, sanitizer, repair_priority_paths=repair_priority_paths)
        self.admissions[(stage, attempt)] = ContextAdmission(evidence.request, preview, final)
        self.metrics[stage_key] = {
            "status": "ready", "wire_sha256": preview.wire_digest,
            "manifest_digest": preview.manifest.to_document()["digest"],
            "wire_bytes": len(final.wire), "selected": len(preview.selected),
            "coverage": len(preview.coverage), "omitted": len(preview.omitted),
        }
        return final
