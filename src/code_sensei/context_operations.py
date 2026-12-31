"""Offline context planning, bounded explanations, and revalidation of fixed selections."""
from __future__ import annotations

import hashlib
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import TypedDict

from .artifact_io import read_regular, require_absent, stage_regular
from .context_contracts import ContextRequest, PinnedFile, PinnedInventory, SelectionManifest
from .context_preflight import _REMEDIATION, Obligation, StagePacket, preflight_context
from .context_profiles import SelectionPlan, TaskSignals, select_context, select_snapshot_context
from .core_snapshot import _checked_grant, _EXTRACTOR, read_context_snapshot
from .context_index import ContextIndexClient, IndexCache, lookup_context_index_artifact
from .errors import CodeSenseiError
from .staged_evidence import (
    COMPACT_SOURCE_COVERAGE, DEFAULT_SOURCE_BYTES, StageInputBudget, pinned_context_entries, read_exact_pinned_sources,
)
from .staged_workflow import PREPARED_TASK_SCHEMA, STAGES, build_advisory_input, build_planner_input
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest, loads
from .workspace import git, isolated_git

_TASK_OPTIONAL = {
    "category", "required_reads", "edit_targets", "approved_instructions", "approved_rule_ids",
    "required_fact_ids", "mode", "candidates", "index", "graph_identity", "symbols", "budget", "route",
}
_TASK_REQUIRED = {"repository", "goal", "acceptance", "read_scopes"}
_BUDGET = {"max_input_bytes": MAX_DOCUMENT_BYTES, "max_source_bytes": DEFAULT_SOURCE_BYTES, "max_evidence_items": 256}
_SCHEMA = "sensei.code.context-plan/1"
_ROLES = dict(zip(STAGES, ("planning", "implementation", "review"), strict=True))
_PROVIDERS = frozenset({"offline", "openai", "openrouter", "gemini", "cloud-ollama"})
_REASONS = frozenset(_REMEDIATION)
_EXPLANATIONS = frozenset({
    "required", "required_read", "edit_baseline", "approved_rule", "explicit", "symbol", "dependency", "test",
    "applicability", "lexical", "history", "incomplete_coverage", "no_relevance", "optional_limit",
    "source_unavailable", "not_selected", "wire_capacity", "source_capacity", "probe_limit",
}) | _REASONS
_SHA = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")


def _error(code: str, message: str, *, exit_code: int = 3, action: str | None = None) -> CodeSenseiError:
    return CodeSenseiError(code, message, exit_code=exit_code, effect_outcome="not_sent",
                           recovery=[{"action": action}] if action else None)


def _invalid() -> CodeSenseiError:
    return _error("context_manifest_invalid", "The saved context plan is malformed or its digest changed.", exit_code=2)


def _task_invalid() -> CodeSenseiError:
    return _error("context_task_invalid", "The local context task violates its closed input contract.", exit_code=2)


def _stale() -> CodeSenseiError:
    return _error("context_manifest_stale", "The saved subject, policy, source, or projected packet has changed.",
                  exit_code=4, action="create_new_context_plan")


def _sha(value: object) -> bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _strings(value: object, *, size: int = 4096, count: int = 4096) -> bool:
    return (type(value) is list and len(value) <= count
            and all(type(item) is str and 0 < len(item.encode("utf-8")) <= size for item in value)
            and len(value) == len(set(value)))


def _normalize_task(document: dict) -> dict:
    if type(document) is not dict or not _TASK_REQUIRED <= document.keys() <= _TASK_REQUIRED | _TASK_OPTIONAL:
        raise _task_invalid()
    task = {
        "category": "bug", "required_reads": document["read_scopes"], "edit_targets": [], "approved_instructions": [],
        "approved_rule_ids": [], "required_fact_ids": [], "mode": "full", "candidates": [], "index": None,
        "graph_identity": None, "symbols": [], "budget": {}, "route": {"provider": "offline"},
        **document,
    }
    for field_ in ("repository", "goal", "category", "mode"):
        if type(task[field_]) is not str or not task[field_] or len(task[field_].encode("utf-8")) > 8192:
            raise _task_invalid()
    if task["mode"] not in ("full", "selected") or (task["mode"] == "selected") != (task["index"] is not None):
        raise _task_invalid()
    if task["mode"] == "selected" and not _sha(task["graph_identity"]):
        raise _task_invalid()
    if task["mode"] == "full" and (task["graph_identity"] is not None or task["candidates"]
                                   or task["approved_rule_ids"] or task["required_fact_ids"]):
        raise _task_invalid()
    for key in ("read_scopes", "required_reads", "candidates"):
        if not _strings(task[key]):
            raise _task_invalid()
        task[key] = sorted(task[key])
    for key in ("approved_rule_ids", "required_fact_ids", "symbols"):
        if not _strings(task[key], size=512, count=128):
            raise _task_invalid()
        task[key] = sorted(task[key])
    for key in ("approved_rule_ids", "required_fact_ids"):
        if not all(map(_sha, task[key])):
            raise _task_invalid()
    for key in ("acceptance", "approved_instructions"):
        if not _strings(task[key], size=512, count=128):
            raise _task_invalid()
    if not task["acceptance"] or type(task["edit_targets"]) is not list or len(task["edit_targets"]) > 4096:
        raise _task_invalid()
    if any(type(edit) is not dict or set(edit) != {"path", "operation"} or type(edit["path"]) is not str
           for edit in task["edit_targets"]):
        raise _task_invalid()
    task["edit_targets"] = sorted(task["edit_targets"], key=lambda edit: edit["path"])
    if type(task["budget"]) is not dict or not task["budget"].keys() <= _BUDGET.keys():
        raise _task_invalid()
    task["budget"] = _BUDGET | task["budget"]
    route = task["route"]
    if (type(route) is not dict or not route.keys() <= {"provider", "model", "upstream"}
            or type(route.get("provider")) is not str or route["provider"] not in _PROVIDERS
            or any(type(value) is not str or not 0 < len(value) <= 256 for value in route.values())
            or (route["provider"] == "offline" and set(route) != {"provider"})
            or (route["provider"] != "offline" and "model" not in route)):
        raise _task_invalid()
    return task


@dataclass(frozen=True, init=False)
class ContextTask:
    """Operator-owned task contract. Narrative fields do not grant authority."""

    _raw: bytes = field(repr=False)

    def __init__(self, document: dict):
        try:
            canonical = canonical_bytes(_normalize_task(loads(canonical_bytes(document))))
        except (CodeSenseiError, UnicodeError, TypeError, ValueError):
            raise _task_invalid() from None
        object.__setattr__(self, "_raw", canonical)

    def to_document(self) -> dict:
        return loads(self._raw)

    @property
    def scope_digest(self) -> str:
        task = self.to_document()
        return digest({key: task[key] for key in ("read_scopes", "required_reads", "edit_targets", "candidates")})

    @property
    def policy_digest(self) -> str:
        task = self.to_document()
        approved = {key: task[key] for key in ("approved_instructions", "approved_rule_ids", "required_fact_ids")}
        return digest({"scope": self.scope_digest, **approved})


def _check_manifest(document: dict) -> ContextRequest:
    required = {"schema", "request", "selection", "operator", "wire_digest", "digest"}
    if type(document) is not dict or set(document) != required or document["schema"] != _SCHEMA:
        raise _invalid()
    if not _sha(document["digest"]) or document["digest"] != digest(document):
        raise _invalid()
    request = ContextRequest(document["request"])
    subject = request.to_document()
    if subject["stage"] not in STAGES:
        raise _invalid()
    info = document["operator"]
    if type(info) is not dict or set(info) - {"source_coverage_encoding"} != {
        "status", "provider", "model_digest", "reasons", "sizing", "failure_bytes", "explanations",
        "approved_instructions", "approved_rules", "advisory_facts", "required_gaps",
    }:
        raise _invalid()
    if "source_coverage_encoding" in info and info["source_coverage_encoding"] != COMPACT_SOURCE_COVERAGE:
        raise _invalid()
    if (info["status"] not in ("ready", "provisional", "hold") or type(info["provider"]) is not str
            or info["provider"] not in _PROVIDERS
            or not _strings(info["reasons"], count=len(_REASONS)) or not set(info["reasons"]) <= _REASONS
            or (info["model_digest"] is not None and not _sha(info["model_digest"]))):
        raise _invalid()
    for key in ("approved_instructions", "approved_rules", "advisory_facts", "required_gaps"):
        if type(info[key]) is not int or not 0 <= info[key] <= 4096:
            raise _invalid()
    counts = info["explanations"]
    if (type(counts) is not dict or not counts.keys() <= _EXPLANATIONS
            or any(type(value) is not int or not 0 <= value <= 8192 for value in counts.values())):
        raise _invalid()
    sizing = info["sizing"]
    if type(sizing) is not dict or set(sizing) != {
        "source_bytes", "max_source_bytes", "input_bytes", "max_input_bytes", "envelope_bytes",
        "evidence_items", "max_evidence_items", "max_file_bytes",
    } or any(type(value) is not int or value < 0 for key, value in sizing.items()
             if key not in {"input_bytes", "envelope_bytes"} or value is not None):
        raise _invalid()
    if any(sizing[key] != subject["budget"][key] for key in _BUDGET):
        raise _invalid()
    failure = info["failure_bytes"]
    if failure is not None and (type(failure) is not list or len(failure) != 2
                                or any(type(value) is not int or value < 0 for value in failure)):
        raise _invalid()
    if info["status"] == "hold":
        if not info["reasons"] or document["selection"] is not None or document["wire_digest"] is not None:
            raise _invalid()
    else:
        selected = document["selection"]
        if (info["reasons"] or not _sha(document["wire_digest"]) or type(selected) is not dict
                or type(selected.get("evidence")) is not list or sizing["input_bytes"] is None
                or sizing["envelope_bytes"] is None
                or not 0 < sizing["envelope_bytes"] <= sizing["input_bytes"] <= sizing["max_input_bytes"]):
            raise _invalid()
        # Recheck the saved document structure and identities against its own
        # claims only. Offline explain never treats these claims as current pins.
        claims = {}
        for row in selected["evidence"]:
            if type(row) is not dict or type(row.get("path")) is not str or row["path"] in claims:
                raise _invalid()
            claims[row["path"]] = PinnedFile(row["sha256"], row["bytes"]) if row["disposition"] == "selected" else None
        inventory = PinnedInventory(subject["repo"], subject["base_commit"], subject["base_tree"], claims)
        SelectionManifest(selected, request=request, inventory=inventory).require_ready()
    return request


@dataclass(frozen=True, init=False)
class ContextPlanManifest:
    """Private immutable plan file. Its digest detects edits, not authorization."""

    _raw: bytes = field(repr=False)

    def __init__(self, document: dict):
        try:
            canonical = canonical_bytes(document)
            _check_manifest(loads(canonical))
        except (CodeSenseiError, KeyError, TypeError, ValueError, AttributeError):
            raise _invalid() from None
        object.__setattr__(self, "_raw", canonical)

    def to_document(self) -> dict:
        return loads(self._raw)

    def save(self, output: str | Path, *, repo: str | Path) -> None:
        target = Path(output).absolute()
        try:
            stage_regular(target.parent, target.name, self._raw, expected_sha256=hashlib.sha256(self._raw).hexdigest(),
                          excluded_roots=(repo,))
        except CodeSenseiError as error:
            raise CodeSenseiError("context_output_invalid", "Use a fresh file in a private directory outside the source.",
                                  exit_code=2, effect_outcome=error.effect_outcome) from None


@dataclass(frozen=True)
class ContextPlanResult:
    manifest: ContextPlanManifest

    def redacted(self) -> ContextExplanation:
        return context_explain(self.manifest)


def _base(repo: str | Path, base: str) -> tuple[Path, str]:
    if type(base) is not str or not _COMMIT.fullmatch(base):
        raise _error("context_base_invalid", "Supply the full lowercase Git commit ID.", exit_code=2)
    try:
        root = Path(repo).resolve(strict=True)
        with isolated_git():
            if Path(git(root, "rev-parse", "--show-toplevel")) != root:
                raise ValueError
            commit, tree = git(root, "rev-parse", "--verify", base + "^{commit}"), git(root, "rev-parse", base + "^{tree}")
            if commit != base or not _COMMIT.fullmatch(tree):
                raise ValueError
    except (CodeSenseiError, OSError, ValueError):
        raise _error("context_base_invalid", "The supplied commit or repository root cannot be verified.", exit_code=2) from None
    return root, tree


def _request(task: ContextTask, base: str, tree: str, stage: str) -> ContextRequest:
    if stage not in STAGES:
        raise _task_invalid()
    data = task.to_document()
    index = data["index"]
    task_identity = data
    if type(index) is dict:
        # Refresh compares the task across revisions. The exact request below still pins the snapshot.
        task_identity = data | {"index": {key: value for key, value in index.items() if key != "snapshot_digest"}}
    references = [{"port": "context.route", "digest": digest(data["route"])}]
    if data["graph_identity"] is not None:
        references.append({"port": "ranking.graph", "digest": data["graph_identity"]})
    try:
        return ContextRequest.seal({
            "mode": data["mode"], "repo": data["repository"], "base_commit": base, "base_tree": tree,
            "task_digest": digest(task_identity), "acceptance_digest": digest(data["acceptance"]),
            "stage": stage, "attempt": 1, "policy": {"digest": task.policy_digest, "scope_digest": task.scope_digest},
            "budget": data["budget"], "algorithms": {"selection": "code-preview.v1", "coverage": "code-coverage.v1"},
            "index": index, "read_scopes": data["read_scopes"], "required_reads": data["required_reads"],
            "write_scopes": [edit["path"] for edit in data["edit_targets"]], "candidates": data["candidates"],
            "edit_targets": data["edit_targets"], "include_hints": [], "input_refs": references, "allow_partial": False,
        })
    except CodeSenseiError:
        raise _task_invalid() from None


def _pinned_native_entries(
    root: Path, subject: dict, *, paths: set[str], required_dirs: set[str],
    approved_paths: set[str] | None = None,
) -> dict[str, bytes]:
    """Verify create-target absence while collecting pinned source metadata."""
    limit = subject["budget"]["max_evidence_items"]
    new = {edit["path"] for edit in subject["edit_targets"] if edit["operation"] == "create"}
    ancestors = {parent.as_posix() for target in new for parent in Path(target).parents} - {"."}
    if len(ancestors) > 4096:
        raise CodeSenseiError(
            "stage_input_capacity", "Create target ancestors exceed the directory check limit.",
            effect_outcome="not_sent",
            recovery=[{"action": "review_evidence_budget", "allowed_items": 4096,
                       "required_items": len(ancestors)}],
        )
    if ancestors:
        ancestor_entries = pinned_context_entries(
            root, subject["base_tree"], paths=ancestors, required_dirs=set(), max_entries=len(ancestors),
        )
        if any(ancestor_entries.get(path, b"tree") != b"tree" for path in ancestors):
            raise _error("context_false_new_file", "A create target conflicts with the pinned inventory.")
    entries = pinned_context_entries(
        root, subject["base_tree"], paths=paths | new, required_dirs=required_dirs,
        approved_paths=approved_paths, max_entries=limit,
    )
    if new.intersection(entries):
        raise _error("context_false_new_file", "A create target conflicts with the pinned inventory.")
    if len(entries) + len(new) > limit:
        raise CodeSenseiError(
            "stage_input_capacity", "The pinned native inventory exceeds the evidence item limit.",
            effect_outcome="not_sent",
            recovery=[{"action": "review_evidence_budget", "allowed_items": limit,
                       "required_items": len(entries) + len(new)}],
        )
    return entries


def _native_sources(root: Path, request: ContextRequest, paths: set[str] | None = None):
    subject = request.to_document()
    scopes = subject["read_scopes"] + subject["write_scopes"]
    explicit = {scope for scope in scopes if not scope.endswith("/")}
    recursive = {scope for scope in scopes if scope.endswith("/")}
    with isolated_git():
        entries = _pinned_native_entries(root, subject, paths=explicit, required_dirs=recursive)
        native = {path for path in entries if path in explicit or any(path.startswith(scope) for scope in recursive)}
        if len(native) > 4096:
            raise _error("context_over_budget", "The pinned native inventory exceeds the file limit.")
        selected = native if paths is None else paths
        sources = read_exact_pinned_sources(root, subject["base_tree"], selected,
                                            max_source_bytes=subject["budget"]["max_source_bytes"],
                                            expected_blobs={})
    evidence = dict.fromkeys(entries)
    evidence.update({row["path"]: PinnedFile(row["sha256"], len(row["content"].encode())) for row in sources})
    return PinnedInventory(subject["repo"], subject["base_commit"], subject["base_tree"], evidence), sources


def _bound_grant(subject: dict, root: str | Path, grant: dict | None) -> dict:
    """Copy a trusted grant after checking its binding without opening its pin."""
    if grant is None:
        raise _error("context_index_unavailable", "Supply the explicitly selected snapshot and current local grant.")
    repo = subject["repo"]
    pins, paths = _checked_grant(grant, {repo: root})
    if paths[repo] != set(subject["candidates"]):
        raise _error("context_index_denied", "The local grant must cover the exact approved candidate universe.")
    index = subject["index"]
    if grant["producer"] != index["producer"] or grant["extractor"] != index["extractor"] or grant["extractor"] != _EXTRACTOR:
        raise _error("context_index_incompatible", "The local grant pins a different producer or extractor.")
    if (grant["policy_digest"], grant["scope_digest"]) != (subject["policy"]["digest"], subject["policy"]["scope_digest"]):
        raise _error("context_index_denied", "The local grant must match the current policy and read scope.")
    if (grant["snapshot_digest"] != index["snapshot_digest"]
            or pins[repo] != {"id": repo, "commit": subject["base_commit"], "tree": subject["base_tree"]}):
        raise _stale()
    return deepcopy(grant)


def _observed_snapshot(
    request: ContextRequest, root: Path, task: dict, artifact: bytes | None, grant: dict | None,
    paths: set[str] | None = None,
):
    if artifact is None:
        raise _error("context_index_unavailable", "Supply the explicitly selected snapshot and current local grant.")
    grant = _bound_grant(request.to_document(), root, grant)
    return read_context_snapshot(
        request, artifact, grant=grant, root=root, selected_paths=paths,
        required_fact_ids=frozenset(task["required_fact_ids"]),
        approved_rule_ids=frozenset(task["approved_rule_ids"]),
    )


def _packet(request: ContextRequest, task: dict, *, compact_coverage: bool = True) -> StagePacket:
    from .staged_api import _encode, _request as api_request, validate_api_route
    from .staged_runner import STAGE_OUTPUT_SCHEMAS, _format_stage_prompt

    subject = request.to_document()
    stage = subject["stage"]
    route = task["route"]
    provider = route["provider"]
    stage_limit = subject["budget"]["max_input_bytes"]
    plan_stage = stage == "ImplementationPlanner"
    prepared = {
        "schema": PREPARED_TASK_SCHEMA, "artifact_id": "context-preview:" + subject["task_digest"],
        "subject": {"repo": subject["repo"], "base": subject["base_commit"], "head": None},
        "goal": task["goal"], "acceptance_criteria": task["acceptance"], "constraints": task["approved_instructions"],
        "read_scope": task["read_scopes"], "permitted_write_scope": subject["write_scopes"],
        "non_goals": [], "developer_checks": [],
    }
    prepared["digest"] = digest(prepared)
    if provider != "offline":
        try:
            validate_api_route(provider, route["model"], {k: v for k, v in route.items() if k == "upstream"})
        except CodeSenseiError:
            raise _error("context_route_invalid", "The requested offline route projection is unsupported.",
                         exit_code=2) from None

    def project(rows, new_targets, sanitizer, budget):
        if plan_stage:
            return build_planner_input(
                prepared_task=prepared, source_snippets=rows, qualified_skills=[], input_version=2,
                sanitizer=sanitizer, _packet_budget=budget,
            )
        # Later plan/diagnostic/diff data belongs to native stages. Use their
        # source-reading advisory projection to measure only available inputs.
        return build_advisory_input(
            specialist_id=stage, role=_ROLES[stage], before=stage, deliver_to=f"{stage}.advice",
            reads=["source.snippets"], projected_reads={"source.snippets": rows}, prepared_task=prepared,
            qualified_skills=[], input_version=2, sanitizer=sanitizer, _packet_budget=budget,
        )

    def render(envelope):
        prompt = _format_stage_prompt(stage, envelope)
        if provider == "offline":
            return prompt.encode("utf-8")
        return _encode(api_request(provider, route["model"], prompt, STAGE_OUTPUT_SCHEMAS[stage],
                                   output_limit=None, effort=None, upstream=route.get("upstream")))

    return StagePacket(provider, StageInputBudget(stage_limit, compact_coverage=compact_coverage), project, render,
                       advisory=not plan_stage, provisional=not plan_stage)


def _approvals(task: dict, snapshot) -> tuple[Obligation, ...]:
    if snapshot is None:
        return ()
    approved = {fact["id"]: fact["path"] for fact in snapshot.approved_rules}
    observed = {fact["id"]: fact["path"] for fact in snapshot.observed}
    available = observed | approved
    obligations = {identifier: available.get(identifier) for identifier in task["required_fact_ids"]}
    # An overlapping fact still has to satisfy the approved-rule requirement.
    obligations.update((identifier, approved.get(identifier)) for identifier in task["approved_rule_ids"])
    return tuple(Obligation(identifier, (path,)) if path else Obligation(identifier, (), "missing")
                 for identifier, path in sorted(obligations.items()))


def _verify_checkout(root: Path, request: ContextRequest, manifest: SelectionManifest) -> None:
    selected = (row for row in manifest.to_document()["evidence"] if row["disposition"] == "selected")
    try:
        for row in selected:
            read_regular(root, row["path"], max_bytes=row["bytes"], expected_bytes=row["bytes"],
                         expected_sha256=row["sha256"])
        for edit in request.to_document()["edit_targets"]:
            if edit["operation"] == "create":
                require_absent(root, edit["path"])
    except CodeSenseiError:
        raise _stale() from None


def _build_manifest(request: ContextRequest, task: dict, *, preview=None, plan=None, snapshot=None,
                    reason: str | None = None, failure_bytes: tuple[int, int] | None = None) -> ContextPlanManifest:
    subject = request.to_document()
    sizing = {"source_bytes": 0, "input_bytes": None, "envelope_bytes": None,
              "evidence_items": 0, "max_file_bytes": MAX_DOCUMENT_BYTES, **subject["budget"]}
    explanation = {}
    if plan is not None:
        for row in plan.explanations:
            for item in row.reasons:
                if item in _EXPLANATIONS:
                    explanation[item] = explanation.get(item, 0) + 1
    operator = {
        "status": "hold", "provider": task["route"]["provider"],
        "source_coverage_encoding": COMPACT_SOURCE_COVERAGE,
        "model_digest": digest(task["route"]["model"]) if "model" in task["route"] else None,
        "reasons": [reason] if reason else [], "sizing": sizing, "failure_bytes": list(failure_bytes) if failure_bytes else None,
        "explanations": explanation, "approved_instructions": len(task["approved_instructions"]),
        "approved_rules": len(snapshot.approved_rules) if snapshot else 0,
        "advisory_facts": len(snapshot.advisory) if snapshot else 0,
        "required_gaps": sum(gap.required for gap in plan.gaps) if plan else int(reason == "missing"),
    }
    if preview is not None:
        summary = preview.redacted()
        operator.update(status=preview.status, reasons=list(preview.reasons), sizing=summary["sizing"],
                        failure_bytes=list(preview.failure_bytes) if preview.failure_bytes else None)
        operator["required_gaps"] = max(operator["required_gaps"], int("missing" in preview.reasons),
                                         sum(item.quality != "verified" for item in preview.coverage))
        for _, item in preview.omitted:
            if item in _EXPLANATIONS:
                explanation[item] = explanation.get(item, 0) + 1
    document = {
        "schema": _SCHEMA, "request": subject,
        "selection": preview.manifest.to_document() if preview and preview.manifest else None,
        "wire_digest": preview.wire_digest if preview else None, "operator": operator,
    }
    return ContextPlanManifest({**document, "digest": digest(document)})


def context_result_error(report: dict) -> CodeSenseiError | None:
    """Translate a shareable hold into the shell error family."""
    if report["status"] != "hold":
        return None
    if "capacity" in report["reasons"]:
        return _error("context_over_budget", "The required complete context exceeds a local stage limit.",
                      action=_REMEDIATION["capacity"])
    if "coverage_search_exhausted" in report["reasons"]:
        return _error("context_insufficient", "The search reached its limit while testing mandatory evidence alternatives.",
                      action=_REMEDIATION["coverage_search_exhausted"])
    return _error("context_insufficient", "The stage lacks complete and permitted required evidence.",
                  action="review_required_evidence")


def context_plan(
    task: ContextTask, *, repo: str | Path, base: str, stage: str, artifact: bytes | None = None,
    grant: dict | None = None, ranker=None, no_cache: bool = False,
    index_client: ContextIndexClient | None = None, cache: IndexCache | None = None,
) -> ContextPlanResult:
    """Build a private plan using local Git and an explicitly supplied optional ranker."""
    from .sanitization import SanitizationSession

    root, tree = _base(repo, base)
    request = _request(task, base, tree, stage)
    data = task.to_document()
    snapshot = None
    try:
        if data["mode"] == "full":
            if any(item is not None for item in (artifact, grant, ranker, index_client, cache)):
                raise _task_invalid()
            inventory, sources = _native_sources(root, request)
            plan = select_context(request, inventory)
        else:
            if not no_cache and (index_client is not None or cache is not None):
                if artifact is not None:
                    raise _task_invalid()
                grant = _bound_grant(request.to_document(), root, grant)
                found = lookup_context_index_artifact(grant=grant, roots={data["repository"]: root},
                                                      client=index_client, cache=cache)
                artifact = found.raw if found is not None else None
            snapshot = _observed_snapshot(request, root, data, artifact, grant)
            inventory, sources = snapshot.inventory, snapshot.sources
            plan = select_snapshot_context(
                request, snapshot, ranker=ranker, graph_identity=data["graph_identity"],
                signals=TaskSignals(data["category"], data["goal"], tuple(data["acceptance"]),
                                    qualified_symbols=tuple(data["symbols"]),
                                    required_rule_ids=tuple(data["approved_rule_ids"])),
            )
    except CodeSenseiError as error:
        # An explicit selected request never becomes a standalone plan on error.
        reason = {"stage_input_capacity": "capacity", "context_over_budget": "capacity",
                  "stage_source_unsupported": "unsupported", "stage_source_missing": "missing",
                  "context_index_required_fact": "missing", "context_index_required_source": "missing"}.get(error.code)
        if not reason:
            if error.code == "git_source_mismatch" or error.code == "context_index_stale":
                raise _stale() from None
            raise
        info = next(iter(error.recovery), {})
        sizes = (info["required_bytes"], info["allowed_bytes"]) if "required_bytes" in info else None
        return ContextPlanResult(_build_manifest(request, data, reason=reason, failure_bytes=sizes))
    preview = preflight_context(
        request, inventory, plan, sources=sources, packet=_packet(request, data),
        sanitizer=SanitizationSession(task_scope=request.to_document()["digest"]),
        obligations=_approvals(data, snapshot),
    )
    if preview.manifest is not None:
        _verify_checkout(root, request, preview.manifest)
    return ContextPlanResult(_build_manifest(request, data, preview=preview, plan=plan, snapshot=snapshot))


class ContextExplanation(TypedDict):
    status: str
    stage: str
    role: str
    mode: str
    base_commit: str
    base_tree: str
    request_digest: str
    manifest_digest: str
    selection_digest: str | None
    scope: dict
    policy_digest: str
    route: dict
    coverage: dict[str, int]
    selection_reasons: dict[str, int]
    reasons: list[str]
    approved_instructions: int
    approved_rules: int
    advisory_facts: int
    sizing: dict
    failure_bytes: list[int] | None
    next_action: str
    model_calls: int


class ContextValidation(ContextExplanation):
    validated: bool


def context_explain(manifest: ContextPlanManifest) -> ContextExplanation:
    """Describe a bounded plan without opening a repository, index, or workspace."""
    document = manifest.to_document()
    subject = document["request"]
    info = document["operator"]
    selection = document["selection"]
    counts = dict.fromkeys(("selected", "excluded", "missing"), 0)
    if selection:
        for row in selection["evidence"]:
            counts[row["disposition"]] += 1
    else:
        counts["missing"] = info["required_gaps"]
    hold = context_result_error(info)
    return {
        "status": info["status"], "stage": subject["stage"], "role": _ROLES[subject["stage"]], "mode": subject["mode"],
        "base_commit": subject["base_commit"], "base_tree": subject["base_tree"], "request_digest": subject["digest"],
        "manifest_digest": document["digest"], "selection_digest": selection["digest"] if selection else None,
        "model_calls": 0,
        "scope": {"digest": subject["policy"]["scope_digest"], "reads": len(subject["read_scopes"]),
                  "required_reads": len(subject["required_reads"]), "edit_targets": len(subject["edit_targets"]),
                  "candidates": len(subject["candidates"])}, "policy_digest": subject["policy"]["digest"],
        "route": {"provider": info["provider"], "model_digest": info["model_digest"],
                  "admission": "offline_projection_only"},
        "coverage": counts, "selection_reasons": info["explanations"], "reasons": info["reasons"],
        "approved_instructions": info["approved_instructions"], "approved_rules": info["approved_rules"],
        "advisory_facts": info["advisory_facts"], "sizing": info["sizing"], "failure_bytes": info["failure_bytes"],
        "next_action": (hold.recovery[0]["action"] if hold is not None else
                        "supply_later_stage_inputs" if info["status"] == "provisional" else "validate_saved_plan"),
    }


def context_validate(
    manifest: ContextPlanManifest, task: ContextTask, *, repo: str | Path, base: str,
    artifact: bytes | None = None, grant: dict | None = None, no_cache: bool = False,
) -> ContextValidation:
    """Recheck exactly the saved source selection without ranking or cache lookup."""
    from .sanitization import SanitizationSession

    doc = manifest.to_document()
    subject = doc["request"]
    if type(base) is not str or not _COMMIT.fullmatch(base):
        raise _error("context_base_invalid", "Supply the full lowercase Git commit ID.", exit_code=2)
    if base != subject["base_commit"]:
        raise _stale()
    try:
        root, tree = _base(repo, base)
    except CodeSenseiError:
        raise _stale() from None
    request = _request(task, base, tree, subject["stage"])
    if request.to_document() != subject:
        raise _stale()
    report = context_explain(manifest)
    if error := context_result_error(report):
        raise error
    paths = {row["path"] for row in doc["selection"]["evidence"] if row["disposition"] == "selected"}
    data = task.to_document()
    model_digest = digest(data["route"]["model"]) if "model" in data["route"] else None
    if (report["route"]["provider"], report["route"]["model_digest"], report["approved_instructions"]) != (
        data["route"]["provider"], model_digest, len(data["approved_instructions"]),
    ):
        raise _stale()
    snapshot = None
    try:
        if data["mode"] == "selected":
            snapshot = _observed_snapshot(request, root, data, artifact, grant, paths)
            inventory, sources = snapshot.inventory, snapshot.sources
        else:
            if artifact is not None or grant is not None:
                raise _task_invalid()
            inventory, sources = _native_sources(root, request, paths)
        pinned = SelectionManifest(doc["selection"], request=request, inventory=inventory)
        pinned.require_ready()
        _verify_checkout(root, request, pinned)
        targets = tuple(edit["path"] for edit in subject["edit_targets"] if edit["operation"] == "create")
        fixed = SelectionPlan(subject["digest"], data["mode"], None, None, None, tuple(sorted(paths)), (), targets, (), ())
        checked = preflight_context(
            request, inventory, fixed, sources=sources,
            packet=_packet(request, data, compact_coverage=(
                doc["operator"].get("source_coverage_encoding") == COMPACT_SOURCE_COVERAGE
            )),
            sanitizer=SanitizationSession(task_scope=subject["digest"]), obligations=_approvals(data, snapshot),
        )
    except CodeSenseiError as error:
        if error.code in ("context_index_unavailable", "context_task_invalid", "context_route_invalid"):
            raise
        raise _stale() from None
    if (checked.status != report["status"] or checked.manifest != pinned or checked.wire_digest != doc["wire_digest"]
            or checked.redacted()["sizing"] != report["sizing"]):
        raise _stale()
    # Planning counts can include facts from candidates outside the saved selection.
    return {
        **report,
        "approved_rules": len(snapshot.approved_rules) if snapshot else 0,
        "advisory_facts": len(snapshot.advisory) if snapshot else 0,
        "validated": True,
        "next_action": ("supply_later_stage_inputs" if checked.status == "provisional"
                        else "review_context_before_admission"),
    }


def read_context_document(path: str | Path, *, manifest: bool = False) -> dict:
    """Read a bounded regular file. Saved manifests require private access."""
    try:
        name = Path(path).absolute()
        return loads(read_regular(name.parent, name.name, max_bytes=MAX_DOCUMENT_BYTES, private=manifest))
    except (CodeSenseiError, OSError, ValueError, TypeError):
        raise (_invalid() if manifest else _task_invalid()) from None
