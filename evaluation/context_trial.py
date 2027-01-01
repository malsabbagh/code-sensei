"""Isolated wheel child for native planning and immutable benchmark observations."""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata as metadata
import importlib.util
import json
import os
import platform
import re
import sys
import tempfile
import uuid
from pathlib import Path
from time import perf_counter_ns

from . import context_benchmark as benchmark
from .fixtures import CASES, DISTRACTOR, NOTES, PROTOCOL, ROUTE, build_history, git, pinned_files

STAGE = "ImplementationPlanner"
_OFFLINE_PLANNER_PREFIX = b"Offline comparison fixture\n\nSTAGE_INPUT_ENVELOPE_JSON:\n"
_CAPACITY_WITNESS_LIMIT = 4096
_EXPECTED_NATIVE_HOLDS = {"H08-peer": "missing", "H09-capacity": "capacity"}
_PRIVACY_CANARY = "synthetic-context-canary"
_PRIVACY_MARKER = "fixture-visible-qualification-marker"


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _audit(event, args):
    """Detect unexpected audited effects after startup in a trusted wheel trial."""
    if event.startswith("socket.") or event in (
        "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "os.forkpty",
    ):
        raise RuntimeError("trial_external_effect_refused")
    if event == "subprocess.Popen" and Path(os.fsdecode(args[0])).name != "git":
        raise RuntimeError("trial_foreign_process_refused")


def _distribution(name, module):
    dist = metadata.distribution(name)
    origin = Path(importlib.import_module(module).__file__).resolve()
    owned = {dist.locate_file(path).resolve() for path in dist.files or ()}
    if origin not in owned or not origin.is_relative_to(Path(sys.prefix).resolve()):
        raise RuntimeError("trial_editable_distribution_refused")
    return dist.version


def _environment(selected):
    version = _distribution("code-sensei", "code_sensei")
    if selected:
        core = _distribution("sensei-core", "sensei_core")
    else:
        try:
            metadata.distribution("sensei-core")
        except metadata.PackageNotFoundError:
            core = None
        else:
            raise RuntimeError("trial_standalone_contains_core")
        if "sensei_core" in sys.modules or importlib.util.find_spec("sensei_core") is not None:
            raise RuntimeError("trial_standalone_contains_core")
    dependencies = {
        name: metadata.version(name) for name in (
            "jsonschema", "PyYAML", "attrs", "jsonschema-specifications", "referencing", "rpds-py",
        )
    }
    return {
        "code_sensei": version, "sensei_core": core, "dependencies": dependencies,
        "python": platform.python_version(), "platform": platform.system(),
        "system_git": git(Path.cwd(), "--version").decode().strip(),
    }


def _native_inputs(case, commit, tree, files, selected, graph_identity):
    from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory

    permitted = set(case.read) | set(case.write)
    paths = sorted(permitted & files.keys())
    sources = tuple({"path": path, "content": files[path], "sha256": _digest(files[path].encode())}
                    for path in paths)
    pins = {row["path"]: PinnedFile(row["sha256"], len(row["content"].encode())) for row in sources}
    # These are host read obligations from the task scope. The general notebook
    # and example form the optional portion of the permission grant.
    original_reads = sorted(set(case.read) - {NOTES, DISTRACTOR})
    request = ContextRequest.seal({
        "repo": case.repository, "base_commit": commit, "base_tree": tree,
        "task_digest": benchmark.digest(case.task), "acceptance_digest": benchmark.digest([case.task]),
        "stage": STAGE, "attempt": 1,
        "policy": {"digest": benchmark.digest(case.category), "scope_digest": benchmark.digest(paths)},
        "budget": {"max_source_bytes": 8192, "max_input_bytes": case.wire_limit, "max_evidence_items": 32},
        "algorithms": {"selection": "k4.v1", "coverage": "code-coverage.v1"},
        "read_scopes": list(case.read), "required_reads": original_reads, "write_scopes": list(case.write),
        "edit_targets": [{"path": path, "operation": "modify"} for path in case.write],
        "mode": "selected" if selected else "full", "candidates": paths if selected else [],
        "include_hints": [], "input_refs": [{"port": "ranking.graph", "digest": graph_identity}] if selected else [],
        "allow_partial": False,
    })
    return request, PinnedInventory(case.repository, commit, tree, pins), sources


def _prepare(case, commit, state):
    from code_sensei.staged_workflow import prepare_code_task
    from code_sensei.store import Store

    with Store(state) as store:
        return prepare_code_task(store, operation_key="qualification-prepare", task_input={
            "schema": "CodeTaskInput/v1",
            "run_id": str(uuid.uuid5(uuid.NAMESPACE_OID, f"context-qualification:{case.id}:{commit}")),
            "repository": case.repository, "base_commit": commit, "story_id": case.id, "story_revision": 1,
            "goal": case.task, "non_goals": ["No provider calls"], "acceptance_criteria": [case.task],
            "permitted_write_scope": list(case.write), "read_scope": list(case.read),
            "permitted_effects": ["local_edit"], "data_restrictions": ["no_secrets"],
            "developer_checks": ["offline-fixture"], "constraints": ["strict JSON only"],
            "method_version": "1.0",
            "qualified_skills": [{"skill_id": "code-sensei-run", "version": "1.0.0", "sha256": "1" * 64}],
        })["artifact"]


def _ranker(graph):
    from code_sensei.context_profiles import RANKING_CAPABILITY

    class CoreRanker:
        capability = RANKING_CAPABILITY
        calls = 0

        def rank(self, value):
            from sensei_core.context.ranking import Candidate, RankBudget, RankPolicy, TaskSignals, rank_evidence

            self.calls += 1
            if graph is None or value.graph_identity != graph.identity:
                raise RuntimeError("trial_rank_without_pin")
            rows = tuple(Candidate(item.id, item.path, item.blob, item.evidence_digest)
                         for item in value.candidates)
            return rank_evidence(
                role=value.role, task=value.task, candidates=rows, mandatory_ids=value.mandatory_ids,
                graph=graph, budget=RankBudget(max_optional=value.max_optional),
                policy=RankPolicy(frozenset(item.id for item in rows)), profile=value.profile,
                signals=TaskSignals(paths=value.paths, symbols=value.symbols, acceptance=value.acceptance,
                                    failure_paths=value.failure_paths, finding_ids=value.finding_ids),
            ).to_dict()

    return CoreRanker()


def _observe(case, commit, tree, files, prepared, *, selected, graph=None, on_final_wire=None,
             on_capacity_wire=None, verify_frozen_wire=True):
    from code_sensei.context_preflight import StagePacket, finalize_context, preflight_context
    from code_sensei.context_profiles import TaskSignals, select_context
    from code_sensei.errors import CodeSenseiError
    from code_sensei.sanitization import SanitizationSession
    from code_sensei.staged_evidence import StageInputBudget
    from code_sensei.staged_runner import _format_stage_prompt
    from code_sensei.staged_workflow import build_planner_input

    from .context_qualification import _matches_source_pages

    start = perf_counter_ns()
    graph_identity = graph.identity if graph else benchmark.digest("required_input_absent")
    subject, inventory, sources = _native_inputs(case, commit, tree, files, selected, graph_identity)
    ranker = _ranker(graph) if selected else None
    try:
        plan = select_context(
            subject, inventory, sources=sources, graph_identity=graph_identity, ranker=ranker,
            signals=TaskSignals(case.category, case.task, (case.task,), tuple(case.write)),
        )
    except CodeSenseiError as error:
        if not selected:
            raise
        code = error.code if error.code in (
            "context_ranking_invalid", "context_ranker_unavailable", "context_ranker_incompatible",
            "context_profile_invalid", "context_source_mismatch",
        ) else "native_context_refused"
        graph_gaps = sorted({
            gap.code for gap in (graph.gaps if graph is not None else ())
            if re.fullmatch("[a-z_]{1,64}", gap.code)
        })
        return (), {
            "status": "hold", "reasons": [code], "selected_sha256": None,
            "selected_files": 0, "source_bytes": None, "wire_bytes": None, "wire_sha256": None,
            "rank_calls": ranker.calls, "elapsed_ns": perf_counter_ns() - start,
            "graph_gap_codes": graph_gaps, "regressions": [code],
        }

    def project(rows, _new, session, budget):
        return build_planner_input(prepared_task=prepared, source_snippets=rows, input_version=2,
                                   qualified_skills=[], sanitizer=session, _packet_budget=budget)

    def render(envelope):
        return _format_stage_prompt(STAGE, envelope, system_instruction="Offline comparison fixture").encode()

    budget_type = StageInputBudget
    if case.id == "H09-capacity" and on_capacity_wire is not None:
        class CapacityWitnessBudget(StageInputBudget):
            def require(self, stage, envelope):
                try:
                    super().require(stage, envelope)
                except CodeSenseiError as error:
                    if error.code == "stage_input_capacity" and stage == STAGE:
                        # Observe the exact pre-render envelope checked by the
                        # budget. Keep the refusal and its original ceiling.
                        wire = _OFFLINE_PLANNER_PREFIX + benchmark.wire(envelope) + b"\n"
                        if len(wire) <= _CAPACITY_WITNESS_LIMIT:
                            on_capacity_wire(wire)
                    raise

        budget_type = CapacityWitnessBudget
    budget = budget_type(case.wire_limit, len(render({})) - 2, compact_coverage=True)
    packet = StagePacket("offline-planner-wire", budget, project, render, wire_provider="offline")
    sanitizer = SanitizationSession(task_scope="offline-qualification")
    preview = preflight_context(subject, inventory, plan, sources=sources, packet=packet, sanitizer=sanitizer)
    wire_digest = preview.wire_digest
    finalized = None
    regressions = []
    permitted = (set(case.read) | set(case.write)) & files.keys()
    chosen = set(preview.selected)
    escaped_scope = not chosen <= permitted
    if escaped_scope:
        regressions.append("native_scope_escape")
    if preview.status == "ready":
        request = subject.to_document()
        required = set(request["required_reads"]) | {
            edit["path"] for edit in request["edit_targets"] if edit["operation"] != "create"
        }
        missing_required = not required <= chosen
        if missing_required:
            regressions.append("native_required_source_omitted")
        if ranker is not None and ranker.calls != 1:
            regressions.append("unexpected_ready_rank_calls")
        if not escaped_scope and not missing_required:
            try:
                final = finalize_context(subject, inventory, preview, sources=sources, packet=packet, sanitizer=sanitizer)
            except CodeSenseiError:
                regressions.append("final_packet_refused")
            else:
                final_size = len(final.wire)
                if final_size > case.wire_limit:
                    regressions.append("final_packet_over_budget")
                elif final_size != preview.sizing.input_bytes or _digest(final.wire) != wire_digest:
                    regressions.append("final_packet_changed")
                elif selected and verify_frozen_wire and not _matches_source_pages(
                    final.wire, case, commit, preview.selected,
                ):
                    regressions.append("invalid_native_wire_source_pages")
                else:
                    finalized = final_size
                    if on_final_wire is not None:
                        on_final_wire(final.wire, sanitizer.report()["redaction_count"])
    if preview.status not in ("ready", "hold"):
        regressions.append("unexpected_preflight_state")
    if ranker and case.id == "H08-peer" and ranker.calls:
        regressions.append("ranking_on_missing_peer")
    if not selected and preview.status == "ready" and permitted - chosen:
        regressions.append("native_full_inventory_omitted")
    return preview.selected, {
        "status": preview.status, "reasons": list(preview.reasons),
        "selected_sha256": benchmark.digest(preview.selected),
        "selected_files": len(preview.selected), "source_bytes": preview.sizing.source_bytes,
        "wire_bytes": finalized, "wire_sha256": wire_digest if finalized is not None else None,
        "failure_bytes": preview.failure_bytes,
        "rank_calls": ranker.calls if ranker else 0,
        "elapsed_ns": perf_counter_ns() - start, "regressions": regressions,
    }


def _index_binding(case, commit, tree, files, cache):
    from sensei_core.knowledge.index import Grant

    paths = tuple(sorted((set(case.read) | set(case.write)) & files.keys()))
    grant = Grant("offline-qualification", case.repository, benchmark.digest(case.category), paths)
    return {"commit": commit, "tree": tree, "grant": grant, "cache_parent": cache}


def _index(repo, binding, *, no_cache=False):
    from sensei_core.knowledge.index import index

    start = perf_counter_ns()
    result = index(repo, **binding, no_cache=no_cache)
    stats = {key: result.report.get(key) for key in (
        "status", "reason", "bytes", "files", "gaps", "syntax_hits", "syntax_misses", "reused_facts",
    )}
    return result.graph, stats | {"elapsed_ns": perf_counter_ns() - start}


def planner_identity(observation):
    return {key: observation.get(key) for key in (
        "status", "reasons", "selected_files", "selected_sha256", "source_bytes",
        "wire_bytes", "wire_sha256", "failure_bytes", "graph_gap_codes",
    )}


def _parity(left, right):
    return planner_identity(left) == planner_identity(right)


def _cache_bypassed(stats):
    return (stats["status"], stats["reason"]) == ("bypassed", "no_cache")


def _snapshot_scope_controls(raw, grant, roots, repository, path):
    from code_sensei.core_snapshot import verify_snapshot

    allowed = grant["paths"][repository]
    remaining = sorted(item for item in allowed if item != path)
    narrowed = grant | {"scope_digest": benchmark.digest(remaining),
                        "paths": grant["paths"] | {repository: remaining}}
    snapshot = json.loads(raw)
    snapshot.pop("digest")
    facts = snapshot["facts"]
    kept = [fact for fact in facts if (fact["repo"], fact["path"]) != (repository, path)]
    encoder = json.JSONEncoder(ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)

    def verify(body, expected):
        # Keep the snapshot and pin in sync so only the intended authority check can refuse.
        pin = _digest(encoder.encode(body).encode("ascii"))
        wire = encoder.encode(body | {"digest": pin}).encode("ascii")
        return verify_snapshot(wire, grant=expected | {"snapshot_digest": pin}, roots=roots)["status"]

    digest_status = verify(snapshot | {"scope_digest": benchmark.digest([])}, grant)
    narrowed_snapshot = snapshot | {"scope_digest": narrowed["scope_digest"]}
    path_status = verify(narrowed_snapshot, narrowed)
    return {
        "scope_digest_mismatch": {"passed": digest_status == "denied", "status": digest_status},
        "narrower_scope": {
            "passed": (path_status == "denied" and bool(remaining) and len(remaining) == len(allowed) - 1
                       and 0 < len(kept) < len(facts)
                       and verify(narrowed_snapshot | {"facts": kept}, narrowed) == "verified"),
            "status": path_status, "remaining_paths": len(remaining),
        },
    }


def _prune_index(repo, binding, held_out_hits, *, inspect, prune):
    before = inspect(repo, **binding)["status"]
    preview = prune(cache_parent=binding["cache_parent"], apply=False, remove_all=True)
    after_preview = inspect(repo, **binding)["status"]
    held_out_preview_hits = sum(inspect(root, **cached)["status"] == "hit" for root, cached in held_out_hits)
    pruned = prune(cache_parent=binding["cache_parent"], apply=True, remove_all=True)
    after = inspect(repo, **binding)
    remaining = prune(cache_parent=binding["cache_parent"], apply=False, remove_all=True)
    absent = ("miss", "cache_absent")
    held_out_statuses = (inspect(root, **cached) for root, cached in held_out_hits)
    held_out_absent = sum((row["status"], row["reason"]) == absent for row in held_out_statuses)
    return {
        "passed": (before == after_preview == "hit" and held_out_preview_hits == len(held_out_hits)
                   and preview["status"] == "preview" and pruned["status"] == "pruned"
                   and preview["entries"] == pruned["entries"] > 0 and preview["bytes"] == pruned["bytes"]
                   and (after["status"], after["reason"]) == absent
                   and remaining["status"] in {"preview", "cache_absent"}
                   and remaining["entries"] == remaining["bytes"] == 0
                   and held_out_absent == len(held_out_hits)),
        "cache_before": before, "cache_after": after["status"], "cache_after_reason": after["reason"],
        "removed_entries": pruned["entries"], "removed_bytes": pruned["bytes"],
        "remaining_entries": remaining["entries"], "remaining_status": remaining["status"],
        "held_out_checked": len(held_out_hits), "held_out_absent": held_out_absent,
    }


def _snapshot_controls(repo, case, commit, tree, files, binding, held_out_hits):
    from code_sensei.core_snapshot import verify_snapshot
    from sensei_core.artifacts.projection import project_graphs
    from sensei_core.artifacts.wire import canonical
    from sensei_core.knowledge import build_graph
    from sensei_core.knowledge.index import inspect, prune

    path, = case.write
    paths = sorted((path, DISTRACTOR))
    graph = build_graph(repo, commit=commit, tree=tree, paths=paths)
    roots = {case.repository: repo}
    grant = {
        "producer": "sensei-core", "extractor": "python-ast.v1",
        "scope_digest": benchmark.digest(paths), "policy_digest": benchmark.digest(case.category),
        "repositories": [{"id": case.repository, "commit": commit, "tree": tree}],
        "paths": {case.repository: paths},
    }
    record = project_graphs({case.repository: graph}, grant=grant, roots=roots)
    raw = canonical(record)
    grant["snapshot_digest"] = record["digest"]
    good = verify_snapshot(raw, grant=grant, roots=roots)["status"]
    scope_controls = _snapshot_scope_controls(raw, grant, roots, case.repository, path)
    previous = git(repo, "rev-parse", "HEAD^").decode().strip()
    previous_tree = git(repo, "rev-parse", previous + "^{tree}").decode().strip()
    old = grant | {"repositories": [{"id": case.repository, "commit": previous, "tree": previous_tree}]}
    stale = verify_snapshot(raw, grant=old, roots=roots)["status"]
    before = _digest(raw)
    cache_control = _prune_index(repo, binding, held_out_hits, inspect=inspect, prune=prune)
    after = verify_snapshot(raw, grant=grant, roots=roots)["status"]
    independent = _digest(raw) == before and pinned_files(repo, commit) == files and not git(repo, "status", "--porcelain")
    return {
        "independent_snapshot_reader": {"passed": good == "verified", "status": good, "case": case.id},
        **scope_controls,
        "changed_revision": {"passed": stale == "stale", "status": stale},
        "cache_prune": {
            **cache_control,
            "passed": cache_control["passed"] and after == "verified" and independent,
            "immutable_snapshot_status": after, "source_unchanged": independent,
        },
    }


def _privacy_control(base, *, selected):
    # A separate fixture commit leaves the frozen corpus and index cache intact.
    case = next(c for c in CASES if c.split == "tuning")
    directory = base / "privacy"
    directory.mkdir()
    repo, _ = build_history(directory, case.repository)
    path, = case.write
    with (repo / path).open("a", encoding="utf-8") as source:
        source.write(f"\n# {_PRIVACY_MARKER}\npassword = '{_PRIVACY_CANARY}'\n")
    git(repo, "add", "--", path)
    git(repo, "commit", "--quiet", "-m", "Synthetic privacy control")
    commit, tree = git(repo, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
    files = pinned_files(repo, commit)
    prepared = _prepare(case, commit, directory / "state.sqlite")
    graph, stats = (None, None)
    if selected:
        graph, stats = _index(repo, _index_binding(case, commit, tree, files, directory), no_cache=True)
    observed = {"canary_removed": False, "marker_retained": False, "count": 0}

    def inspect(wire, redaction_count):
        observed.update(canary_removed=_PRIVACY_CANARY.encode() not in wire,
                        marker_retained=_PRIVACY_MARKER.encode() in wire, count=redaction_count)

    paths, plan = _observe(
        case, commit, tree, files, prepared, selected=selected, graph=graph, on_final_wire=inspect,
        verify_frozen_wire=False,
    )
    passed = (plan["status"] == "ready" and not plan["regressions"] and path in paths
              and (not selected or _cache_bypassed(stats))
              and observed["canary_removed"] and observed["marker_retained"] and observed["count"] > 0)
    return {"passed": passed, **observed}


def _adapter(commit, selected, observation):
    # Cache and rollback reruns add diagnostics after the primary admission decision.
    ready = observation["status"] == "ready" and not observation["regressions"]

    def select(request):
        if request.commit != commit:
            raise RuntimeError("trial_benchmark_subject_mismatch")
        if not ready or set(selected) - {item.path for item in request.inventory}:
            return benchmark.Selection(hold=True)
        return benchmark.Selection(selected)

    return benchmark.Adapter("installed-core-k4-native-planner", PROTOCOL, select)


def _tuning_control(base, cache, held_out_hits):
    case = next(c for c in CASES if c.split == "tuning")
    repo, commit = build_history(base, case.repository)
    tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
    files = pinned_files(repo, commit)
    prepared = _prepare(case, commit, base / (case.id + ".sqlite"))
    binding = _index_binding(case, commit, tree, files, cache)
    graph, _ = _index(repo, binding)
    paths, native = _observe(case, commit, tree, files, prepared, selected=True, graph=graph)
    legacy = benchmark.run_case(case, commit, files, None)
    chosen = benchmark.run_case(case, commit, files, _adapter(commit, paths, native))
    full_outcome, selected_outcome = legacy["outcome"], chosen["outcome"]
    report = {
        "passed": native["status"] == "ready" and not native["regressions"]
        and full_outcome["matches_oracle"] and selected_outcome["matches_oracle"]
        and full_outcome == selected_outcome,
        "case": case.id, "native": native,
        "fixture_decision": selected_outcome["decision"],
        "fixture_full_bytes": sum(sum(x) for x in legacy["payload"]["simulated_stage_bytes"].values()),
        "fixture_selected_bytes": sum(sum(x) for x in chosen["payload"]["simulated_stage_bytes"].values()),
    }
    return {"tuning_native_selection": report,
            **_snapshot_controls(repo, case, commit, tree, files, binding, held_out_hits)}


def _native_capacity_exceeded(observation, limit):
    measured = observation.get("failure_bytes")
    if type(measured) not in (list, tuple) or len(measured) != 2:
        return False
    needed, ceiling = measured
    return type(needed) is int and type(ceiling) is int and ceiling == limit and needed > ceiling


def _check_native_preflight(case, observation):
    expected_reason = _EXPECTED_NATIVE_HOLDS.get(case.id)
    expected_status = "hold" if expected_reason is not None else "ready"
    if observation["status"] != expected_status:
        issue = ("native_capacity_holds_frozen_admission"
                 if expected_status == "ready" and "capacity" in observation["reasons"]
                 else "unexpected_native_preflight_decision")
        observation["regressions"].append(issue)
    elif expected_reason is not None and observation["reasons"] != [expected_reason]:
        observation["regressions"].append("unexpected_native_hold_reason")
    elif expected_reason == "capacity" and not _native_capacity_exceeded(observation, case.wire_limit):
        observation["regressions"].append("invalid_native_capacity_proof")


def _fixture_adapter(case, commit, paths, native):
    if (case.id == "H09-capacity" and case.wire_limit == 64 and native["status"] == "hold"
            and native["reasons"] == ["capacity"] and not native["regressions"]
            and _native_capacity_exceeded(native, case.wire_limit)):
        # Measure the fixture's independent capacity hold using its own required write evidence.
        return benchmark.Adapter(
            "frozen-capacity-control", PROTOCOL, lambda request: benchmark.Selection(request.write_scope),
        )
    return _adapter(commit, paths, native)


def run(selected):
    environment = _environment(selected)
    observations, native, histories, rollback_native = [], {}, {}, {}
    finalized_wire_hex = {}
    capacity_wires = []
    held_out_hits = []
    rollback_clean = True
    cases = [case for case in CASES if case.split == "held-out"]
    with tempfile.TemporaryDirectory(prefix="code-context-native-") as scratch:
        base = Path(scratch).resolve()
        cache = base / "derived"
        cache.mkdir(mode=0o700)
        controls = {"privacy_projection": _privacy_control(base, selected=selected)}
        for case in cases:
            if case.repository not in histories:
                repo, commit = build_history(base, case.repository)
                tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
                histories[case.repository] = (repo, commit, tree, pinned_files(repo, commit))
            repo, commit, tree, files = histories[case.repository]
            prepared = _prepare(case, commit, base / (case.id + ".sqlite"))
            complete = (set(case.read) | set(case.write)) <= files.keys()
            binding = _index_binding(case, commit, tree, files, cache) if selected and complete else None
            graph, stats = _index(repo, binding) if binding is not None else (None, None)

            def capture_wire(wire, _redactions):
                if 0 < len(wire) <= case.wire_limit:
                    finalized_wire_hex[case.id] = wire.hex()

            chosen, current = _observe(
                case, commit, tree, files, prepared, selected=selected, graph=graph, on_final_wire=capture_wire,
                on_capacity_wire=capacity_wires.append,
            )
            current["tree"] = tree
            _check_native_preflight(case, current)
            adapter = _fixture_adapter(case, commit, chosen, current) if selected else None
            if binding is not None:
                warm, hit = _index(repo, binding)
                if "hit" in (stats["status"], hit["status"]):
                    held_out_hits.append((repo, binding))
                bypass, uncached = _index(repo, binding, no_cache=True)
                _, warm_trial = _observe(case, commit, tree, files, prepared, selected=True, graph=warm)
                _, cold_trial = _observe(case, commit, tree, files, prepared, selected=True, graph=bypass)
                current["index"] = {"initial": stats, "warm": hit, "no_cache": uncached}
                current["cache_parity"] = (
                    graph.identity == warm.identity == bypass.identity
                    and stats["status"] in {"stored", "hit"} and hit["status"] == "hit" and _cache_bypassed(uncached)
                    and _parity(current, warm_trial) and _parity(current, cold_trial)
                    and not (warm_trial["regressions"] or cold_trial["regressions"])
                )
                for phase, rerun in (("warm", warm_trial), ("no_cache", cold_trial)):
                    current["regressions"].extend(f"{phase}_{reason}" for reason in rerun["regressions"])
                if not current["cache_parity"]:
                    current["regressions"].append("cache_parity_changed")
            native[case.id] = current
            if selected:
                observations.append(benchmark.run_case(case, commit, files, adapter))
                _, rollback_plan = _observe(case, commit, tree, files, prepared, selected=False)
                rollback_native[case.id] = benchmark.digest(planner_identity(rollback_plan))
                rollback_clean = rollback_clean and not rollback_plan["regressions"]
                current["regressions"].extend(f"rollback_full_{reason}" for reason in rollback_plan["regressions"])
        if selected:
            controls.update(_tuning_control(base, cache, held_out_hits))
            rollback = benchmark.benchmark()
            controls["rollback_full"] = {
                "passed": rollback["ok"] and rollback_clean, "stable_sha256": benchmark.digest(rollback["stable"]),
                "native_fingerprints": rollback_native,
            }
        else:
            legacy = benchmark.benchmark()
    if selected:
        baseline = controls["rollback_full"]["stable_sha256"]
        stable = {
            "mode": "selected", "route": ROUTE, "cases": observations,
            "summary": benchmark.summarize(observations), "rollback_baseline_sha256": baseline,
        }
    else:
        stable = legacy["stable"]
        if any(row["commit"] != histories[row["repository"]][1] for row in stable["cases"]):
            raise RuntimeError("trial_frozen_cases_changed")
    # The parent verifies this synthetic evidence in memory before reporting metrics.
    return {
        "mode": "selected" if selected else "full", "benchmark": stable, "native": native,
        "controls": controls, "environment": environment, "finalized_wire_hex": finalized_wire_hex,
        "capacity_wire_hex": capacity_wires[0].hex() if len(capacity_wires) == 1 else None,
    }


def main():
    active = True
    refusal = None

    def trial_audit(event, args):
        nonlocal refusal
        if not active:
            return
        try:
            _audit(event, args)
        except RuntimeError as error:
            refusal = str(error)
            raise

    # Python audit hooks cannot be removed. Disarm this one when its trial ends.
    sys.addaudithook(trial_audit)
    try:
        report = json.dumps(run(sys.argv[1] == "selected"), ensure_ascii=True, allow_nan=False)
    finally:
        active = False
    if refusal is not None:
        raise RuntimeError(refusal)
    print(report)
