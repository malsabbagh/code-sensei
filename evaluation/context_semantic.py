"""Replay frozen rankings on actual held-out cases without loading a model."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from code_sensei.context_contracts import ContextRequest
from code_sensei.context_profiles import SelectionPlan
from code_sensei.context_semantic import SCHEMA, FrozenRankPin, preview_ranking
from code_sensei.errors import CodeSenseiError

from .context_benchmark import (
    Adapter,
    Evidence,
    Selection,
    digest,
    measure,
    run_case,
    summarize,
    wire,
)
from .context_components import SNAPSHOT, observed_file
from .fixtures import CASES, PROTOCOL, RETRY_FILES, ROUTE, SOURCE_BASE, build_history, git, pinned_files
from .oracle import ORACLES

_RANKINGS = Path(__file__).with_name("context_rankings.json")
_RANKINGS_SHA = "3f83091d769b13abf245d802f8bc37af8740e4355e07c0625208e58b282ef993"
# Bind these scores to the existing held-out pin in expected.json, even if a future corpus updates that file.
_HELD_OUT_BASELINE_SHA = "ba3c14073216b7dd0fb56a2d3d87730557e972267b4870b800e2762a58f017b4"
_PREPROCESSING = digest("fixture-utf8-path-pin-v1")
_METHODS = ("lexical", "semantic")


def pin_ranking(method, request, inventory, mandatory, scores):
    encoder = "fixture-" + method
    rows = []
    for evidence in inventory:
        row = observed_file(evidence.path, evidence.content)
        rows.append({
            "path": evidence.path, "blob": row["blob"], "sha256": row["sha256"],
            "score": scores.get(evidence.path, 0) if evidence.path not in mandatory else 0,
        })
    rows.sort(key=lambda row: (-row["score"], row["path"]))
    result = {
        "schema": SCHEMA, "method": method, "encoder": encoder, "encoder_build": _RANKINGS_SHA,
        "preprocessing": _PREPROCESSING, "snapshot": SNAPSHOT, "request": request.to_document()["digest"],
        "candidates": rows,
    }
    return result


def receipt(value, *, pin=None):
    raw = wire(value)
    return raw, FrozenRankPin(
        value["method"], value["encoder"], value["encoder_build"], value["preprocessing"],
        value["snapshot"], hashlib.sha256(raw).hexdigest(),
    ) if pin is None else pin


def _request(case, commit, tree, paths, mandatory):
    return ContextRequest.seal({
        "repo": case.repository, "base_commit": commit, "base_tree": tree,
        "task_digest": digest(case.task), "acceptance_digest": digest("fixture"),
        "stage": "Coder", "attempt": 1, "policy": {"digest": "5" * 64, "scope_digest": digest(paths)},
        "budget": {"max_source_bytes": 4096, "max_input_bytes": case.wire_limit,
                   "max_evidence_items": len(paths)},
        "algorithms": {"selection": "optional-rank.v1", "coverage": "code-coverage.v1"},
        "read_scopes": list(case.read), "required_reads": sorted(set(mandatory) & set(case.read)),
        "write_scopes": list(case.write),
        "edit_targets": [{"path": path, "operation": "modify"} for path in case.write],
        "mode": "selected", "candidates": list(paths), "include_hints": [], "allow_partial": False,
        "input_refs": [{"port": "ranking.graph", "digest": SNAPSHOT}],
    })


def _trial(case, root, commit, tree, files, method, scores):
    reports = []

    def select(bench_request):
        paths = tuple(entry.path for entry in bench_request.inventory)
        # Code's read and edit obligations are independent of the ranking.
        mandatory = set(case.write)
        if case.repository.startswith("mesh-"):
            mandatory.update(RETRY_FILES)
        approved = _request(case, commit, tree, paths, mandatory)
        native = SelectionPlan(
            approved.to_document()["digest"], "selected", "bug", "implementation",
            None, tuple(sorted(mandatory)), (), (), (), (),
        )
        if not scores.keys() <= set(paths) - mandatory:
            raise ValueError("frozen ranking names an unavailable optional fixture")
        raw, pin = receipt(pin_ranking(method, approved, bench_request.inventory, mandatory, scores))

        def wire_bytes(sources):
            return max(measure(
                role, bench_request.max_attempts, bench_request, sources,
            ) for role in bench_request.roles)

        measured = []
        mandatory_paths = tuple(sorted(mandatory))
        capacity_refusal = False

        def measure_wire(sources):
            nonlocal capacity_refusal
            paths_seen = tuple(source["path"] for source in sources)
            try:
                size = wire_bytes([Evidence(source["path"], source["content"]) for source in sources])
            except CodeSenseiError as error:
                if error.code == "stage_input_capacity" and paths_seen == mandatory_paths:
                    details = error.recovery or ()
                    capacity_refusal = any(
                        isinstance(item, dict)
                        and item.get("action") == "review_input_capacity"
                        and item.get("field") == "max_input_bytes"
                        and type(item.get("required_bytes")) is int
                        and type(item.get("allowed_bytes")) is int
                        and item.get("allowed_bytes") == bench_request.max_input_bytes
                        and item.get("required_bytes") > bench_request.max_input_bytes
                        for item in details
                    )
                raise
            measured.append((paths_seen, size))
            return size

        decision = preview_ranking(
            approved, repository=root, native=native, pin=pin, raw=raw,
            max_optional_files=1,
            measure_wire=measure_wire,
        )
        reports.append(decision.redacted())
        if decision.status == "selected":
            return Selection(decision.paths)
        if (decision.status, decision.reason) == ("hold", "capacity"):
            # Pass through only if the benchmark's scope and evidence gates
            # succeed and the ranker's own mandatory measurement proved the hold.
            available = set(paths)
            covered = all(
                available.isdisjoint(group) or mandatory.intersection(group)
                for group in ORACLES[case.id].required
            )
            verified_call = (
                (decision.wire_bytes is None and capacity_refusal)
                or (decision.wire_bytes is not None
                    and decision.wire_bytes > bench_request.max_input_bytes
                    and (mandatory_paths, decision.wire_bytes) in measured)
            )
            if mandatory <= available and covered and verified_call:
                return Selection(native.required_paths)
        return Selection(hold=True)

    row = run_case(case, commit, files, Adapter(method, PROTOCOL, select))
    oracle = ORACLES[case.id]
    relevant = set(oracle.optional) | {path for group in oracle.required for path in group}
    selected = row["selection"]["files"]
    return row, {
        "case": case.id, "recall": row["selection"]["required_recall"],
        "distractors": len(set(selected) - relevant),
        "prompt_bytes": max(row["payload"]["preview_bytes"].values()),
        "verified": row["outcome"]["verified"], "outcome": row["outcome"]["decision"],
        "preflight": row["preflight"],
        "preview": reports[0] if reports else {"reason": "native_preflight_hold"},
    }


def _verify_held_out_baseline(cases, histories):
    """Verify the full-scope baseline on the exact histories that will receive scores."""
    rows = []
    for case in cases:
        _, commit, _, files = histories[case.repository]
        rows.append(run_case(case, commit, files, adapter=None))
    stable = {
        "source_base": SOURCE_BASE, "split": "held-out", "mode": "full-scope", "selector": "full-scope",
        "protocol": PROTOCOL, "qualification": "offline_fixture_only", "route": ROUTE, "model": None,
        "trial_order": [case.id for case in cases], "cases": rows, "summary": summarize(rows),
    }
    if digest(stable) != _HELD_OUT_BASELINE_SHA or not all(row["outcome"]["matches_oracle"] for row in rows):
        raise ValueError("frozen held-out baseline mismatch")


def replay():
    raw = _RANKINGS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != _RANKINGS_SHA:
        raise ValueError("frozen ranking identity mismatch")
    fixture = json.loads(raw)
    cases = [case for case in CASES if case.split == "held-out"]
    if set(fixture["cases"]) != {case.id for case in cases}:
        raise ValueError("frozen ranking cases differ from the held-out split")
    trial_rows = {method: [] for method in _METHODS}
    summaries = {method: [] for method in _METHODS}
    with TemporaryDirectory(prefix="code-context-rank-replay-") as temporary:
        histories = {}
        for case in cases:
            if case.repository not in histories:
                root, commit = build_history(Path(temporary).resolve(), case.repository)
                tree = git(root, "rev-parse", f"{commit}^{{tree}}").decode().strip()
                histories[case.repository] = root, commit, tree, pinned_files(root, commit)
        _verify_held_out_baseline(cases, histories)
        for case in cases:
            for method in _METHODS:
                row, summary = _trial(case, *histories[case.repository], method,
                                      fixture["cases"][case.id][method])
                trial_rows[method].append(row)
                summaries[method].append(summary)
    return {
        "qualification": "scripted_fixture_only", "ranking_sha256": _RANKINGS_SHA,
        "disposition": "defer_real_semantic_adoption",
        "methods": {
            method: {"cases": summaries[method], "rollup": summarize(trial_rows[method])}
            for method in _METHODS
        },
    }


if __name__ == "__main__":
    print(json.dumps(replay(), indent=2, sort_keys=True))
