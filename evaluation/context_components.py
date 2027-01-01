"""Replay optional Code component agreement against the frozen native benchmark."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from code_sensei.context_components import SCHEMA, ComponentPin, preview_component
from code_sensei.context_contracts import ContextRequest
from code_sensei.context_profiles import SelectionPlan

from . import context_benchmark as benchmark
from .context_benchmark import (
    Adapter,
    Selection,
    digest,
    measure,
    summarize,
    wire,
)
from .fixtures import CASES, PROTOCOL, build_history, git, pinned_files

BUILD = "7" * 64
SNAPSHOT = "9" * 64
PRODUCER = "public-fixture"
MATRIX = {
    "python-ast": "retain_native_baseline",
    "tree-sitter": "defer_installed_qualification",
    "scip": "defer_installed_qualification",
    "fts5": "reject_measured_core_configuration",
    "graph": "retain_bounded_native_signals_defer_alternatives",
}


def fixture_payload(capability, subject, files, order, *, links=()):
    return {
        "schema": SCHEMA, "capability": capability, "producer": PRODUCER, "build": BUILD,
        "snapshot": SNAPSHOT, "request": subject.to_document()["digest"],
        "files": files, "links": list(links), "order": list(order),
    }


def receipt(value):
    raw = wire(value)
    return raw, ComponentPin(value["capability"], PRODUCER, BUILD, SNAPSHOT, hashlib.sha256(raw).hexdigest())


def observed_file(path, text, *, spans=(), coverage="covered"):
    data = text.encode()
    return {
        "path": path, "blob": hashlib.sha1(
            f"blob {len(data)}\0".encode() + data, usedforsecurity=False,
        ).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "language": "python" if path.endswith(".py") else "typescript" if path.endswith(".ts") else "text",
        "coverage": coverage, "spans": list(spans),
    }


def _compare_case(case, root, commit, tree, files, baseline):
    expected_preview = {
        "admitted": ("agreement", "verified_preview"),
        "stage_input_capacity": ("hold", "capacity"),
    }.get(baseline["preflight"])
    preview_reports = []

    def select(bench_request):
        paths = tuple(entry.path for entry in bench_request.inventory)
        writes = set(case.write)
        approved = ContextRequest.seal({
            "repo": case.repository, "base_commit": commit, "base_tree": tree,
            "task_digest": digest(case.task), "acceptance_digest": digest("fixture"),
            "stage": "Coder", "attempt": 1,
            "policy": {"digest": "5" * 64, "scope_digest": digest(paths)},
            "budget": {"max_source_bytes": 4096, "max_input_bytes": case.wire_limit,
                       "max_evidence_items": 32},
            "algorithms": {"selection": "native-full.v1", "coverage": "code-coverage.v1"},
            "read_scopes": list(case.read), "required_reads": list(set(case.read) & set(paths)),
            "write_scopes": list(writes),
            "edit_targets": [{"path": path, "operation": "modify"} for path in sorted(writes)],
            "mode": "selected", "candidates": list(paths), "include_hints": [],
            "input_refs": [{"port": "ranking.graph", "digest": SNAPSHOT}], "allow_partial": False,
        })
        native = SelectionPlan(
            approved.to_document()["digest"], "selected", "bug", "implementation",
            None, paths, (), (), (), (),
        )
        evidence = [observed_file(entry.path, entry.content) for entry in bench_request.inventory]
        raw, pin = receipt(fixture_payload("python-ast", approved, evidence, paths))
        measurements = []

        def measure_selection(rows):
            selected = [benchmark.Evidence(row["path"], row["content"]) for row in rows]
            size = max(measure(role, case.max_attempts, bench_request, selected)
                       for role in bench_request.roles)
            measurements.append((tuple(selected), size))
            return size

        preview = preview_component(
            approved, repository=root, native=native, pin=pin, raw=raw,
            measure_wire=measure_selection,
        )
        preview_reports.append(preview.redacted())
        # Only replay the paths for a matched preview. A corroborated capacity
        # hold then preserves the native gate's complete byte measurements.
        if ((preview.status, preview.reason) == expected_preview
                and preview.selected == len(paths)
                and measurements == [(bench_request.inventory, preview.wire_bytes)]):
            return Selection(paths)
        return Selection(hold=True)

    replayed = benchmark.run_case(case, commit, files, Adapter("component-fixture", PROTOCOL, select))
    return replayed, preview_reports


def replay():
    full = benchmark.benchmark(split="held-out")
    expected = json.loads(Path(__file__).with_name("expected.json").read_bytes())["held-out"]
    baseline_verified = digest(full["stable"]) == expected
    cases = (case for case in CASES if case.split == "held-out")
    summaries, rows = [], []
    with TemporaryDirectory(prefix="code-context-components-") as temporary:
        histories = {}
        for case, baseline in zip(cases, full["stable"]["cases"], strict=True):
            if case.repository not in histories:
                root, commit = build_history(Path(temporary).resolve(), case.repository)
                tree = git(root, "rev-parse", f"{commit}^{{tree}}").decode().strip()
                histories[case.repository] = root, commit, tree, pinned_files(root, commit)
            root, commit, tree, files = histories[case.repository]
            replayed, preview_reports = _compare_case(case, root, commit, tree, files, baseline)
            rows.append(replayed)
            summaries.append({
                "id": case.id, "equal": replayed == baseline,
                "preview": preview_reports[0] if preview_reports else {"reason": "native_preflight_hold"},
                "paths": replayed["selection"]["requested_count"],
                "mandatory_recall": replayed["selection"]["required_recall"],
                "preview_bytes": max(replayed["payload"]["preview_bytes"].values()),
                "outcome": replayed["outcome"]["decision"],
            })
    return {
        "qualification": "fixture_only", "cases": summaries, "summary": summarize(rows),
        "baseline_verified": baseline_verified, "oracle_mismatches": full["oracle_mismatches"],
        "adoption": MATRIX, "agrees": baseline_verified and full["ok"] and all(case["equal"] for case in summaries),
    }


if __name__ == "__main__":
    result = replay()
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(not result["agrees"])
