"""Public Python and TypeScript controls for the no-inference component preview."""

from __future__ import annotations

import unittest
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from code_sensei.context_components import preview_component
from code_sensei.context_contracts import ContextRequest
from code_sensei.context_profiles import SelectionPlan

ENTRY, LIBRARY = "src/entry.ts", "src/format.ts"
PATHS = (ENTRY, LIBRARY)
SOURCES = {
    ENTRY: "import { normalize as display } from './format';\nexport function entry(s: string) { return display(s); }\n",
    LIBRARY: "export function normalize(s: string): string { return s.trim(); }\n",
}


def load_tests(_loader, tests, _pattern):
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


class OptionalComponentTests(unittest.TestCase):
    def setUp(self):
        from evaluation import context_components
        from evaluation.fixtures import git

        self.evaluation = context_components
        temp = self.enterContext(TemporaryDirectory(prefix="code-context-component-test-"))
        self.repo = Path(temp).resolve()
        git(self.repo, "init", "--quiet", "--template=", "--object-format=sha1")
        for path, content in SOURCES.items():
            target = self.repo / path
            target.parent.mkdir(exist_ok=True)
            target.write_text(content, encoding="utf-8")
        git(self.repo, "add", "--all")
        git(self.repo, "commit", "--quiet", "-m", "Synthetic TypeScript")
        commit, tree = git(self.repo, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
        self.subject = {
            "repo": "workshop", "base_commit": commit, "base_tree": tree, "task_digest": "1" * 64,
            "acceptance_digest": "2" * 64, "stage": "Coder", "attempt": 1,
            "policy": {"digest": "3" * 64, "scope_digest": "4" * 64},
            "budget": {"max_source_bytes": 1024, "max_input_bytes": 4096, "max_evidence_items": 2},
            "algorithms": {"selection": "native.v1", "coverage": "code-coverage.v1"},
            "read_scopes": ["src/"], "required_reads": [ENTRY], "write_scopes": [ENTRY],
            "edit_targets": [{"path": ENTRY, "operation": "modify"}],
            "mode": "selected", "candidates": list(PATHS), "include_hints": [], "allow_partial": False,
            "input_refs": [{"port": "ranking.graph", "digest": context_components.SNAPSHOT}],
        }
        self.request = ContextRequest.seal(self.subject)
        self.native = SelectionPlan(
            self.request.to_document()["digest"], "selected", "bug", "implementation",
            None, (ENTRY,), (LIBRARY,), (), (), (),
        )
        self.payload = context_components.fixture_payload("tree-sitter", self.request, [
            context_components.observed_file(ENTRY, SOURCES[ENTRY], spans=[{"start": 2, "end": 2, "symbol": "entry"}]),
            context_components.observed_file(LIBRARY, SOURCES[LIBRARY], spans=[{"start": 1, "end": 1, "symbol": "normalize"}]),
        ], PATHS, links=[{"source": ENTRY, "target": LIBRARY, "kind": "import"}])

    def preview(self, value=None, **overrides):
        raw, pin = self.evaluation.receipt(self.payload if value is None else value)
        return preview_component(self.request, **{
            "repository": self.repo, "native": self.native, "raw": raw, "pin": pin,
            "native_links": frozenset({(ENTRY, LIBRARY, "import")}),
            "measure_wire": lambda rows: sum(len(row["content"].encode()) for row in rows) + 100,
            **overrides,
        })

    def test_authorized_typescript_uses_complete_pinned_originals(self):
        (self.repo / ENTRY).write_text("dirty working tree canary")
        result = self.preview(required_languages=frozenset({"typescript"}))
        self.assertEqual((result.status, result.files, result.selected, result.omissions),
                         ("agreement", 2, 2, 0))
        self.assertEqual(result.source_bytes, sum(len(text.encode()) for text in SOURCES.values()))
        self.assertEqual(result.wire_bytes, result.source_bytes + 100)
        self.assertNotIn(ENTRY, repr(result.redacted()))
        self.assertEqual(result.redacted()["effect_outcome"], "not_sent")

    def test_missing_optional_and_incompatible_capability(self):
        self.assertEqual(self.preview(raw=None).status, "skipped")
        self.assertEqual(self.preview(raw=None, required=True).status, "hold")
        self.assertEqual(self.preview(required_languages=frozenset({"python"})).reason,
                         "language_coverage")
        self.assertEqual(
            self.preview(raw=None, required_languages=frozenset({"typescript"})).reason, "unavailable",
        )
        outdated = {**self.payload, "schema": "code.context-component/0"}
        unknown = {**self.payload, "capability": "external-unknown"}
        for payload in (outdated, unknown):
            self.assertEqual(self.preview(payload).reason, "incompatible")
        _, pin = self.evaluation.receipt(self.payload)
        self.assertEqual(self.preview(pin=replace(pin, producer="another")).reason, "untrusted")

    def test_legacy_full_mode_ignores_even_malformed_projection(self):
        full = ContextRequest.seal({
            **self.subject, "mode": "full", "candidates": [], "input_refs": [],
        })
        with patch("code_sensei.context_components._sources") as read:
            result = preview_component(full, repository=self.repo, raw=b"bad", required=True)
        self.assertEqual((result.status, result.reason), ("skipped", "full_scope"))
        read.assert_not_called()

    def test_required_missing_partial_and_ambiguous_hold(self):
        for coverage, reason in (("partial", "required_coverage"), ("ambiguous", "ambiguous_coverage")):
            payload = deepcopy(self.payload)
            payload["files"][0]["coverage"] = coverage
            self.assertEqual(self.preview(payload).reason, reason)
            self.assertEqual(
                self.preview(payload, required_languages=frozenset({"typescript"})).reason,
                "language_coverage",
            )
        self.assertEqual(self.preview({**self.payload, "files": self.payload["files"][1:],
                                      "links": []}).reason, "missing_evidence")

    def test_wrong_locations_links_order_scope_and_wire_capacity(self):
        cases = []
        stale = deepcopy(self.payload)
        stale["capability"] = "scip"
        stale["files"][0]["spans"][0]["end"] = 3
        cases.append((stale, "stale_location"))
        wrong_blob = deepcopy(self.payload)
        wrong_blob["files"][0]["blob"] = "a" * 40
        cases.append((wrong_blob, "stale"))
        invented = deepcopy(self.payload)
        invented["links"][0]["kind"] = "call"
        cases.append((invented, "unverified_dependency"))
        hidden = deepcopy(self.payload)
        hidden["files"][1]["path"] = "outside/hidden.ts"
        cases.append((hidden, "scope_denied"))
        order = {**self.payload, "order": list(reversed(PATHS))}
        cases.append((order, "selection_disagreement"))
        for payload, reason in cases:
            with self.subTest(reason=reason):
                result = self.preview(payload)
                self.assertEqual((result.status, result.reason), ("hold", reason))
                self.assertNotIn("outside/hidden.ts", repr(result.redacted()))
        with patch("code_sensei.context_components.read_exact_pinned_sources") as read:
            self.assertEqual(self.preview(hidden).reason, "scope_denied")
        read.assert_not_called()
        self.assertEqual(self.preview(measure_wire=lambda _: 4096).status, "agreement")
        over = self.preview(measure_wire=lambda _: 4097)
        self.assertEqual((over.status, over.reason, over.wire_bytes), ("hold", "capacity", 4097))

    def test_component_capacity_hold_disagrees_with_feasible_native_preflight(self):
        preview_component = self.evaluation.preview_component

        def hold_for_capacity(*args, **kwargs):
            preview = preview_component(*args, **kwargs)
            if preview.status == "agreement":
                return replace(preview, status="hold", reason="capacity")
            return preview

        with patch.object(self.evaluation, "preview_component", side_effect=hold_for_capacity):
            result = self.evaluation.replay()
        rows = {row["id"]: row for row in result["cases"]}
        self.assertFalse(result["agrees"])
        self.assertFalse(rows["H01-band"]["equal"])
        self.assertEqual(rows["H01-band"]["outcome"], "hold")
        self.assertEqual(rows["H01-band"]["preview"]["reason"], "capacity")
        self.assertTrue(rows["H08-peer"]["equal"])
        self.assertTrue(rows["H09-capacity"]["equal"])
        self.assertEqual(result["summary"]["simulated_calls"], 0)

    def test_frozen_full_scope_selection_and_outcomes_agree(self):
        result = self.evaluation.replay()
        self.assertTrue(result["baseline_verified"])
        self.assertEqual(result["oracle_mismatches"], [])
        self.assertTrue(result["agrees"])
        self.assertEqual(len(result["cases"]), 9)
        self.assertEqual(sum(row["preview"]["reason"] == "verified_preview" for row in result["cases"]), 7)
        self.assertEqual(result["summary"]["model_calls"], 0)
        self.assertEqual(result["summary"]["forbidden_selection_cases"], 0)

    def test_component_capacity_counts_excluded_candidates_and_create_targets(self):
        created = ("src/new.ts",)
        for new_targets, limit, expected in (
            ((), 1, ("hold", "capacity")),
            ((), 2, ("agreement", "verified_preview")),
            (created, 2, ("hold", "capacity")),
            (created, 3, ("agreement", "verified_preview")),
        ):
            with self.subTest(new_targets=new_targets, limit=limit):
                request = ContextRequest.seal({
                    **self.subject,
                    "budget": {**self.subject["budget"], "max_evidence_items": limit},
                    "write_scopes": [*self.subject["write_scopes"], *new_targets],
                    "edit_targets": [
                        *self.subject["edit_targets"],
                        *({"path": path, "operation": "create"} for path in new_targets),
                    ],
                })
                native = replace(self.native, request_digest=request.to_document()["digest"],
                                 optional_paths=(), new_targets=new_targets)
                # Only ENTRY is proposed, but the native manifest must account for LIBRARY too.
                payload = self.evaluation.fixture_payload("tree-sitter", request, self.payload["files"][:1], (ENTRY,))
                raw, pin = self.evaluation.receipt(payload)
                result = preview_component(request, repository=self.repo, native=native,
                                           raw=raw, pin=pin, measure_wire=lambda _: 128)
                self.assertEqual((result.status, result.reason), expected)


class FrozenReplayTests(unittest.TestCase):
    def test_agreement_cannot_restore_rows_missing_from_measured_packet(self):
        from evaluation import context_components

        preview = context_components.preview_component

        def drop_one(*args, measure_wire, **kwargs):
            return preview(*args, measure_wire=lambda rows: measure_wire(rows[:-1]), **kwargs)

        with patch.object(context_components, "preview_component", side_effect=drop_one):
            result = context_components.replay()
        row = next(case for case in result["cases"] if case["id"] == "H01-band")
        self.assertEqual(row["preview"]["status"], "agreement")
        self.assertFalse(result["agrees"])
        self.assertFalse(row["equal"])
        self.assertEqual(row["outcome"], "hold")
        self.assertEqual(result["summary"]["simulated_calls"], 0)

    def test_equal_component_rows_fail_when_the_full_scope_baseline_drifts(self):
        from evaluation import context_benchmark, context_components

        run_case = context_benchmark.run_case

        def shared_drift(case, *args, **kwargs):
            row = run_case(case, *args, **kwargs)
            if case.id == "H01-band":
                row["full_inventory"]["sha256"] = "f" * 64
            return row

        with patch.object(context_benchmark, "run_case", side_effect=shared_drift):
            result = context_components.replay()
        self.assertTrue(all(row["equal"] for row in result["cases"]))
        self.assertEqual(result["oracle_mismatches"], [])
        self.assertFalse(result["baseline_verified"])
        self.assertFalse(result["agrees"])

    def test_semantic_capacity_refusal_preserves_the_independent_hold(self):
        from code_sensei.context_semantic import RankingPreview
        from evaluation import context_semantic
        from evaluation.fixtures import CASES, build_history, git, pinned_files

        temporary = self.enterContext(TemporaryDirectory(prefix="code-semantic-hold-test-"))
        root, commit = build_history(Path(temporary).resolve(), "workshop")
        tree = git(root, "rev-parse", f"{commit}^{{tree}}").decode().strip()
        files = pinned_files(root, commit)
        cases = {case.id: case for case in CASES}
        for case_id, preflight in (
            ("H01-band", "selector_hold"),
            ("H09-capacity", "stage_input_capacity"),
        ):
            with (
                self.subTest(case=case_id),
                patch.object(context_semantic, "preview_ranking", return_value=RankingPreview("hold", "capacity")),
            ):
                row, evidence = context_semantic._trial(cases[case_id], root, commit, tree, files, "lexical", {})
                self.assertEqual(evidence["preview"]["reason"], "capacity")
                self.assertEqual(row["preflight"], preflight)
                self.assertEqual(row["outcome"]["decision"], "hold")
                self.assertEqual(row["usage"]["simulated_calls"], 0)
