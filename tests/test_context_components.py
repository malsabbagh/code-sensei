"""Public Python and TypeScript controls for the no-inference component preview."""

from __future__ import annotations

import hashlib
import unittest
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from code_sensei.context_components import SCHEMA, ComponentPin, preview_component
from code_sensei.context_contracts import ContextRequest
from code_sensei.context_profiles import SelectionPlan
from code_sensei.staged_evidence import read_exact_pinned_sources
from code_sensei.validation import canonical_bytes
from code_sensei.workspace import git, isolated_git

ENTRY, LIBRARY = "src/entry.ts", "src/format.ts"
PATHS = (ENTRY, LIBRARY)
PRODUCER, BUILD, SNAPSHOT = "public-fixture", "7" * 64, "9" * 64
SOURCES = {
    ENTRY: "import { normalize as display } from './format';\nexport function entry(s: string) { return display(s); }\n",
    LIBRARY: "export function normalize(s: string): string { return s.trim(); }\n",
}


def load_tests(loader, tests, _pattern):
    if Path(__file__).parent.name == "installed-tests":
        return loader.loadTestsFromTestCase(OptionalComponentTests)
    return tests


def component_receipt(value):
    raw = canonical_bytes(value)
    return raw, ComponentPin(value["capability"], PRODUCER, BUILD, SNAPSHOT, hashlib.sha256(raw).hexdigest())


class ComponentFixture:
    """Synthetic pinned sources usable with either the checkout or the installed package."""

    def prepare(self, repository):
        self.repo = repository
        with isolated_git():
            git(self.repo, "init", "--quiet", "--template=", "--object-format=sha1")
            for path, content in SOURCES.items():
                target = self.repo / path
                target.parent.mkdir(exist_ok=True)
                target.write_bytes(content.encode())
            git(self.repo, "add", "--all")
            git(self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Synthetic TypeScript")
            commit, tree = git(self.repo, "rev-parse", "HEAD", "HEAD^{tree}").splitlines()
            blobs = {path: git(self.repo, "rev-parse", f"{commit}:{path}") for path in PATHS}
        self.subject = {
            "repo": "workshop", "base_commit": commit, "base_tree": tree, "task_digest": "1" * 64,
            "acceptance_digest": "2" * 64, "stage": "Coder", "attempt": 1,
            "policy": {"digest": "3" * 64, "scope_digest": "4" * 64},
            "budget": {"max_source_bytes": 1024, "max_input_bytes": 4096, "max_evidence_items": 2},
            "algorithms": {"selection": "native.v1", "coverage": "code-coverage.v1"},
            "read_scopes": ["src/"], "required_reads": [ENTRY], "write_scopes": [ENTRY],
            "edit_targets": [{"path": ENTRY, "operation": "modify"}],
            "mode": "selected", "candidates": list(PATHS), "include_hints": [], "allow_partial": False,
            "input_refs": [{"port": "ranking.graph", "digest": SNAPSHOT}],
        }
        self.request = ContextRequest.seal(self.subject)
        self.native = SelectionPlan(
            self.request.to_document()["digest"], "selected", "bug", "implementation",
            None, (ENTRY,), (LIBRARY,), (), (), (),
        )
        files = [
            {"path": path, "blob": blobs[path], "sha256": hashlib.sha256(SOURCES[path].encode()).hexdigest(),
             "language": "typescript", "coverage": "covered", "spans": [{"start": line, "end": line, "symbol": symbol}]}
            for path, line, symbol in ((ENTRY, 2, "entry"), (LIBRARY, 1, "normalize"))
        ]
        self.payload = {
            "schema": SCHEMA, "capability": "tree-sitter", "producer": PRODUCER, "build": BUILD,
            "snapshot": SNAPSHOT, "request": self.native.request_digest, "files": files, "order": list(PATHS),
            "links": [{"source": ENTRY, "target": LIBRARY, "kind": "import"}],
        }

    def preview(self, value=None, *, request=None, **overrides):
        raw, pin = component_receipt(self.payload if value is None else value)
        return preview_component(self.request if request is None else request, **{
            "repository": self.repo, "native": self.native, "raw": raw, "pin": pin,
            "native_links": frozenset({(ENTRY, LIBRARY, "import")}),
            "measure_wire": lambda rows: sum(len(row["content"].encode()) for row in rows) + 100,
            **overrides,
        })


class OptionalComponentTests(ComponentFixture, unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory(prefix="code-context-component-test-"))
        self.prepare(Path(temp).resolve())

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
        _, pin = component_receipt(self.payload)
        self.assertEqual(self.preview(pin=replace(pin, producer="another")).reason, "untrusted")

    def test_non_object_payload_with_matching_pin_returns_redacted_hold(self):
        _, pin = component_receipt(self.payload)
        measure = Mock()
        with patch("code_sensei.context_components._sources") as read:
            for raw in (b"[]", b"null", b'"src/private-component.ts"'):
                with self.subTest(payload=raw):
                    matching_pin = replace(pin, payload_sha256=hashlib.sha256(raw).hexdigest())
                    result = self.preview(raw=raw, pin=matching_pin, required=True, measure_wire=measure)
                    self.assertEqual(result.redacted(), {
                        "status": "hold", "reason": "invalid", "files": 0, "omissions": 0,
                        "selected": 0, "source_bytes": 0, "wire_bytes": None, "effect_outcome": "not_sent",
                    })
        read.assert_not_called()
        measure.assert_not_called()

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

    def test_required_directory_covers_all_pinned_files(self):
        (self.repo / LIBRARY).unlink()
        scoped = {**self.subject, "required_reads": ["src/"]}
        measure = Mock(return_value=42)
        for candidates in (list(PATHS), [ENTRY]):
            with self.subTest(candidates=candidates):
                request = ContextRequest.seal({**scoped, "candidates": candidates})
                native = replace(self.native, request_digest=request.to_document()["digest"], optional_paths=())
                omitted = {**self.payload, "request": native.request_digest, "files": self.payload["files"][:1],
                           "order": [ENTRY], "links": []}
                with patch("code_sensei.context_components.read_exact_pinned_sources",
                           wraps=read_exact_pinned_sources) as read:
                    result = self.preview(omitted, request=request, native=native, measure_wire=measure)
                self.assertEqual((result.status, result.reason), ("hold", "native_plan_hold"))
                read.assert_not_called()
        measure.assert_not_called()

        request = ContextRequest.seal(scoped)
        native = replace(self.native, request_digest=request.to_document()["digest"],
                         required_paths=PATHS, optional_paths=())
        result = self.preview({**self.payload, "request": native.request_digest}, request=request, native=native)
        self.assertEqual((result.status, result.selected), ("agreement", 2))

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
                payload = {**self.payload, "request": native.request_digest, "files": self.payload["files"][:1],
                           "order": [ENTRY], "links": []}
                result = self.preview(payload, request=request, native=native)
                self.assertEqual((result.status, result.reason), expected)

    def test_component_checks_create_target_absence_before_reading_sources(self):
        available = "src/new/nested.ts"
        # A dirty file at the create path is irrelevant to the pinned preview.
        dirty = self.repo / available
        dirty.parent.mkdir()
        dirty.write_text("worktree-only fixture", encoding="utf-8")
        for target, expected in (
            (available, ("agreement", "verified_preview")),
            (LIBRARY, ("hold", "native_plan_hold")),
            (f"{LIBRARY}/nested/generated.ts", ("hold", "native_plan_hold")),
        ):
            with self.subTest(target=target):
                request = ContextRequest.seal({
                    **self.subject, "candidates": [ENTRY], "write_scopes": [ENTRY, target],
                    "edit_targets": [*self.subject["edit_targets"], {"path": target, "operation": "create"}],
                })
                native = replace(
                    self.native, request_digest=request.to_document()["digest"], optional_paths=(),
                    new_targets=(target,),
                )
                payload = {**self.payload, "request": native.request_digest, "files": self.payload["files"][:1],
                           "order": [ENTRY], "links": []}
                measure = Mock(return_value=42)
                with patch("code_sensei.context_components.read_exact_pinned_sources",
                           wraps=read_exact_pinned_sources) as read:
                    result = self.preview(payload, request=request, native=native, measure_wire=measure)
                self.assertEqual((result.status, result.reason), expected)
                if target == available:
                    read.assert_called_once()
                    measure.assert_called_once()
                    self.assertEqual(result.selected, 1)
                else:
                    read.assert_not_called()
                    measure.assert_not_called()
                    self.assertEqual(result.redacted()["effect_outcome"], "not_sent")
                    self.assertNotIn(target, repr(result.redacted()))


class FrozenReplayTests(unittest.TestCase):
    def test_component_capacity_hold_disagrees_with_feasible_native_preflight(self):
        from evaluation import context_components

        preview_component = context_components.preview_component

        def hold_for_capacity(*args, **kwargs):
            preview = preview_component(*args, **kwargs)
            if preview.status == "agreement":
                return replace(preview, status="hold", reason="capacity")
            return preview

        with patch.object(context_components, "preview_component", side_effect=hold_for_capacity):
            result = context_components.replay()
        rows = {row["id"]: row for row in result["cases"]}
        self.assertFalse(result["agrees"])
        self.assertFalse(rows["H01-band"]["equal"])
        self.assertEqual(rows["H01-band"]["outcome"], "hold")
        self.assertEqual(rows["H01-band"]["preview"]["reason"], "capacity")
        self.assertTrue(rows["H08-peer"]["equal"])
        self.assertTrue(rows["H09-capacity"]["equal"])
        self.assertEqual(result["summary"]["simulated_calls"], 0)

    def test_frozen_full_scope_selection_and_outcomes_agree(self):
        from evaluation import context_components

        result = context_components.replay()
        self.assertTrue(result["baseline_verified"])
        self.assertEqual(result["oracle_mismatches"], [])
        self.assertTrue(result["agrees"])
        self.assertEqual(len(result["cases"]), 9)
        self.assertEqual(sum(row["preview"]["reason"] == "verified_preview" for row in result["cases"]), 7)
        self.assertEqual(result["summary"]["model_calls"], 0)
        self.assertEqual(result["summary"]["forbidden_selection_cases"], 0)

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

        def measured_hold(request, *, repository, native, raw, pin, max_optional_files, measure_wire):
            sources = [
                {"path": path, "content": (repository / path).read_text(encoding="utf-8")}
                for path in native.required_paths
            ]
            return RankingPreview("hold", "capacity", required_count=len(sources), wire_bytes=measure_wire(sources))

        def wrong_rows_hold(request, *, repository, native, raw, pin, max_optional_files, measure_wire):
            other = sorted(set(request.to_document()["candidates"]) - set(native.required_paths))[0]
            sources = [{"path": other, "content": (repository / other).read_text(encoding="utf-8")}]
            return RankingPreview("hold", "capacity", required_count=len(sources), wire_bytes=measure_wire(sources))

        for case_id, side_effect, preflight in (
            ("H01-band", measured_hold, "selector_hold"),
            ("H09-capacity", measured_hold, "stage_input_capacity"),
            ("H09-capacity", wrong_rows_hold, "selector_hold"),
        ):
            with (
                self.subTest(case=case_id, fn=side_effect.__name__),
                patch.object(context_semantic, "preview_ranking", side_effect=side_effect),
            ):
                row, evidence = context_semantic._trial(cases[case_id], root, commit, tree, files, "lexical", {})
                self.assertEqual(evidence["preview"]["reason"], "capacity")
                self.assertEqual(row["preflight"], preflight)
                self.assertEqual(row["outcome"]["decision"], "hold")
                self.assertEqual(row["usage"]["simulated_calls"], 0)
