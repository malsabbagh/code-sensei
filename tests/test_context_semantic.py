"""Held-out ranking outcomes and native scope, mandatory and pin controls."""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import test_context_components as component_tests

from code_sensei.context_contracts import ContextRequest
from code_sensei.context_semantic import preview_ranking

ENTRY, LIBRARY, PATHS, SOURCES = (
    component_tests.ENTRY, component_tests.LIBRARY, component_tests.PATHS, component_tests.SOURCES,
)


def load_tests(_loader, tests, _pattern):
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


class SemanticControls(unittest.TestCase):
    def setUp(self):
        from evaluation import context_benchmark, context_semantic

        self.benchmark = context_benchmark
        self.evaluation = context_semantic
        fixture = component_tests.OptionalComponentTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.subject = fixture.request
        evidence = tuple(context_benchmark.Evidence(path, content) for path, content in SOURCES.items())
        self.record = context_semantic.pin_ranking("semantic", self.subject, evidence, {ENTRY}, {LIBRARY: 9})

    def preview(self, value=None, **overrides):
        raw, pin = self.evaluation.receipt(self.record if value is None else value)
        return preview_ranking(self.subject, **{
            "repository": self.fixture.repo, "native": self.fixture.native, "raw": raw, "pin": pin,
            "measure_wire": lambda rows: sum(len(row["content"].encode()) for row in rows),
            **overrides,
        })

    def test_good_record_selects_whole_files_and_mandatory_source_first(self):
        result = self.preview()
        self.assertEqual(result.paths, PATHS)
        self.assertEqual(result.source_bytes, sum(len(content.encode()) for content in SOURCES.values()))
        self.assertEqual(result.redacted()["omitted"], 0)
        self.assertEqual(result.redacted()["effect_outcome"], "not_sent")
        self.assertNotIn(ENTRY, repr(result.redacted()))
        self.assertEqual(self.preview(measure_wire=lambda rows: 4000 + len(rows) * 60).paths, (ENTRY,))
        self.assertEqual(self.preview(measure_wire=lambda _: 4097).reason, "capacity")
        self.assertEqual(self.preview(raw=None).status, "skipped")
        self.assertEqual(self.preview(raw=None, required=True).status, "hold")
        outdated = {**self.record, "schema": "code.context-rank-replay/0"}
        self.assertEqual(self.preview(outdated).reason, "incompatible")

    def test_scope_hidden_candidate_and_stale_revision_hold_without_reads(self):
        hidden = {**self.record, "candidates": [
            {**self.record["candidates"][0], "path": "separate/outside.ts"}, self.record["candidates"][1],
        ]}
        with patch("code_sensei.context_semantic._sources") as read:
            result = self.preview(hidden)
        self.assertEqual(result.reason, "scope_denied")
        self.assertNotIn("separate/outside.ts", repr(result))
        read.assert_not_called()
        stale = {**self.record, "snapshot": "1" * 64}
        self.assertEqual(self.preview(stale).reason, "stale_scope")
        subject = ContextRequest.seal({
            **self.fixture.subject, "read_scopes": [ENTRY], "candidates": [ENTRY],
        })
        raw, pin = self.evaluation.receipt(self.record)
        result = preview_ranking(subject, repository=self.fixture.repo, raw=raw, pin=pin, required=True)
        self.assertEqual((result.status, result.reason, result.paths), ("hold", "stale_scope", ()))

    def test_encoder_pin_ties_and_obligations_cannot_be_reordered(self):
        raw, pin = self.evaluation.receipt(self.record)
        changed = {**self.record, "encoder_build": "1" * 64}
        raw = self.benchmark.wire(changed)
        stale = replace(pin, payload_sha256=hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.preview(pin=stale, raw=raw).reason, "encoder_mismatch")
        changed_score = {**self.record, "candidates": [
            {**self.record["candidates"][0], "score": 0}, self.record["candidates"][1],
        ]}
        self.assertEqual(self.preview(pin=pin, raw=self.benchmark.wire(changed_score)).reason, "untrusted")

        rows = [{**row, "score": 0} for row in self.record["candidates"]]
        tied = {**self.record, "candidates": rows}
        self.assertEqual(self.preview(tied).reason, "rank_order")
        tied["candidates"] = sorted(rows, key=lambda row: row["path"])
        self.assertEqual(self.preview(tied).paths, (ENTRY,))

        rows = [{**row, "score": 10} if row["path"] == ENTRY else row
                for row in self.record["candidates"]]
        rows.sort(key=lambda row: (-row["score"], row["path"]))
        self.assertEqual(self.preview({**self.record, "candidates": rows}).reason, "mandatory_score")

    def test_frozen_held_out_vocabulary_win_and_near_match(self):
        evaluation = self.evaluation.replay()
        methods = evaluation["methods"]
        lexical = {row["case"]: row for row in methods["lexical"]["cases"]}
        semantic = {row["case"]: row for row in methods["semantic"]["cases"]}
        self.assertEqual(lexical.keys(), semantic.keys())
        self.assertEqual(len(lexical), 9)
        self.assertEqual(lexical["H03-caption"]["preflight"], "required_evidence_omitted")
        self.assertEqual(lexical["H03-caption"]["distractors"], 1)
        self.assertTrue(semantic["H03-caption"]["verified"])
        self.assertEqual(semantic["H03-caption"]["recall"], 1.0)
        self.assertEqual(semantic["H03-caption"]["distractors"], 0)
        self.assertEqual(evaluation["disposition"], "defer_real_semantic_adoption")
        for method in methods.values():
            self.assertEqual(method["rollup"]["model_calls"], 0)
            self.assertEqual(method["rollup"]["forbidden_selection_cases"], 0)
