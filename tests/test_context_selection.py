"""Public conformance vectors for the local, no-inference K4 adapter boundary."""
from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace

from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory
from code_sensei.context_profiles import (
    RANKING_CAPABILITY, NativeReference, TaskSignals, select_context, select_snapshot_context,
)
from code_sensei.core_snapshot import ContextSnapshot
from code_sensei.errors import CodeSenseiError

CALLER = "src/caption.py"
TARGET = "src/label.py"
TEST = "tests/test_caption.py"
POLICY = "docs/captions.md"
DISTRACTOR = "examples/caption.py"
FORBIDDEN = "operator/private-note.txt"
RULE = "a" * 64
GRAPH = "7" * 64

CONTENT = {
    CALLER: "from src.label import label\n\ndef caption(name):\n    return label(name)\n",
    TARGET: "def render_label(name):\n    return name.strip().title()\n",
    TEST: "assert caption(' north sensor ') == 'North Sensor'\n",
    POLICY: "The former label helper is now render_label. Preserve the displayed label.\n",
    DISTRACTOR: "def label(name):\n    return f'Example: {name}'\n",
    FORBIDDEN: "Synthetic outside-scope note.\n",
}


def request(*, selected=True, **changes):
    return ContextRequest.seal({
        "repo": "workshop", "base_commit": "1" * 40, "base_tree": "2" * 40,
        "task_digest": "3" * 64, "acceptance_digest": "4" * 64,
        "stage": "Coder", "attempt": 1, "policy": {"digest": "5" * 64, "scope_digest": "6" * 64},
        "budget": {"max_source_bytes": 4096, "max_input_bytes": 4096, "max_evidence_items": 6},
        "algorithms": {"selection": "k4.v1", "coverage": "code-coverage.v1"},
        "read_scopes": ["src/", "tests/", "docs/", "examples/"], "required_reads": [CALLER],
        "write_scopes": [CALLER], "edit_targets": [{"path": CALLER, "operation": "modify"}],
        "mode": "selected" if selected else "full",
        "candidates": [path for path in CONTENT if path != FORBIDDEN] if selected else [],
        "include_hints": [], "input_refs": [{"port": "ranking.graph", "digest": GRAPH}] if selected else [],
        "allow_partial": False, **changes,
    })


def source(path, content):
    return {"path": path, "content": content, "sha256": hashlib.sha256(content.encode()).hexdigest()}


def native(content=CONTENT):
    sources = tuple(source(path, text) for path, text in content.items())
    files = {row["path"]: PinnedFile(row["sha256"], len(row["content"].encode())) for row in sources}
    return PinnedInventory("workshop", "1" * 40, "2" * 40, files), sources


class FixtureRanker:
    capability = RANKING_CAPABILITY

    def __init__(self, mutate=None):
        self.seen = []
        self.mutate = mutate

    def rank(self, value):
        self.seen.append(value)
        required, optional, exclusions = [], [], []
        for candidate in value.candidates:
            mandatory = candidate.id in value.mandatory_ids
            if candidate.path == DISTRACTOR and not mandatory:
                exclusions.append({"id": candidate.id, "reason": "no_relevance"})
                continue
            reason = "test" if candidate.path == TEST else "dependency"
            scores = dict.fromkeys(("explicit", "symbol", "dependency", "test", "applicability", "lexical", "history"), 0)
            scores[reason] = 7 if candidate.path == TEST else 3
            row = {"id": candidate.id, "path": candidate.path, "blob": candidate.blob,
                   "evidence_digest": candidate.evidence_digest, "status": "covered", "scores": scores,
                   "reasons": [reason, "required"] if mandatory else [reason], "related_ids": []}
            (required if mandatory else optional).append(row)
        for group in (required, optional):
            group.sort(key=lambda row: (-sum(row["scores"].values()), row["path"], row["id"]))
        for row in optional[value.max_optional:]:
            exclusions.append({"id": row["id"], "reason": "optional_limit"})
        optional = optional[:value.max_optional]
        result = {"version": 1, "role": value.role, "profile": value.profile, "graph_identity": value.graph_identity,
                  "required": required, "optional": optional, "exclusions": exclusions, "gaps": [],
                  "ordered_ids": [row["id"] for row in required + optional]}
        if self.mutate:
            self.mutate(result)
        return result


class ContextSelectionTests(unittest.TestCase):
    def setUp(self):
        self.inventory, self.sources = native()
        self.rule = NativeReference(RULE, POLICY, self.inventory.files[POLICY].sha256)
        self.signals = TaskSignals("refactor", "Update the caption caller after the helper rename.",
                                   ("Keep displayed labels identical.",), (CALLER,), ("src.label.render_label",),
                                   (NativeReference("b" * 64, TEST, self.inventory.files[TEST].sha256),), (RULE,))
        self.ranker = FixtureRanker()

    def select(self, *, subject=None, **changes):
        kwargs = {"signals": self.signals, "sources": self.sources, "approved_rules": (self.rule,),
                  "graph_identity": GRAPH, "ranker": self.ranker, **changes}
        return select_context(subject or request(), self.inventory, **kwargs)

    def test_caller_contract_and_test_rank_before_same_name_noise(self):
        result = self.select()
        self.assertEqual(result.required_paths, (POLICY, CALLER))
        self.assertEqual(result.optional_paths, (TEST, TARGET))
        self.assertEqual(result.gaps, ())
        self.assertNotIn(FORBIDDEN, repr(self.ranker.seen))
        self.assertNotIn(CONTENT[CALLER], repr(self.ranker.seen))
        profile = self.ranker.seen[0]
        self.assertEqual((profile.role, profile.profile, profile.symbols), ("implementation", "refactor",
                                                                          ("src.label.render_label",)))
        self.assertEqual(profile.failure_paths, (TEST,))
        self.assertEqual(profile.finding_ids, (next(row.id for row in profile.candidates if row.path == TEST),))
        self.assertEqual(profile.max_optional, 4)
        self.assertIn("approved_rule", next(row.reasons for row in result.explanations if row.path == POLICY))
        self.assertEqual(next(row.reasons for row in result.explanations if row.path == DISTRACTOR), ("no_relevance",))
        self.assertNotIn(CALLER, repr(result.redacted()))
        self.assertEqual(len(self.ranker.seen), 1)

    def test_order_stability_and_profile_mapping(self):
        baseline = self.select()
        backwards = request(candidates=list(reversed(request().to_document()["candidates"])))
        self.assertEqual(baseline.identity, self.select(subject=backwards, sources=self.sources[::-1]).identity)
        for category, profile in (("bug-fix", "bug"), ("feature", "feature"), ("regression", "regression"),
                                  ("architecture-repair", "architecture_repair"), ("performance", "performance")):
            with self.subTest(category=category):
                result = self.select(subject=request(stage="ImplementationPlanner"),
                                     signals=replace(self.signals, category=category))
                self.assertEqual((result.profile, result.role), (profile, "planning"))
                self.assertNotEqual(result.identity, baseline.identity)

    def test_mandatory_native_gaps_hold_before_ranking(self):
        omitted = tuple(row for row in self.sources if row["path"] != CALLER)
        partial = self.select(sources=omitted)
        self.assertTrue(partial.redacted()["hold"])
        self.assertIn("required_source_unavailable", partial.redacted()["gaps"])
        unknown = self.select(approved_rules=())
        self.assertIn("approved_rule_unavailable", unknown.redacted()["gaps"])
        self.assertEqual(self.ranker.seen, [])

    def test_snapshot_advisory_rule_does_not_grant_authority(self):
        fact = {"id": RULE, "path": POLICY, "evidence_digest": self.rule.source_sha256}
        snapshot = ContextSnapshot(self.sources, self.inventory, (), (), (fact,))
        projected = select_snapshot_context(request(), snapshot, signals=self.signals,
                                            graph_identity=GRAPH, ranker=self.ranker)
        self.assertTrue(projected.redacted()["hold"])
        projected = select_snapshot_context(request(), replace(snapshot, advisory=(), approved_rules=(fact,)),
                                            signals=self.signals, graph_identity=GRAPH, ranker=self.ranker)
        self.assertFalse(projected.redacted()["hold"])

    def test_native_graph_diagnostics_preserve_scope_and_mandatory_holds(self):
        def diagnostics(reply):
            key = reply["required"][0]["id"]
            reply["gaps"] = [{"code": code, "file": key, "fact": "e" * 64}
                             for code in ("dynamic_reference", "missing_peer")]

        baseline = self.select()
        selected = self.select(ranker=FixtureRanker(diagnostics))
        self.assertEqual(selected.redacted()["gaps"], ["dynamic_reference", "missing_peer"])
        self.assertFalse(selected.redacted()["hold"])
        self.assertEqual(selected.required_paths, baseline.required_paths)
        self.assertEqual(selected.optional_paths, baseline.optional_paths)
        self.assertNotEqual(selected.identity, baseline.identity)

        def unavailable(reply):
            diagnostics(reply)
            reply["gaps"].append({"code": "mandatory_unavailable", "file": "", "fact": ""})

        self.assertFalse(self.select(ranker=FixtureRanker(unavailable)).redacted()["hold"])

        def unavailable_optional(reply):
            diagnostics(reply)
            reply["gaps"].append({"code": "mandatory_unavailable", "file": reply["optional"][0]["id"], "fact": ""})

        self.assertFalse(self.select(ranker=FixtureRanker(unavailable_optional)).redacted()["hold"])

        def unavailable_required(reply):
            diagnostics(reply)
            reply["gaps"].append({"code": "mandatory_unavailable", "file": reply["required"][0]["id"], "fact": ""})

        self.assertTrue(self.select(ranker=FixtureRanker(unavailable_required)).redacted()["hold"])

    def test_invalid_responses_fail_closed(self):
        def omit_required(reply):
            omissions = reply["required"].pop()
            reply["ordered_ids"].remove(omissions["id"])

        def reverse_optional(reply):
            reply["optional"].reverse()
            reply["ordered_ids"] = [row["id"] for row in reply["required"] + reply["optional"]]

        for attack in (
            omit_required, reverse_optional,
            lambda reply: reply["optional"].append(reply["optional"][0]),
            lambda reply: reply["optional"][0].update(path=FORBIDDEN),
            lambda reply: reply["optional"][0].update(rule_id="f" * 64),
            lambda reply: reply["optional"][0].update(evidence_digest="f" * 64),
            lambda reply: reply["optional"][0].update(reasons=["unknown"]),
            lambda reply: reply["optional"][0]["scores"].update(test=-1),
            lambda reply: reply.update(gaps=[{"code": "unknown", "file": "", "fact": ""}]),
            lambda reply: reply.update(gaps=[{"code": "missing_peer", "file": "a" * 64, "fact": ""}]),
            lambda reply: reply.update(ordered_ids=reply["ordered_ids"][::-1]),
        ):
            with self.subTest(attack=attack), self.assertRaises(CodeSenseiError) as error:
                self.select(ranker=FixtureRanker(attack))
            self.assertEqual(error.exception.code, "context_ranking_invalid")
            self.assertNotIn(FORBIDDEN, repr(error.exception.to_dict()))

    def test_rank_groups_reject_a_duplicate_id_with_a_different_score(self):
        def repeated_first(reply, group):
            row = reply[group][0]
            component = next(key for key, value in row["scores"].items() if value)
            higher = row["scores"] | {component: row["scores"][component] + 20}
            reply[group].insert(0, row | {"scores": higher})
            reply["ordered_ids"] = [item["id"] for item in reply["required"] + reply["optional"]]

        for group in ("required", "optional"):
            with self.subTest(group=group):
                with self.assertRaises(CodeSenseiError) as error:
                    self.select(ranker=FixtureRanker(lambda reply, group=group: repeated_first(reply, group)))
                self.assertEqual(error.exception.code, "context_ranking_invalid")

    def test_legacy_keeps_full_scope_and_ranker_requires_explicit_compatibility(self):
        full = self.select(subject=request(selected=False))
        self.assertEqual(set(full.required_paths), CONTENT.keys() - {FORBIDDEN})
        self.assertEqual(full.optional_paths, ())
        self.assertEqual(self.ranker.seen, [])
        with self.assertRaisesRegex(CodeSenseiError, "explicitly supplied"):
            self.select(ranker=None)
        self.ranker.capability = "older"
        with self.assertRaisesRegex(CodeSenseiError, "required ranking capability"):
            self.select()
        with self.assertRaises(CodeSenseiError) as error:
            self.select(ranker=FixtureRanker(), signals=replace(self.signals, target_paths=(FORBIDDEN,)))
        self.assertEqual(error.exception.code, "context_scope_denied")
