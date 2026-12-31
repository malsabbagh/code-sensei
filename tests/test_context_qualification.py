"""Source evaluator tests for the opt-in installed comparison."""

from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


def load_tests(_loader, tests, _pattern):
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


class ContextQualificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from evaluation import context_benchmark as benchmark
        from evaluation import context_qualification as qualification

        cls.qualification = qualification
        cls.baseline = benchmark.benchmark()["stable"]

    def _full(self):
        return {
            "mode": "full", "benchmark": copy.deepcopy(self.baseline), "controls": {},
            "native": {row["id"]: {"regressions": [], "status": "ready"} for row in self.baseline["cases"]},
        }

    def test_partial_evidence_preserves_frozen_denominator_and_unknown_cost(self):
        report = self.qualification._comparison(self._full(), None)
        self.assertTrue(report["baseline_verified"])
        self.assertEqual(report["full"]["assigned"], 9)
        self.assertEqual(report["full"]["verified_successes"], 5)
        self.assertIsNone(report["full"]["simulated_spend_micro_usd"])
        self.assertIsNone(report["selected"])
        self.assertTrue(all(row["selected"] is None for row in report["cases"]))
        limits = {row["case"]: row["limits"] for row in report["cases"]}
        self.assertEqual(limits["H07-window"]["max_attempts"], 2)
        self.assertEqual(limits["H09-capacity"]["max_input_bytes"], 64)

    def test_smaller_candidate_cannot_hide_false_hold_or_receipt_regression(self):
        from evaluation import context_benchmark as benchmark

        full = self._full()
        selected = self._full()
        selected["mode"] = "selected"
        from evaluation.context_trial import planner_identity

        selected["controls"]["rollback_full"] = {
            "passed": True, "stable_sha256": benchmark.digest(self.baseline),
            "native_fingerprints": {case: benchmark.digest(planner_identity(full["native"][case]))
                                    for case in full["native"]},
        }
        broken = selected["benchmark"]["cases"][0]
        broken["outcome"].update(decision="hold", false_hold=True, verified=False)
        broken["payload"]["simulated_stage_bytes"] = {}
        selected["native"][broken["id"]]["regressions"] = ["context_ranking_invalid"]
        report = self.qualification._comparison(full, selected)
        self.assertEqual(report["cases"][0]["selected"]["fixture_sent_bytes"], 0)
        self.assertTrue(report["cases"][0]["selected"]["false_hold"])
        self.assertIn("oracle_outcome_changed", {row["reason"] for row in report["regressions"]})
        self.assertIn("context_ranking_invalid", {row["reason"] for row in report["regressions"]})

    def test_rejects_invalid_wheel_bytes_and_symlinks(self):
        q = self.qualification
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            supplied = base / "code_sensei-1.0-py3-none-any.whl"
            supplied.write_bytes(b"synthetic-wheel-bytes")
            staged = base / "stage"
            staged.mkdir()
            sha = hashlib.sha256(supplied.read_bytes()).hexdigest()
            with self.assertRaisesRegex(q.QualificationError, "wheel_digest_mismatch"):
                q._stage_wheel(supplied, "f" * 64, "code_sensei", staged)
            self.assertEqual(list(staged.iterdir()), [])
            self.assertEqual(q._stage_wheel(supplied, sha, "code_sensei", staged).read_bytes(),
                             b"synthetic-wheel-bytes")
            link = base / "code_sensei-2.0-py3-none-any.whl"
            link.symlink_to(supplied)
            with self.assertRaises(OSError):
                q._stage_wheel(link, sha, "code_sensei", staged)

    def test_runner_uses_fresh_python_and_only_local_dependencies(self):
        q = self.qualification
        commands = []

        def fake_run(command, *, cwd, env, timeout, failure):
            commands.append((command, cwd, env, timeout))
            return json.dumps({"environment": {}}).encode()

        with tempfile.TemporaryDirectory() as scratch, patch.object(q, "_run", side_effect=fake_run):
            base = Path(scratch)
            q._trial(base / "lane", base / "deps", base / "code.whl")
        install = commands[1][0]
        self.assertIn("--offline", install)
        self.assertIn("--no-index", install)
        self.assertIn("--no-cache", install)
        self.assertIn("--find-links", install)
        self.assertNotIn("PYTHONPATH", commands[2][2])
        self.assertEqual(commands[2][0][-1], "full")
        self.assertIn("-B", commands[2][0])

    def test_compact_native_wire_keeps_frozen_retry_cases_and_negative_controls(self):
        from types import SimpleNamespace

        from code_sensei.staged_evidence import StageInputBudget
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES, build_history, git, pinned_files
        from test_context_selection import FixtureRanker

        def reserve_mandatory(row):
            row["exclusions"].extend({"id": item["id"], "reason": "no_relevance"} for item in row["optional"])
            row["optional"] = []
            row["ordered_ids"] = [item["id"] for item in row["required"]]
            return row

        class LocalRanker(FixtureRanker):
            @property
            def calls(self):
                return len(self.seen)

        original_limits = {"H04-stacked": 4401, "H05-client": 4400, "H06-complete": 4370}

        def legacy(*args, **kwargs):
            return StageInputBudget(*args, **(kwargs | {"compact_coverage": False}))

        for case in CASES:
            if case.id not in original_limits and case.id not in {"H08-peer", "H09-capacity"}:
                continue
            with self.subTest(case=case.id), tempfile.TemporaryDirectory() as scratch:
                root = Path(scratch).resolve()
                repo, commit = build_history(root, case.repository)
                tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
                source = pinned_files(repo, commit)
                arguments = (case, commit, tree, source, trial._prepare(case, commit, root / "state"))
                with patch("code_sensei.staged_evidence.StageInputBudget", legacy):
                    before_paths, before = trial._observe(*arguments, selected=False)
                full_paths, full = trial._observe(*arguments, selected=False)
                with patch.object(trial, "_ranker", side_effect=lambda _graph: LocalRanker(reserve_mandatory)):
                    selected_paths, selected = trial._observe(
                        *arguments, selected=True, graph=SimpleNamespace(identity="7" * 64),
                    )
                if case.id in original_limits:
                    self.assertEqual(before["failure_bytes"], (original_limits[case.id], 4096))
                    self.assertEqual((full["status"], selected["status"]), ("ready", "ready"))
                    self.assertEqual(full_paths, before_paths)
                    self.assertEqual(full["source_bytes"], before["source_bytes"])
                    self.assertEqual((len(full_paths), len(selected_paths)), (7, 5))
                    self.assertLessEqual(full["wire_bytes"], 4096)
                    self.assertLessEqual(selected["wire_bytes"], 4096)
                else:
                    self.assertEqual((full["status"], selected["status"]), ("hold", "hold"))
                    self.assertIsNone(full["wire_bytes"])
                    self.assertIsNone(selected["wire_bytes"])
                    reason = "missing" if case.id == "H08-peer" else "capacity"
                    wrong_reason = "capacity" if reason == "missing" else "missing"
                    for observation in (full, selected):
                        self.assertEqual(observation["reasons"], [reason])
                        trial._check_native_preflight(case.id, observation)
                        self.assertEqual(observation["regressions"], [])
                        wrong = observation | {"reasons": [wrong_reason], "regressions": []}
                        trial._check_native_preflight(case.id, wrong)
                        self.assertEqual(wrong["regressions"], ["unexpected_native_hold_reason"])
                    if case.id == "H08-peer":
                        self.assertEqual(selected["rank_calls"], 0)
                    else:
                        self.assertEqual(full["failure_bytes"][1], 64)
                        self.assertEqual(selected["failure_bytes"][1], 64)

    def test_incompatible_native_ranker_maps_to_hold_with_zero_fallback(self):
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES
        from code_sensei.errors import CodeSenseiError

        case = CASES[0]
        proposal = CodeSenseiError("context_ranking_invalid", "private-marker")
        files = {path: "fixture" for path in set(case.read) | set(case.write)}
        with patch("code_sensei.context_profiles.select_context", side_effect=proposal):
            chosen, observation = trial._observe(case, "1" * 40, "2" * 40, files, {}, selected=True)
        self.assertEqual(chosen, ())
        self.assertEqual(observation["status"], "hold")
        self.assertEqual(observation["reasons"], ["context_ranking_invalid"])
        self.assertIsNone(observation["wire_bytes"])
        self.assertNotIn("private-marker", json.dumps(observation))
        adapter = trial._adapter("1" * 40, chosen, observation)
        row = trial.benchmark.run_case(case, "1" * 40, files, adapter)
        self.assertEqual(row["preflight"], "selector_hold")
        self.assertEqual(row["usage"]["simulated_calls"], 0)
