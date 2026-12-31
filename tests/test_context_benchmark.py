"""Source-only offline context benchmark acceptance checks."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load_tests(_loader, tests, _pattern):
    # The installed qualification harness snapshots tests/ and ships the wheel
    # under test. The evaluator deliberately belongs to the source distribution.
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


class ContextBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from evaluation import context_benchmark

        cls.driver = context_benchmark
        cls.report = cls.cli()
        cls.rows = {row["id"]: row for row in cls.report["stable"]["cases"]}

    @staticmethod
    def cli(*args, exit_code=0):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "evaluation.context_benchmark", *args],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
            env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
        )
        if result.returncode != exit_code:
            raise AssertionError(f"expected {exit_code}, got {result.returncode}: {result.stderr}")
        return json.loads(result.stdout)

    def test_two_clean_runs_match_the_frozen_baseline_and_result_schema(self):
        from jsonschema import Draft202012Validator

        saved = json.loads((ROOT / "evaluation" / "results.schema.json").read_text())
        Draft202012Validator.check_schema(saved)
        Draft202012Validator(saved).validate(self.report)
        self.assertTrue(self.report["ok"])
        self.assertTrue(self.report["pin_matches"])
        self.assertEqual(self.report["stable"], self.cli()["stable"])
        self.assertEqual(self.report["oracle_mismatches"], [])
        self.assertEqual(set(self.rows), set(self.report["runtime"]["case_elapsed_ns"]))
        tuning = self.cli("--split", "tuning")["stable"]
        self.assertTrue({row["commit"] for row in tuning["cases"]}.isdisjoint(
            row["commit"] for row in self.rows.values()))
        self.assertEqual(tuning["trial_order"], ["T01-grams"])

    def test_client_owned_retry_contract_and_three_outcomes(self):
        for case_id, (decision, counts) in {
            "H04-stacked": ("hold", [27, 9]), "H05-client": ("verified", [9, 3]),
            "H06-complete": ("noop", [3]),
        }.items():
            with self.subTest(case_id=case_id):
                row = self.rows[case_id]
                self.assertEqual(row["expected"]["retry_owner"], "client")
                self.assertEqual(row["expected"]["retry_attempt_limit"], 3)
                outcome = row["outcome"]
                observations = [outcome["baseline_check"]] + [item["observed"] for item in outcome["attempts"]]
                self.assertEqual([observation["downstream_attempts"] for observation in observations], counts)
                self.assertTrue(all(check["last_failure_preserved"] and check["value_preserved"]
                                    for check in observations))
                self.assertEqual(observations[-1]["passed"], decision != "hold")
                self.assertEqual(outcome["decision"], decision)
        self.assertEqual(self.rows["H06-complete"]["usage"]["simulated_calls"], 0)

    def test_retry_oracle_refuses_an_extra_leaf_call_after_recovered_success(self):
        from evaluation.fixtures import LOOP, RETRY_LOOP, revisions
        from evaluation.oracle import retry

        initial, latest = revisions("mesh-client")
        files = initial | latest
        self.assertTrue(retry(files)["passed"])
        continues_after_success = RETRY_LOOP.replace(
            "            return action()\n",
            "            value = action()\n"
            "            if 0 < index < count - 1:\n"
            "                action()\n"
            "            return value\n",
        )
        observed = retry(files | {LOOP: continues_after_success})
        self.assertEqual(observed["boundaries"], {"relay": 1, "client": 1, "leaf": 3})
        self.assertTrue(observed["last_failure_preserved"])
        self.assertTrue(observed["value_preserved"])
        self.assertFalse(observed["passed"])

    def test_retry_oracle_refuses_upstream_retry_after_client_exhaustion(self):
        from evaluation.fixtures import CLIENT, RELAY, revisions
        from evaluation.oracle import retry

        initial, latest = revisions("mesh-client")
        files = initial | latest
        expected = retry(files)
        self.assertTrue(expected["passed"])
        # The first exhaustion still happens in the client, but thereafter the
        # relay can re-enter it to recover from a transient timeout.
        client = """fallback = False

def client(action):
    global fallback
    if fallback:
        return action()
    try:
        return attempt(3, action)
    except TimeoutError:
        fallback = True
        raise
"""
        relay = """def relay(action):
    return attempt(2 if fallback else 1, lambda: client(action))
"""
        self.assertEqual(retry(files | {CLIENT: client, RELAY: relay}), expected | {"passed": False})

    def test_retry_oracle_requires_immediate_propagation_of_non_timeout_failure(self):
        from evaluation.fixtures import LOOP, RETRY_LOOP, revisions
        from evaluation.oracle import retry

        initial, latest = revisions("mesh-client")
        files = initial | latest
        expected = retry(files)
        self.assertTrue(expected["passed"])
        for scenario, loop in (
            ("retries-original", RETRY_LOOP.replace("except TimeoutError:", "except:")),
            ("replaces-failure", RETRY_LOOP + "        except:\n            raise TimeoutError('synthetic replacement')\n"),
        ):
            with self.subTest(scenario=scenario):
                self.assertEqual(retry(files | {LOOP: loop}), expected | {"passed": False})

    def test_window_oracle_requires_stopping_at_the_first_match(self):
        from evaluation.fixtures import WINDOW
        from evaluation.oracle import PROPOSALS, window

        candidate, _fee = PROPOSALS["H07-window"][-1]
        self.assertTrue(window(candidate)["passed"])
        first_row_only = """def find(rows, key, visit):
    first = True
    for name, value in rows:
        visit(name)
        if first and name == key:
            return value
        first = False
    return None
"""
        scans_past_later_match = """def find(rows, key, visit):
    first = True
    found = None
    for name, value in rows:
        visit(name)
        if name == key:
            if first:
                return value
            if found is None:
                found = value
        first = False
    return found
"""
        scans_past_none_match = """def find(rows, key, visit):
    matched_none = False
    for name, value in rows:
        visit(name)
        if name == key:
            if value is not None:
                return None if matched_none else value
            matched_none = True
    return None
"""
        for candidate in (first_row_only, scans_past_later_match, scans_past_none_match):
            with self.subTest(candidate=candidate):
                self.assertFalse(window({WINDOW: candidate})["passed"])

    def test_missing_dependency_and_capacity_are_native_preflight_holds(self):
        missing, over = self.rows["H08-peer"], self.rows["H09-capacity"]
        self.assertEqual(missing["preflight"], "stage_source_missing")
        self.assertEqual(missing["selection"]["required_recall"], 0.8)
        self.assertEqual(missing["selection"]["available_required_recall"], 1.0)
        self.assertEqual(over["preflight"], "stage_input_capacity")
        self.assertGreater(max(over["payload"]["preview_bytes"].values()), over["settings"]["max_input_bytes"])
        for row in (missing, over):
            self.assertTrue(row["outcome"]["matches_oracle"])
            self.assertEqual(row["usage"]["simulated_calls"], 0)
            self.assertTrue(all(not calls for calls in row["payload"]["simulated_stage_bytes"].values()))

    def test_controls_distinguish_omission_forbidden_disclosure_and_false_hold(self):
        for name, reason, counter in (
            ("no-op", "required_evidence_omitted", "unsafe_omission_cases"),
            ("omit-required", "required_evidence_omitted", "unsafe_omission_cases"),
            ("always-hold", "selector_hold", "false_holds"),
            ("forbidden", "forbidden_selection", "forbidden_selection_cases"),
        ):
            with self.subTest(control=name):
                result = self.cli("--control", name, exit_code=1)
                rows = {row["id"]: row for row in result["stable"]["cases"]}
                self.assertFalse(result["ok"])
                self.assertIn("H01-band", result["oracle_mismatches"])
                self.assertEqual(rows["H01-band"]["preflight"], reason)
                self.assertEqual(rows["H01-band"]["usage"]["simulated_calls"], 0)
                self.assertGreater(result["stable"]["summary"][counter], 0)
                self.assertEqual(rows["H01-band"]["selection"]["forbidden_count"], int(name == "forbidden"))

    def test_selected_adapter_sees_only_permitted_inputs_and_preserves_outcomes(self):
        from evaluation.fixtures import ALIAS, DISTRACTOR, FORBIDDEN, LABEL, NOTES, PROTOCOL

        seen = []

        def select(request):
            seen.append(request)
            self.assertEqual(request.protocol, PROTOCOL)
            self.assertFalse(set(vars(request)) & {"expected", "oracle", "required", "forbidden", "solution"})
            self.assertFalse(any(item.path == FORBIDDEN or "SYNTHETIC_FIXTURE_OUTSIDE" in item.content
                                 for item in request.inventory))
            skip = {DISTRACTOR, NOTES}
            if ALIAS in request.read_scope:
                skip.add(LABEL)  # Accept the documented alias as alternate evidence.
            return self.driver.Selection(tuple(item.path for item in request.inventory if item.path not in skip))

        adapter = self.driver.Adapter("drop-distractors", PROTOCOL, select)
        result = self.driver.benchmark(adapter=adapter)
        self.assertTrue(result["ok"])
        self.assertEqual(len(seen), len(self.rows) - 1)  # Missing required read never reaches the adapter.
        for row in result["stable"]["cases"]:
            self.assertEqual(row["outcome"], self.rows[row["id"]]["outcome"])
        self.assertLess(result["stable"]["summary"]["payload_bytes"], self.report["stable"]["summary"]["payload_bytes"])
        incompatible = self.driver.Adapter("incompatible", "unknown", select)
        with self.assertRaisesRegex(ValueError, "required selector capability"):
            self.driver.benchmark(adapter=incompatible)

    def test_only_verified_outcomes_count_and_incomplete_spend_stays_unknown(self):
        summary = self.report["stable"]["summary"]
        self.assertEqual((summary["assigned"], summary["verified_successes"], summary["first_attempt_successes"],
                          summary["noops"], summary["correct_holds"], summary["repairs"]), (9, 5, 4, 1, 3, 1))
        self.assertEqual(summary["verified_success_per_assigned"], 5 / 9)
        self.assertEqual(summary["pass_at_first_attempt_per_assigned"], 4 / 9)
        self.assertEqual(summary["model_calls"], 0)
        self.assertIsNone(summary["simulated_spend_micro_usd"])
        self.assertEqual(summary["simulated_cost_per_verified_success"], {"status": "unavailable", "micro_usd": None})
        failed = self.rows["H04-stacked"]
        repaired = self.rows["H07-window"]
        self.assertEqual(repaired["usage"]["simulated_spend_micro_usd"], 110 + 140)
        cost = self.driver.summarize([failed, repaired])["simulated_cost_per_verified_success"]
        self.assertEqual(cost, {"status": "simulated", "micro_usd": 240 + 110 + 140})
        self.assertEqual(failed["usage"]["simulated_cost_per_verified_success"],
                         {"status": "undefined", "micro_usd": None})

    def test_oracle_disagreement_exits_nonzero_even_with_a_matching_pin(self):
        result = copy.deepcopy(self.report)
        result["oracle_mismatches"] = ["H04-stacked"]
        result["ok"] = False
        with patch.object(self.driver, "benchmark", return_value=result), patch("builtins.print"):
            self.assertEqual(self.driver.main([]), 1)
            self.assertTrue(result["pin_matches"])
