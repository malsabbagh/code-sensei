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


class PlannerWireFixtures:
    """Matching synthetic planner evidence shared by the qualification tests."""

    @staticmethod
    def _planner_wire(row, *, paths=None, replacements=None):
        from code_sensei.staged_evidence import project_source_batches
        from evaluation import context_benchmark as benchmark
        from evaluation.context_qualification import _expected_planner_context
        from evaluation.context_trial import _OFFLINE_PLANNER_PREFIX
        from evaluation.fixtures import CASES, COMMON, revisions

        initial, change = revisions(row["repository"])
        files = COMMON | initial | change | (replacements or {})
        paths = row["selection"]["files"] if paths is None else paths
        sources = [{"path": path, "content": files[path], "sha256": hashlib.sha256(files[path].encode()).hexdigest()}
                   for path in paths]
        pages, coverage = project_source_batches(sources, compact_coverage=True)
        case = next(case for case in CASES if case.id == row["id"])
        envelope = _expected_planner_context(case, row["commit"])
        envelope["payload"].update(source_snippets=pages, source_coverage=coverage)
        envelope["request_digest"] = benchmark.digest(envelope)
        return _OFFLINE_PLANNER_PREFIX + benchmark.wire(envelope) + b"\n"

    def _full(self):
        from evaluation import context_benchmark as benchmark

        holds = {"H08-peer": ["missing"], "H09-capacity": ["capacity"]}
        finalized, native = {}, {}
        for row in self.baseline["cases"]:
            case = row["id"]
            native[case] = {
                "regressions": [], "status": "hold" if case in holds else "ready", "reasons": holds.get(case, []),
                "selected_sha256": benchmark.digest(row["selection"]["files"]),
            }
            if case not in holds:
                wire = self._planner_wire(row)
                finalized[case] = wire.hex()
                native[case].update(wire_bytes=len(wire), wire_sha256=hashlib.sha256(wire).hexdigest())
            elif case == "H09-capacity":
                settings = row["settings"]
                wire = self._planner_wire(row, paths=sorted(set(settings["read_scope"]) | set(settings["write_scope"])))
                capacity_wire = wire.hex()
                native[case]["failure_bytes"] = [len(wire), 64]
            if case in holds:
                native[case].update(wire_bytes=None, wire_sha256=None)
        return {
            "mode": "full", "benchmark": copy.deepcopy(self.baseline),
            "controls": {"privacy_projection": {"passed": True}},
            "finalized_wire_hex": finalized, "capacity_wire_hex": capacity_wire, "native": native,
        }

    def _matching_selected(self, full):
        from evaluation import context_benchmark as benchmark
        from evaluation.context_trial import planner_identity
        from evaluation.fixtures import BAND

        selected = copy.deepcopy(full)
        selected["mode"] = "selected"
        selected["benchmark"]["mode"] = "selected"
        case = "H09-capacity"
        row = next(row for row in self.baseline["cases"] if row["id"] == case)
        witness = self._planner_wire(row, paths=[BAND])
        selected["capacity_wire_hex"] = witness.hex()
        selected["native"][case]["failure_bytes"] = [len(witness), 64]
        selected["controls"].update({
            name: {"passed": True} for name in (
                "cache_prune", "changed_revision", "independent_snapshot_reader",
                "narrower_scope", "scope_digest_mismatch", "tuning_native_selection",
            )
        })
        selected["controls"]["rollback_full"] = {
            "passed": True, "stable_sha256": benchmark.digest(self.baseline),
            "native_fingerprints": {case: benchmark.digest(planner_identity(native))
                                    for case, native in full["native"].items()},
        }
        return selected


class ContextQualificationTests(PlannerWireFixtures, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from evaluation import context_benchmark as benchmark
        from evaluation import context_qualification as qualification

        cls.qualification = qualification
        cls.baseline = benchmark.benchmark()["stable"]

    def test_partial_evidence_preserves_frozen_denominator_and_unknown_cost(self):
        report = self.qualification._comparison(self._full(), None)
        self.assertTrue(report["baseline_verified"])
        self.assertEqual(report["full"]["assigned"], 9)
        self.assertEqual(report["full"]["verified_successes"], 5)
        self.assertIsNone(report["full"]["simulated_spend_micro_usd"])
        self.assertIsNone(report["selected"])
        self.assertEqual(report["regressions"], [])
        self.assertTrue(all(row["selected"] is None for row in report["cases"]))
        self.assertTrue(all(type(row["full"]["fixture_selected_source_bytes"]) is int for row in report["cases"]))
        for row in report["cases"]:
            planner = row["full"]["native_planner"]
            if planner["status"] == "hold":
                self.assertNotIn("wire_bytes", planner)
                self.assertNotIn("wire_sha256", planner)
        limits = {row["case"]: row["limits"] for row in report["cases"]}
        self.assertEqual(limits["H07-window"]["max_attempts"], 2)
        self.assertEqual(limits["H09-capacity"]["max_input_bytes"], 64)

    def test_wrong_reported_route_or_lane_cannot_pass(self):
        for key, value, reason in (
            ("route", "fixture-other-route", "comparison_route_changed"),
            ("mode", "full-scope", "trial_lane_mismatch"),
        ):
            with self.subTest(key=key):
                full = self._full()
                selected = self._matching_selected(full)
                self.assertEqual(self.qualification._comparison(full, selected)["regressions"], [])
                selected["benchmark"][key] = value
                report = self.qualification._comparison(full, selected)
                self.assertIn({"scope": "selected", "reason": reason}, report["regressions"])

    def test_capacity_proof_required_in_each_lane(self):
        case = "H09-capacity"
        for scope in ("full", "selected"):
            for observed in (None, [63, 64], [64, 64], [65, 64], [65, 63], [65, True]):
                with self.subTest(scope=scope, observed=observed):
                    full = self._full()
                    selected = self._matching_selected(full) if scope == "selected" else None
                    lane = selected if selected is not None else full
                    native = lane["native"][case]
                    if observed is None:
                        del native["failure_bytes"]
                    else:
                        native["failure_bytes"] = observed
                    report = self.qualification._comparison(full, selected)
                    self.assertIn(
                        {"case": case, "scope": scope, "reason": "invalid_native_capacity_proof"},
                        report["regressions"],
                    )

    def test_capacity_witness_requires_the_rejected_lane_packet(self):
        case = "H09-capacity"
        full = self._full()
        for fault in ("missing_witness", "different_lane", "miscount"):
            with self.subTest(fault=fault):
                selected = self._matching_selected(full)
                observation = selected["native"][case]
                if fault == "different_lane":
                    selected["capacity_wire_hex"] = full["capacity_wire_hex"]
                    observation["failure_bytes"] = full["native"][case]["failure_bytes"]
                elif fault == "miscount":
                    observation["failure_bytes"][0] += 1
                else:
                    del selected["capacity_wire_hex"]
                report = self.qualification._comparison(full, selected)
                self.assertEqual(report["regressions"], [
                    {"case": case, "scope": "selected", "reason": "invalid_native_capacity_proof"},
                ])
                self.assertNotIn(full["capacity_wire_hex"], json.dumps(report))

    def test_ready_and_capacity_wires_require_the_frozen_task_projection(self):
        from evaluation import context_benchmark as benchmark
        from evaluation.context_trial import _OFFLINE_PLANNER_PREFIX as prefix

        ready = self.baseline["cases"][0]["id"]
        for scope in ("full", "selected"):
            for capacity in (False, True):
                case = "H09-capacity" if capacity else ready
                for field, change in (
                    ("goal", "Change the frozen objective"),
                    ("acceptance_criteria", []),
                    ("extra", "Unrelated planner input"),
                ):
                    with self.subTest(scope=scope, case=case, field=field):
                        full = self._full()
                        selected = self._matching_selected(full) if scope == "selected" else None
                        lane = selected if selected is not None else full
                        encoded = lane["capacity_wire_hex"] if capacity else lane["finalized_wire_hex"][case]
                        envelope = json.loads(bytes.fromhex(encoded)[len(prefix):-1])
                        envelope["payload"][field] = change
                        del envelope["request_digest"]
                        envelope["request_digest"] = benchmark.digest(envelope)
                        wire = prefix + benchmark.wire(envelope) + b"\n"
                        native = lane["native"][case]
                        if capacity:
                            lane["capacity_wire_hex"] = wire.hex()
                            native["failure_bytes"][0] = len(wire)
                            reason = "invalid_native_capacity_proof"
                        else:
                            self.assertLessEqual(len(wire), self.baseline["cases"][0]["settings"]["max_input_bytes"])
                            lane["finalized_wire_hex"][case] = wire.hex()
                            native.update(wire_bytes=len(wire), wire_sha256=hashlib.sha256(wire).hexdigest())
                            reason = "invalid_native_wire_source_pages"
                        report = self.qualification._comparison(full, selected)
                        self.assertEqual(report["regressions"], [{"case": case, "scope": scope, "reason": reason}])

    def test_each_lane_requires_exact_native_case_ids(self):
        missing = self.baseline["cases"][0]["id"]
        for scope in ("full", "selected"):
            with self.subTest(scope=scope):
                full = self._full()
                selected = self._matching_selected(full) if scope == "selected" else None
                lane = selected if selected is not None else full
                lane["native"]["unexpected-case"] = {"regressions": []}
                del lane["native"][missing]
                report = self.qualification._comparison(full, selected)
                self.assertEqual(report["regressions"], [
                    {"scope": scope, "reason": "unexpected_native_observation", "count": 1},
                    {"case": missing, "scope": scope, "reason": "missing_native_observation"},
                    {"scope": scope, "reason": "unexpected_finalized_wire_evidence"},
                ])
                self.assertIsNone(report["cases"][0][scope]["native_planner"])

    def test_each_lane_requires_its_own_controls(self):
        for scope, name in (
            ("full", "privacy_projection"),
            ("selected", "privacy_projection"),
            ("selected", "tuning_native_selection"),
            ("selected", "rollback_full"),
        ):
            with self.subTest(scope=scope, control=name):
                full = self._full()
                selected = self._matching_selected(full)
                self.assertEqual(self.qualification._comparison(full, selected)["regressions"], [])
                lane = full if scope == "full" else selected
                del lane["controls"][name]
                regressions = self.qualification._comparison(full, selected)["regressions"]
                self.assertEqual(regressions, [{"scope": scope, "reason": f"{name}_missing"}])

    def test_qualification_rejects_unknown_or_malformed_controls(self):
        for control, reason in (
            ({"cache_prune": {"passed": True}}, "unexpected_controls"),
            ({"privacy_projection": {"passed": "yes"}}, "privacy_projection"),
        ):
            with self.subTest(control=control):
                full = self._full()
                full["controls"].update(control)
                regressions = self.qualification._comparison(full, None)["regressions"]
                self.assertEqual(regressions, [{"scope": "full", "reason": reason}])

    def test_selected_summary_is_recomputed_from_case_rows(self):
        full = self._full()
        selected = self._matching_selected(full)
        selected["benchmark"]["summary"].update(
            assigned=1, verified_successes=99, payload_bytes=0, simulated_spend_micro_usd=0,
        )

        report = self.qualification._comparison(full, selected)

        self.assertTrue(report["baseline_verified"])
        self.assertEqual(report["regressions"], [])
        self.assertEqual(report["selected"], full["benchmark"]["summary"])

    def test_native_preflight_must_match_the_frozen_cases_in_each_lane(self):
        for scope in ("full", "selected"):
            for case, status, reasons in (
                ("H08-peer", "ready", []),
                ("H08-peer", "hold", ["capacity"]),
                ("H09-capacity", "ready", []),
                ("H09-capacity", "hold", ["missing"]),
                ("H01-band", "hold", ["capacity"]),
            ):
                with self.subTest(scope=scope, case=case, status=status, reasons=reasons):
                    full = self._full()
                    selected = self._matching_selected(full) if scope == "selected" else None
                    lane = selected if selected is not None else full
                    lane["native"][case].update(status=status, reasons=reasons)
                    report = self.qualification._comparison(full, selected)
                    self.assertTrue(report["baseline_verified"])
                    expected = [{"case": case, "scope": scope, "reason": "native_preflight_mismatch"}]
                    if case == "H01-band":
                        expected.insert(0, {"case": case, "scope": scope, "reason": "unexpected_finalized_wire_evidence"})
                    self.assertEqual(report["regressions"], expected)

    def test_each_lane_reports_any_model_call_as_an_offline_regression(self):
        for scope in ("full", "selected"):
            with self.subTest(scope=scope):
                full = self._full()
                selected = self._matching_selected(full) if scope == "selected" else None
                lane = selected if selected is not None else full
                case = lane["benchmark"]["cases"][0]
                case["usage"]["model_calls"] = 1
                report = self.qualification._comparison(full, selected)
                self.assertIn(
                    {"case": case["id"], "scope": scope, "reason": "unexpected_model_calls"},
                    report["regressions"],
                )
                self.assertEqual(report["cases"][0][scope]["model_calls"], 1)
                if scope == "selected":
                    self.assertTrue(report["baseline_verified"])
                    self.assertEqual(report["selected"]["model_calls"], 1)

    def test_each_lane_requires_bounded_final_wire_proof_for_ready_cases(self):
        case = self.baseline["cases"][0]
        case_id = case["id"]
        for scope in ("full", "selected"):
            for fault in ("missing_metrics", "missing_wire", "zero_bytes", "over_limit", "invalid_digest",
                          "altered_size", "altered_digest"):
                with self.subTest(scope=scope, fault=fault):
                    full = self._full()
                    selected = self._matching_selected(full) if scope == "selected" else None
                    lane = selected if selected is not None else full
                    native = lane["native"][case_id]
                    encoded = lane["finalized_wire_hex"][case_id]
                    if fault == "missing_metrics":
                        del native["wire_bytes"], native["wire_sha256"]
                    elif fault == "missing_wire":
                        del lane["finalized_wire_hex"][case_id]
                    elif fault == "invalid_digest":
                        native["wire_sha256"] = "no digest"
                    elif fault == "altered_digest":
                        native["wire_sha256"] = "a" * 64
                    elif fault == "altered_size":
                        native["wire_bytes"] -= 1
                    elif fault == "over_limit":
                        native["wire_bytes"] = case["settings"]["max_input_bytes"] + 1
                    else:
                        native["wire_bytes"] = 0
                    report = self.qualification._comparison(full, selected)
                    self.assertTrue(report["baseline_verified"])
                    self.assertEqual(report["regressions"], [
                        {"case": case_id, "scope": scope, "reason": "invalid_native_wire_proof"},
                    ])
                    planner = report["cases"][0][scope]["native_planner"]
                    self.assertIsNone(planner["wire_bytes"])
                    self.assertIsNone(planner["wire_sha256"])
                    self.assertNotIn(encoded, json.dumps(report))

    def test_each_lane_refuses_finalized_wires_for_held_or_unknown_cases(self):
        for scope in ("full", "selected"):
            for case_id, evidence in (
                ("H08-peer", "packet"), ("H08-peer", "metrics"), ("H08-peer", "both"),
                ("H09-capacity", "both"), ("unknown", "packet"),
            ):
                with self.subTest(scope=scope, case=case_id, evidence=evidence):
                    full = self._full()
                    selected = self._matching_selected(full) if scope == "selected" else None
                    lane = selected if selected is not None else full
                    encoded = lane["capacity_wire_hex"] if case_id == "H09-capacity" else (
                        lane["finalized_wire_hex"]["H01-band"]
                    )
                    wire = bytes.fromhex(encoded)
                    if evidence in ("packet", "both"):
                        lane["finalized_wire_hex"][case_id] = encoded
                    if evidence in ("metrics", "both"):
                        lane["native"][case_id].update(wire_bytes=len(wire), wire_sha256=hashlib.sha256(wire).hexdigest())

                    report = self.qualification._comparison(full, selected)
                    expected = {"scope": scope, "reason": "unexpected_finalized_wire_evidence"}
                    if case_id != "unknown":
                        expected["case"] = case_id
                    self.assertEqual(report["regressions"], [expected])
                    self.assertNotIn(encoded, json.dumps(report))
                    if case_id != "unknown":
                        row = next(row for row in report["cases"] if row["case"] == case_id)
                        planner = row[scope]["native_planner"]
                        self.assertEqual(planner["status"], "hold")
                        self.assertNotIn("wire_bytes", planner)
                        self.assertNotIn("wire_sha256", planner)
                        if case_id == "H09-capacity":
                            self.assertEqual(planner["failure_bytes"], [len(wire), 64])
                            self.assertEqual(planner["failure_bytes_kind"], "pre_render_budget")

    def test_rehashed_finalized_wire_requires_pinned_paths_and_source_bytes(self):
        from evaluation.fixtures import ALIAS, revisions

        case = "H03-caption"
        row = next(row for row in self.baseline["cases"] if row["id"] == case)
        paths = row["selection"]["files"]
        initial, change = revisions(row["repository"])
        pinned_alias = (initial | change)[ALIAS]
        self.assertIn(ALIAS, paths)
        faults = (
            {"paths": [path for path in paths if path != ALIAS]},
            {"replacements": {ALIAS: "X" + pinned_alias[1:]}},
        )
        self.assertNotEqual(faults[1]["replacements"][ALIAS], pinned_alias)
        for scope in ("full", "selected"):
            for fault in faults:
                with self.subTest(scope=scope, fields=list(fault)):
                    full = self._full()
                    selected = self._matching_selected(full) if scope == "selected" else None
                    lane = selected if selected is not None else full
                    wire = self._planner_wire(row, **fault)
                    lane["finalized_wire_hex"][case] = wire.hex()
                    lane["native"][case].update(
                        wire_bytes=len(wire), wire_sha256=hashlib.sha256(wire).hexdigest(),
                    )
                    report = self.qualification._comparison(full, selected)
                    self.assertEqual(report["regressions"], [
                        {"case": case, "scope": scope, "reason": "invalid_native_wire_source_pages"},
                    ])
                    planner = next(row[scope]["native_planner"] for row in report["cases"] if row["case"] == case)
                    self.assertIsNone(planner["wire_bytes"])
                    self.assertIsNone(planner["wire_sha256"])
                    self.assertNotIn(wire.hex(), json.dumps(report))

    def test_appended_duplicate_cannot_report_a_clean_comparison(self):
        from evaluation import context_benchmark as benchmark

        full = self._full()
        selected = self._matching_selected(full)
        full["environment"] = selected["environment"] = {"dependencies": {}}
        cases = selected["benchmark"]["cases"]
        cases.append(copy.deepcopy(cases[0]))
        selected["benchmark"]["summary"] = benchmark.summarize(cases)
        with (
            tempfile.TemporaryDirectory() as wheelhouse,
            patch.object(self.qualification, "_stage_wheel", return_value=Path("wheel")),
            patch.object(self.qualification, "_trial", side_effect=[full, selected]),
        ):
            result = self.qualification.qualify(
                code_wheel="code.whl", code_sha256="a" * 64, wheelhouse=wheelhouse,
                core_wheel="core.whl", core_sha256="b" * 64,
            )
        self.assertEqual(result["comparison_status"], "regression")
        comparison = result["comparison"]
        self.assertTrue(comparison["baseline_verified"])
        self.assertEqual(comparison["full"]["assigned"], 9)
        self.assertEqual(comparison["selected"]["assigned"], 10)
        self.assertIn({"scope": "selection", "reason": "assigned_cases_changed"}, comparison["regressions"])

    def test_smaller_candidate_cannot_hide_false_hold_or_receipt_regression(self):
        full = self._full()
        selected = self._matching_selected(full)
        broken = selected["benchmark"]["cases"][0]
        broken["outcome"].update(decision="hold", false_hold=True, verified=False)
        broken["payload"]["simulated_stage_bytes"] = {}
        selected["native"][broken["id"]]["regressions"] = ["context_ranking_invalid"]
        report = self.qualification._comparison(full, selected)
        self.assertEqual(report["cases"][0]["selected"]["fixture_sent_bytes"], 0)
        self.assertTrue(report["cases"][0]["selected"]["false_hold"])
        self.assertIn("oracle_outcome_changed", {row["reason"] for row in report["regressions"]})
        self.assertIn("context_ranking_invalid", {row["reason"] for row in report["regressions"]})

    def test_fixture_report_separates_selected_bytes_from_authorized_inventory(self):
        from types import SimpleNamespace

        from test_context_selection import FixtureRanker

        from evaluation import context_benchmark as benchmark
        from evaluation import context_trial as trial
        from evaluation.fixtures import (
            CASES,
            NOTES,
            PROTOCOL,
            build_history,
            git,
            pinned_files,
        )

        def omit_optional(ranking):
            ranking["exclusions"].extend({"id": row["id"], "reason": "no_relevance"} for row in ranking["optional"])
            ranking["optional"] = []
            ranking["ordered_ids"] = [row["id"] for row in ranking["required"]]

        class RequiredOnlyRanker(FixtureRanker):
            @property
            def calls(self):
                return len(self.seen)

        case = CASES[0]
        wires = {}
        with tempfile.TemporaryDirectory() as scratch:
            repo, commit = build_history(Path(scratch), case.repository)
            files = pinned_files(repo, commit)
            tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
            prepared = trial._prepare(case, commit, Path(scratch) / "state")
            native_paths, native = trial._observe(
                case, commit, tree, files, prepared, selected=False,
                on_final_wire=lambda wire, _: wires.update(full=wire.hex()),
            )
            self.assertEqual((native["status"], native["regressions"]), ("ready", []))
            self.assertIn(NOTES, native_paths)
            with patch.object(trial, "_ranker", return_value=RequiredOnlyRanker(omit_optional)):
                selected_paths, matching_native = trial._observe(
                    case, commit, tree, files, prepared, selected=True, graph=SimpleNamespace(identity="7" * 64),
                    on_final_wire=lambda wire, _: wires.update(selected=wire.hex()),
                )
            self.assertEqual((matching_native["status"], matching_native["regressions"]), ("ready", []))
            self.assertEqual(selected_paths, case.write)
        adapter = benchmark.Adapter("required-only", PROTOCOL, lambda request: benchmark.Selection(request.write_scope))
        chosen = benchmark.run_case(case, commit, files, adapter)
        full = self._full()
        selected = self._matching_selected(full)
        selected["benchmark"]["cases"][0] = chosen
        selected["native"][case.id] = native
        selected["finalized_wire_hex"][case.id] = wires["full"]
        inventory_bytes = chosen["full_inventory"]["source_bytes"]
        chosen_bytes = sum(len(files[path].encode("utf-8")) for path in case.write)
        full["fixture_selected_source_bytes"] = {case.id: 0}
        self.assertNotIn("fixture_selected_source_bytes", selected)

        mismatch = self.qualification._comparison(full, selected)
        self.assertEqual(mismatch["regressions"], [
            {"case": case.id, "scope": "selected", "reason": "native_fixture_selection_mismatch"},
        ])

        selected["native"][case.id] = matching_native
        selected["finalized_wire_hex"][case.id] = wires["selected"]
        report = self.qualification._comparison(full, selected)
        self.assertEqual(report["regressions"], [])
        full_metrics, selected_metrics = (report["cases"][0][lane] for lane in ("full", "selected"))
        for metrics in (full_metrics, selected_metrics):
            self.assertEqual(metrics["fixture_source_bytes"], inventory_bytes)
            self.assertEqual(metrics["fixture_inventory_source_bytes"], inventory_bytes)
        self.assertEqual(full_metrics["fixture_selected_source_bytes"], inventory_bytes)
        self.assertEqual(selected_metrics["fixture_selected_source_bytes"], chosen_bytes)
        verified = selected_metrics["native_planner"]
        self.assertEqual(verified["wire_bytes"], len(bytes.fromhex(wires["selected"])))
        self.assertEqual(verified["wire_sha256"], hashlib.sha256(bytes.fromhex(wires["selected"])).hexdigest())
        self.assertNotIn(wires["selected"], json.dumps(report))

    def test_tuning_requires_oracle_success_even_when_both_lanes_agree(self):
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES, TUNE

        case = next(case for case in CASES if case.split == "tuning")
        good_proposal = trial.benchmark.PROPOSALS[case.id]
        wrong_proposal = (({TUNE: "def grams(kg):\n    return kg * 2\n"}, 90),)
        for status, proposals, passed, decision in (
            ("ready", good_proposal, True, "verified"),
            ("ready", wrong_proposal, False, "hold"),
            ("hold", good_proposal, False, "hold"),
        ):
            native = {"status": status, "regressions": []}
            with (
                self.subTest(status=status, decision=decision), tempfile.TemporaryDirectory() as scratch,
                patch.object(trial, "_prepare", return_value={}),
                patch.object(trial, "_index_binding", return_value={}),
                patch.object(trial, "_index", return_value=(None, {})),
                patch.object(trial, "_observe", return_value=(case.write, native)),
                patch.object(trial, "_snapshot_controls", return_value={}),
                patch.dict(trial.benchmark.PROPOSALS, {case.id: proposals}),
            ):
                root = Path(scratch)
                report = trial._tuning_control(root, root / "cache", [])["tuning_native_selection"]
                self.assertEqual(report["fixture_decision"], decision)
                self.assertEqual(report["passed"], passed)
                if status == "hold":
                    self.assertGreater(report["fixture_full_bytes"], 0)
                    self.assertEqual(report["fixture_selected_bytes"], 0)

    def test_simulated_calls_and_spend_are_independent_of_outcome(self):
        full = self._full()
        for changes, reasons in (
            ({"simulated_calls": 100}, {"simulated_calls_changed"}),
            ({"simulated_spend_micro_usd": 99}, {"simulated_cost_changed"}),
            ({"simulated_calls": 100, "simulated_spend_micro_usd": 99},
             {"simulated_calls_changed", "simulated_cost_changed"}),
        ):
            with self.subTest(changes=changes):
                selected = self._matching_selected(full)
                case = selected["benchmark"]["cases"][0]
                case["usage"].update(changes)
                report = self.qualification._comparison(full, selected)
                expected = [{"case": case["id"], "scope": "selection", "reason": reason} for reason in reasons]
                if "simulated_calls" in changes:
                    expected.append({"case": case["id"], "scope": "selected", "reason": "simulated_stage_bytes_mismatch"})
                self.assertCountEqual(report["regressions"], expected)

    def test_each_lane_requires_exact_bytes_for_each_simulated_role(self):
        for scope in ("full", "selected"):
            for fault in ("missing_role", "misallocated_call", "nonpositive_bytes", "wrong_positive_bytes"):
                with self.subTest(scope=scope, fault=fault):
                    full = self._full()
                    selected = self._matching_selected(full) if scope == "selected" else None
                    lane = selected if selected is not None else full
                    case = next(row for row in lane["benchmark"]["cases"] if row["id"] == "H07-window")
                    sent = case["payload"]["simulated_stage_bytes"]
                    self.assertEqual(len(sent["SelfReviewer"]), 2)
                    if fault == "missing_role":
                        del sent["SelfReviewer"]
                    elif fault == "misallocated_call":
                        sent["Coder"].append(sent["SelfReviewer"].pop())
                    elif fault == "wrong_positive_bytes":
                        sent["SelfReviewer"][0] = 1
                    else:
                        sent["SelfReviewer"][0] = 0
                    report = self.qualification._comparison(full, selected)
                    self.assertIn(
                        {"case": case["id"], "scope": scope, "reason": "simulated_stage_bytes_mismatch"},
                        report["regressions"],
                    )

    def test_reported_outcome_cannot_hide_an_infeasible_selection(self):
        from evaluation import context_benchmark as benchmark
        from evaluation.fixtures import (
            BAND,
            CASES,
            COMMON,
            PROTOCOL,
            ROLES,
            ROUTE,
            revisions,
        )

        full = self._full()
        selected = self._matching_selected(full)
        row = selected["benchmark"]["cases"][0]
        case = CASES[0]
        paths = [path for path in row["selection"]["files"] if path != BAND]
        initial, change = revisions(case.repository)
        files = COMMON | initial | change
        evidence = [benchmark.Evidence(path, files[path]) for path in paths]
        request = benchmark.SelectionRequest(
            PROTOCOL, row["commit"], case.task, ROLES, ROUTE, case.read, case.write,
            case.wire_limit, case.max_attempts, tuple(evidence),
        )
        row["selection"]["files"] = paths
        row["payload"]["preview_bytes"] = {
            role: benchmark.measure(role, case.max_attempts, request, evidence) for role in ROLES
        }
        row["payload"]["simulated_stage_bytes"] = {
            role: [benchmark.measure(role, 1, request, evidence)] for role in ROLES
        }
        selected["native"][case.id]["selected_sha256"] = benchmark.digest(paths)

        report = self.qualification._comparison(full, selected)

        self.assertIn(
            {"case": case.id, "scope": "selected", "reason": "fixture_oracle_mismatch"},
            report["regressions"],
        )

    def test_preview_byte_counts_are_rechecked_for_zero_submission_cases(self):
        for case in ("H08-peer", "H09-capacity"):
            for scope in ("full", "selected"):
                with self.subTest(case=case, scope=scope):
                    full = self._full()
                    selected = self._matching_selected(full)
                    lane = full if scope == "full" else selected
                    row = next(row for row in lane["benchmark"]["cases"] if row["id"] == case)
                    self.assertEqual(row["usage"]["simulated_calls"], 0)
                    row["payload"]["preview_bytes"]["Coder"] += 1

                    report = self.qualification._comparison(full, selected)

                    self.assertIn(
                        {"case": case, "scope": scope, "reason": "preview_bytes_mismatch"},
                        report["regressions"],
                    )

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
            if command[-1] == "--version":
                return b"code-sensei 0.1.0a1 (API/schema 1.0)\n"
            return json.dumps({"environment": {"code_sensei": "0.1.0a1"}}).encode()

        with (
            tempfile.TemporaryDirectory() as scratch,
            patch.object(q, "_run", side_effect=fake_run),
            patch.object(q, "_validate_wheel_requirements"),
            patch.object(q, "_locked_wheels") as validate_lock,
        ):
            base = Path(scratch)
            q._trial(base / "lane", base / "deps", base / "code.whl")
            self.assertEqual(commands[3][0], [str(base / "lane/venv/bin/code-sensei"), "--version"])
            validate_lock.assert_called_once_with(base / "lane/operator/pylock.toml", (base / "code.whl",), base / "deps")
        resolve, install = commands[1][0], commands[2][0]
        self.assertEqual((resolve[3], install[3]), ("compile", "sync"))
        for command in (resolve, install):
            self.assertIn("--offline", command)
            self.assertIn("--no-index", command)
            self.assertIn("--no-cache", command)
        self.assertIn("--find-links", resolve)
        self.assertNotIn("--find-links", install)
        self.assertNotIn("PYTHONPATH", commands[3][2])
        self.assertNotIn("PYTHONPATH", commands[4][2])
        self.assertEqual(commands[4][0][-1], "full")
        self.assertIn("-B", commands[4][0])

    def test_runner_refuses_missing_or_miswired_launcher(self):
        import os

        q = self.qualification
        real_run = q._run
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            fallback = base / "code-sensei"
            fallback.write_text("#!/bin/sh\nprintf 'code-sensei 0.1.0a1 (API/schema 1.0)\\n'\n")
            fallback.chmod(0o700)

            def fake_run(command, **options):
                failure = options["failure"]
                if failure == "offline_dependency_install_failed" and options["cwd"].parent.name == "mismatch":
                    launcher = base / "mismatch/venv/bin/code-sensei"
                    launcher.parent.mkdir(parents=True)
                    launcher.write_text("#!/bin/sh\nprintf 'wrong installed command\\n'\n")
                    launcher.chmod(0o700)
                if failure == "installed_cli_launcher_failed":
                    return real_run(command, **options)
                if failure == "installed_trial_failed":
                    return b'{"environment":{"code_sensei":"0.1.0a1"}}'
                return b""

            path = str(base) + os.pathsep + os.environ["PATH"]
            with (
                patch.dict(os.environ, {"PATH": path}),
                patch.object(q, "_run", side_effect=fake_run),
                patch.object(q, "_validate_wheel_requirements"),
                patch.object(q, "_locked_wheels"),
            ):
                with self.assertRaisesRegex(q.QualificationError, "installed_cli_launcher_failed"):
                    q._trial(base / "absent", base / "deps", base / "code.whl")
                with self.assertRaisesRegex(q.QualificationError, "installed_cli_version_mismatch"):
                    q._trial(base / "mismatch", base / "deps", base / "code.whl")

    def test_runner_refuses_nonfinite_child_diagnostics(self):
        q = self.qualification
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999"):
            with self.subTest(token=token), tempfile.TemporaryDirectory() as scratch:
                raw = (b'{"environment":{"code_sensei":"0.1.0a1"},'
                       b'"controls":{"privacy_projection":{"passed":true,"diagnostic":' + token + b'}}}')
                base = Path(scratch)
                with (
                    patch.object(q, "_install_trial_wheels"),
                    patch.object(q, "_run", side_effect=(b"", b"code-sensei 0.1.0a1\n", raw)),
                    self.assertRaisesRegex(q.QualificationError, "invalid_installed_trial_result"),
                ):
                    q._trial(base / "lane", base / "deps", base / "code.whl")

    def test_compact_native_wire_keeps_frozen_retry_cases_and_negative_controls(self):
        from importlib import import_module
        from types import SimpleNamespace

        from test_context_selection import FixtureRanker

        from code_sensei.staged_evidence import StageInputBudget
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES, build_history, git, pinned_files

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
        # The runner imports subclasses of the real budget type. Load them
        # before substituting the legacy constructor for the trial probe.
        import_module("code_sensei.staged_runner")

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
                full_witness, selected_witness = [], []
                full_paths, full = trial._observe(*arguments, selected=False, on_capacity_wire=full_witness.append)
                with patch.object(trial, "_ranker", side_effect=lambda _graph: LocalRanker(reserve_mandatory)):
                    selected_paths, selected = trial._observe(
                        *arguments, selected=True, graph=SimpleNamespace(identity="7" * 64),
                        on_capacity_wire=selected_witness.append,
                    )
                if case.id in original_limits:
                    self.assertEqual(before["failure_bytes"], (original_limits[case.id], 4096))
                    self.assertEqual((full["status"], selected["status"]), ("ready", "ready"))
                    self.assertEqual(selected["rank_calls"], 1)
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
                        trial._check_native_preflight(case, observation)
                        self.assertEqual(observation["regressions"], [])
                        wrong = observation | {"reasons": [wrong_reason], "regressions": []}
                        trial._check_native_preflight(case, wrong)
                        self.assertEqual(wrong["regressions"], ["unexpected_native_hold_reason"])
                    if case.id == "H08-peer":
                        self.assertEqual(selected["rank_calls"], 0)
                    else:
                        for observation, witness, selected_mode in (
                            (full, full_witness, False), (selected, selected_witness, True),
                        ):
                            self.assertEqual(len(witness), 1)
                            self.assertEqual(observation["failure_bytes"], (len(witness[0]), 64))
                            self.assertTrue(self.qualification._matches_capacity_witness(
                                observation, witness[0].hex(), case, {"commit": commit}, selected=selected_mode,
                            ))
                        self.assertGreater(len(full_witness[0]), len(selected_witness[0]))
                    row = trial.benchmark.run_case(
                        case, commit, source, trial._fixture_adapter(case, commit, selected_paths, selected),
                    )
                    self.assertTrue(row["outcome"]["matches_oracle"])
                    self.assertEqual(row["usage"]["simulated_calls"], 0)
                    self.assertEqual(row["outcome"]["attempts"], [])
                    if case.id == "H09-capacity":
                        self.assertEqual(row["selection"]["files"], list(case.write))
                        self.assertEqual(row["preflight"], "stage_input_capacity")
                        for measurement in (None, (64, 64), (100, 65)):
                            invalid = selected | {"failure_bytes": measurement, "regressions": []}
                            adapter = trial._fixture_adapter(case, commit, selected_paths, invalid)
                            refused = trial.benchmark.run_case(case, commit, source, adapter)
                            self.assertEqual(refused["preflight"], "selector_hold")
                            self.assertEqual(refused["usage"]["simulated_calls"], 0)
                            trial._check_native_preflight(case, invalid)
                            self.assertEqual(invalid["regressions"], ["invalid_native_capacity_proof"])

    def test_ready_native_full_plan_detects_an_omitted_authorized_pinned_file(self):
        from dataclasses import replace

        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES, NOTES, build_history, git, pinned_files

        case = CASES[0]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            repo, commit = build_history(root, case.repository)
            tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
            files = pinned_files(repo, commit)
            prepared = trial._prepare(case, commit, root / "state")
            native_inputs = trial._native_inputs

            def omit_optional_source(*args):
                request, inventory, sources = native_inputs(*args)
                pinned = {path: row for path, row in inventory.files.items() if path != NOTES}
                return request, replace(inventory, files=pinned), tuple(row for row in sources if row["path"] != NOTES)

            complete, good = trial._observe(case, commit, tree, files, prepared, selected=False)
            with patch.object(trial, "_native_inputs", side_effect=omit_optional_source):
                partial, bad = trial._observe(case, commit, tree, files, prepared, selected=False)
        self.assertEqual(good["regressions"], [])
        self.assertIn(NOTES, complete)
        self.assertNotIn(NOTES, partial)
        self.assertEqual((good["status"], bad["status"]), ("ready", "ready"))
        self.assertEqual(bad["regressions"], ["native_full_inventory_omitted"])

    def test_native_rerun_regressions_survive_matching_fingerprints(self):
        from types import SimpleNamespace

        from evaluation import context_benchmark as benchmark
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES

        case = CASES[0]
        chosen = tuple(sorted(set(case.read) | set(case.write)))
        wire = b"synthetic finalized wire"
        observation = {"status": "ready", "reasons": [], "wire_bytes": len(wire),
                       "wire_sha256": hashlib.sha256(wire).hexdigest(),
                       "regressions": []}
        clean_fingerprint = benchmark.digest(trial.planner_identity(observation))
        graph = SimpleNamespace(identity="a" * 64)
        hit = {"status": "hit", "reason": "tree_hit"}
        bypass = {"status": "bypassed", "reason": "no_cache"}
        binding = {"grant": object()}
        for number, phase in ((None, "clean"), (None, "cache_hit_in_bypass"),
                              (1, "warm"), (2, "no_cache"), (3, "rollback_full")):
            with self.subTest(phase=phase):
                reruns = [copy.deepcopy(observation) for _ in range(4)]
                if number is not None:
                    reruns[number]["regressions"].append("final_packet_changed")
                    self.assertEqual(benchmark.digest(trial.planner_identity(reruns[number])), clean_fingerprint)
                uncached = hit if phase == "cache_hit_in_bypass" else bypass
                index_results = [(graph, {"status": "stored", "reason": "cache_absent"}), (graph, hit), (graph, uncached)]
                observed = iter(reruns)

                def observe(*_args, on_final_wire=None, **_kwargs):
                    if on_final_wire is not None:
                        on_final_wire(wire, 0)
                    return chosen, next(observed)

                with (patch.object(trial, "CASES", [case]),
                      patch.object(trial, "_environment", return_value={}),
                      patch.object(trial, "_privacy_control", return_value={"passed": True}),
                      patch.object(trial, "_tuning_control", return_value={}) as tuning,
                      patch.object(trial, "_index_binding", return_value=binding),
                      patch.object(trial, "_index", side_effect=index_results) as index,
                      patch.object(trial, "_observe", side_effect=observe) as native_observe,
                      patch.object(benchmark, "benchmark", return_value={"ok": True, "stable": self.baseline})):
                    result = trial.run(selected=True)
                self.assertEqual(index.call_args_list[-1].kwargs, {"no_cache": True})
                self.assertEqual(tuning.call_args.args[-1], [index.call_args_list[1].args])
                current = result["native"][case.id]
                rollback = result["controls"]["rollback_full"]
                row = result["benchmark"]["cases"][0]
                self.assertEqual(result["finalized_wire_hex"], {case.id: wire.hex()})
                self.assertEqual(["on_final_wire" in call.kwargs for call in native_observe.call_args_list],
                                 [True, False, False, False])
                self.assertTrue(row["outcome"]["verified"])
                self.assertGreater(row["usage"]["simulated_calls"], 0)
                if number is not None:
                    self.assertIn(phase + "_final_packet_changed", current["regressions"])
                if phase == "cache_hit_in_bypass":
                    self.assertEqual(current["regressions"], ["cache_parity_changed"])
                if phase == "clean":
                    self.assertEqual(current["regressions"], [])
                self.assertEqual(current["cache_parity"], phase in {"clean", "rollback_full"})
                self.assertEqual(rollback["passed"], phase != "rollback_full")
                self.assertEqual(rollback["native_fingerprints"][case.id], clean_fingerprint)

    def test_narrowed_paths_are_checked_independently_of_the_scope_pin(self):
        from context_cli_fixture import make_fixture, signed, wire
        from test_context_selection import DISTRACTOR

        from code_sensei.core_snapshot import verify_snapshot
        from evaluation import context_trial as trial
        from evaluation.fixtures import git

        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            repo, _ = make_fixture(root)
            snapshot = json.loads((root / "snapshot.json").read_bytes())
            grant = json.loads((root / "grant.json").read_bytes())
            repository = grant["repositories"][0]["id"]
            path = snapshot["facts"][0]["path"]
            source = (repo / DISTRACTOR).read_bytes()
            blob = git(repo, "rev-parse", f"HEAD:{DISTRACTOR}").decode().strip()
            snapshot["facts"].append(signed({
                "repo": repository, "path": DISTRACTOR, "blob": blob,
                "start": 1, "end": 1, "kind": "hint", "subject": "example_hint", "target": "",
                "origin": "generated", "confidence": "advisory", "evidence_digest": hashlib.sha256(source).hexdigest(),
            }))
            snapshot["facts"].sort(key=lambda row: row["id"])
            snapshot.pop("digest")
            snapshot["digest"] = grant["snapshot_digest"] = hashlib.sha256(wire(snapshot)).hexdigest()
            raw = wire(snapshot)
            roots = {repository: repo}
            self.assertEqual(verify_snapshot(raw, grant=grant, roots=roots)["status"], "verified")
            with patch("code_sensei.core_snapshot.verify_snapshot", wraps=verify_snapshot) as verifier:
                controls = trial._snapshot_scope_controls(raw, grant, roots, repository, path)
            self.assertEqual(controls, {
                "scope_digest_mismatch": {"passed": True, "status": "denied"},
                "narrower_scope": {
                    "passed": True, "status": "denied", "remaining_paths": len(grant["paths"][repository]) - 1,
                },
            })
            mismatch, denied, accepted = verifier.call_args_list
            mismatched = json.loads(mismatch.args[0])
            mismatch_pin = mismatched.pop("digest")
            self.assertEqual(mismatch_pin, hashlib.sha256(wire(mismatched)).hexdigest())
            self.assertEqual(mismatch.kwargs["grant"], grant | {"snapshot_digest": mismatch_pin})
            self.assertNotEqual(mismatched["scope_digest"], grant["scope_digest"])
            self.assertEqual(mismatched | {"digest": snapshot["digest"], "scope_digest": snapshot["scope_digest"]},
                             snapshot)
            remaining = sorted(set(grant["paths"][repository]) - {path})
            for call, facts in ((denied, snapshot["facts"]),
                                (accepted, [fact for fact in snapshot["facts"] if fact["path"] != path])):
                narrowed = call.kwargs["grant"]
                checked = json.loads(call.args[0])
                self.assertEqual(narrowed["paths"][repository], remaining)
                self.assertEqual(narrowed["scope_digest"], trial.benchmark.digest(remaining))
                self.assertEqual(checked, snapshot | {
                    "scope_digest": narrowed["scope_digest"], "digest": narrowed["snapshot_digest"], "facts": facts,
                })

            def ignore_fact_paths(raw, *, grant, roots):
                return verify_snapshot(raw, grant=grant | {"paths": original_paths}, roots=roots)

            original_paths = grant["paths"]
            with patch("code_sensei.core_snapshot.verify_snapshot", side_effect=ignore_fact_paths):
                controls = trial._snapshot_scope_controls(raw, grant, roots, repository, path)
            self.assertTrue(controls["scope_digest_mismatch"]["passed"])
            self.assertFalse(controls["narrower_scope"]["passed"])
            single = grant | {"paths": {repository: [path]}}
            empty_control = trial._snapshot_scope_controls(raw, single, roots, repository, path)
            self.assertEqual(empty_control["narrower_scope"],
                             {"passed": False, "status": "denied", "remaining_paths": 0})

    def test_final_privacy_wire_keeps_marker_and_removes_canary(self):
        from code_sensei.staged_runner import _format_stage_prompt
        from evaluation import context_trial as trial

        marker = trial._PRIVACY_MARKER
        canary = trial._PRIVACY_CANARY
        with tempfile.TemporaryDirectory() as scratch:
            result = trial._privacy_control(Path(scratch).resolve(), selected=False)
        self.assertTrue(result["passed"])
        self.assertTrue(result["canary_removed"])
        self.assertTrue(result["marker_retained"])
        for bad, good, change in (
            ("canary_removed", "marker_retained", lambda wire: wire + canary),
            ("marker_retained", "canary_removed", lambda wire: wire.replace(marker, "x" * len(marker))),
        ):
            with self.subTest(field=bad), tempfile.TemporaryDirectory() as scratch:
                def faulty_renderer(stage, envelope, **kwargs):
                    wire = _format_stage_prompt(stage, envelope, **kwargs)
                    return change(wire) if envelope else wire

                with patch("code_sensei.staged_runner._format_stage_prompt", side_effect=faulty_renderer):
                    result = trial._privacy_control(Path(scratch).resolve(), selected=False)
                # The native envelope check rejects both mutations before any
                # final-wire observation. Neither property can be attested.
                self.assertEqual(result, {"passed": False, "marker_retained": False,
                                          "canary_removed": False, "count": 0})

            # Exercise each independent privacy check after a valid projection.
            with self.subTest(observer=bad), tempfile.TemporaryDirectory() as scratch:
                observe = trial._observe

                def mutate_observation(*args, on_final_wire, **kwargs):
                    def inspect(wire, count):
                        on_final_wire(change(wire.decode("utf-8")).encode("utf-8"), count)

                    return observe(*args, on_final_wire=inspect, **kwargs)

                with patch.object(trial, "_observe", side_effect=mutate_observation):
                    result = trial._privacy_control(Path(scratch).resolve(), selected=False)
                self.assertGreater(result["count"], 0)
                self.assertFalse(result["passed"])
                self.assertFalse(result[bad])
                self.assertTrue(result[good])

    def test_ready_selected_trial_requires_exactly_one_rank_call(self):
        from types import SimpleNamespace

        from test_context_selection import FixtureRanker

        from code_sensei.context_profiles import select_context
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES, build_history, git, pinned_files

        class CountingRanker(FixtureRanker):
            @property
            def calls(self):
                return len(self.seen)

        plans = []

        def capture_plan(*args, **kwargs):
            plan = select_context(*args, **kwargs)
            plans.append(plan)
            return plan

        def rank_twice(*args, **kwargs):
            select_context(*args, **kwargs)
            return select_context(*args, **kwargs)

        case = CASES[0]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            repo, commit = build_history(root, case.repository)
            tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
            files = pinned_files(repo, commit)
            prepared = trial._prepare(case, commit, root / "state")
            arguments = (case, commit, tree, files, prepared)
            options = {"selected": True, "graph": SimpleNamespace(identity="7" * 64)}
            with patch.object(trial, "_ranker", side_effect=lambda _graph: CountingRanker()):
                with patch("code_sensei.context_profiles.select_context", side_effect=capture_plan):
                    good_paths, good = trial._observe(*arguments, **options)
                with patch("code_sensei.context_profiles.select_context", return_value=plans[0]):
                    bypassed_paths, bypassed = trial._observe(*arguments, **options)
                with patch("code_sensei.context_profiles.select_context", side_effect=rank_twice):
                    repeated_paths, repeated = trial._observe(*arguments, **options)
        self.assertEqual((good["status"], good["rank_calls"], good["regressions"]), ("ready", 1, []))
        admitted = trial.benchmark.run_case(case, commit, files, trial._adapter(commit, good_paths, good))
        self.assertTrue(admitted["outcome"]["verified"])
        self.assertGreater(admitted["usage"]["simulated_calls"], 0)
        for paths, observation, calls in ((bypassed_paths, bypassed, 0), (repeated_paths, repeated, 2)):
            self.assertEqual(trial.planner_identity(observation), trial.planner_identity(good))
            self.assertEqual(observation["rank_calls"], calls)
            self.assertEqual(observation["regressions"], ["unexpected_ready_rank_calls"])
            held = trial.benchmark.run_case(case, commit, files, trial._adapter(commit, paths, observation))
            self.assertEqual(held["preflight"], "selector_hold")
            self.assertFalse(held["outcome"]["verified"])
            self.assertEqual(held["usage"]["simulated_calls"], 0)
            self.assertEqual(held["usage"]["simulated_spend_micro_usd"], 0)
            self.assertEqual(sum(map(sum, held["payload"]["simulated_stage_bytes"].values())), 0)

    def test_out_of_scope_trial_reports_regression_and_holds_without_rendering(self):
        from dataclasses import replace
        from types import SimpleNamespace

        from test_context_selection import FixtureRanker

        from code_sensei.context_preflight import preflight_context
        from evaluation import context_trial as trial
        from evaluation.fixtures import (
            CASES,
            FORBIDDEN,
            build_history,
            git,
            pinned_files,
        )

        class CountingRanker(FixtureRanker):
            @property
            def calls(self):
                return len(self.seen)

        def faulty_preflight(*args, **kwargs):
            preview = preflight_context(*args, **kwargs)
            self.assertEqual(preview.status, "ready")
            return replace(preview, selected=preview.selected + (FORBIDDEN,))

        case = CASES[0]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            repo, commit = build_history(root, case.repository)
            tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
            files = pinned_files(repo, commit)
            prepared = trial._prepare(case, commit, root / "state")
            with (patch.object(trial, "_ranker", return_value=CountingRanker()),
                  patch("code_sensei.context_preflight.preflight_context", side_effect=faulty_preflight),
                  patch("code_sensei.context_preflight.finalize_context") as finalize):
                chosen, observation = trial._observe(
                    case, commit, tree, files, prepared, selected=True,
                    graph=SimpleNamespace(identity="7" * 64),
                )
        finalize.assert_not_called()
        self.assertEqual(observation["regressions"], ["native_scope_escape"])
        self.assertIsNone(observation["wire_bytes"])
        adapter = trial._adapter(commit, chosen, observation)
        row = trial.benchmark.run_case(case, commit, files, adapter)
        self.assertEqual(row["preflight"], "selector_hold")
        self.assertEqual(row["usage"]["simulated_calls"], 0)
        self.assertEqual(row["usage"]["model_calls"], 0)
        with self.assertRaisesRegex(RuntimeError, "trial_benchmark_subject_mismatch"):
            trial.benchmark.run_case(case, "0" * 40, files, adapter)
        full = self._full()
        selected = self._matching_selected(full)
        selected["benchmark"]["cases"][0] = row
        selected["native"][case.id] = observation
        comparison = self.qualification._comparison(full, selected)
        self.assertIn({"case": case.id, "scope": "selected", "reason": "native_scope_escape"},
                      comparison["regressions"])
        self.assertEqual(comparison["cases"][0]["selected"]["fixture_sent_bytes"], 0)

    def test_missing_native_obligation_holds_even_if_fixture_oracle_would_accept(self):
        from dataclasses import replace
        from types import SimpleNamespace

        from test_context_selection import FixtureRanker

        from code_sensei.context_preflight import preflight_context
        from code_sensei.staged_runner import _format_stage_prompt
        from evaluation import context_trial as trial
        from evaluation.fixtures import (
            ALIAS,
            CALLER,
            CASES,
            PROTOCOL,
            build_history,
            git,
            pinned_files,
        )

        class CountingRanker(FixtureRanker):
            @property
            def calls(self):
                return len(self.seen)

        case = next(case for case in CASES if case.id == "H03-caption")
        incomplete_wire = b"synthetic incomplete packet"
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            repo, commit = build_history(root, case.repository)
            tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
            files = pinned_files(repo, commit)
            arguments = (case, commit, tree, files, trial._prepare(case, commit, root / "state"))
            for omitted in (ALIAS, CALLER):
                def omit(*args, omitted=omitted, **kwargs):
                    preview = preflight_context(*args, **kwargs)
                    self.assertEqual(preview.status, "ready")
                    self.assertIn(omitted, preview.selected)
                    return replace(
                        preview, selected=tuple(path for path in preview.selected if path != omitted),
                        sizing=replace(preview.sizing, input_bytes=len(incomplete_wire)),
                        wire_digest=hashlib.sha256(incomplete_wire).hexdigest(),
                    )

                with (self.subTest(omitted=omitted),
                      patch.object(trial, "_ranker", return_value=CountingRanker()),
                      patch("code_sensei.context_preflight.preflight_context", side_effect=omit),
                      patch("code_sensei.context_preflight.finalize_context",
                            return_value=SimpleNamespace(wire=incomplete_wire)) as finalize):
                    chosen, native = trial._observe(*arguments, selected=True, graph=SimpleNamespace(identity="7" * 64))
                    if omitted == ALIAS:
                        unchecked = trial.benchmark.Adapter(
                            "omit-caption-documentation", PROTOCOL,
                            lambda _, paths=chosen: trial.benchmark.Selection(paths),
                        )
                        self.assertTrue(trial.benchmark.run_case(case, commit, files, unchecked)["outcome"]["verified"])
                    self.assertEqual(native["regressions"], ["native_required_source_omitted"])
                    self.assertIsNone(native["wire_bytes"])
                    finalize.assert_not_called()
                    held = trial.benchmark.run_case(case, commit, files, trial._adapter(commit, chosen, native))
                    self.assertEqual(held["preflight"], "selector_hold")
                    self.assertEqual(held["usage"]["simulated_calls"], 0)

            def inspect_wire(wire, _redactions):
                envelope = json.loads(wire.rsplit(b"\n\nSTAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
                snippets = envelope["payload"]["source_snippets"]
                for path in (ALIAS, CALLER):
                    self.assertEqual("".join(row["content"] for row in snippets if row["path"] == path), files[path])

            def omit_from_renderer(stage, envelope, **kwargs):
                original = _format_stage_prompt(stage, envelope, **kwargs)
                if not envelope:
                    return original
                snippets = envelope["payload"]["source_snippets"]
                self.assertIn(ALIAS, {row["path"] for row in snippets})
                envelope["payload"]["source_snippets"] = [row for row in snippets if row["path"] != ALIAS]
                shortened = _format_stage_prompt(stage, envelope, **kwargs)
                # Keep the original byte count so the framing-size check alone cannot catch the omission.
                return " " * (len(original.encode()) - len(shortened.encode())) + shortened

            options = {"selected": True, "graph": SimpleNamespace(identity="7" * 64)}
            with patch.object(trial, "_ranker", side_effect=lambda _graph: CountingRanker()):
                _, admitted = trial._observe(*arguments, **options, on_final_wire=inspect_wire)
                self.assertEqual((admitted["status"], admitted["regressions"]), ("ready", []))
                self.assertIsNotNone(admitted["wire_bytes"])
                with patch("code_sensei.staged_runner._format_stage_prompt", side_effect=omit_from_renderer):
                    chosen, native = trial._observe(*arguments, **options,
                                                   on_final_wire=lambda *_: self.fail("omitted source reached replay"))
            self.assertEqual((native["status"], native["reasons"]), ("hold", ["projection"]))
            self.assertIsNone(native["wire_bytes"])
            held = trial.benchmark.run_case(case, commit, files, trial._adapter(commit, chosen, native))
            self.assertEqual((held["preflight"], held["usage"]["simulated_calls"]), ("selector_hold", 0))

    def test_failed_final_packet_reports_regression_without_simulated_effects(self):
        from dataclasses import replace
        from types import SimpleNamespace

        from test_context_selection import FixtureRanker

        from code_sensei.context_preflight import finalize_context, preflight_context
        from code_sensei.errors import CodeSenseiError
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES, build_history, git, pinned_files

        class CountingRanker(FixtureRanker):
            @property
            def calls(self):
                return len(self.seen)

        def changed(*args, **kwargs):
            packet = finalize_context(*args, **kwargs)
            return replace(packet, wire=b"X" + packet.wire[1:])

        def refused(*args, **kwargs):
            raise CodeSenseiError("context_projection_mismatch", "private-finalization-error")

        case = CASES[0]
        oversized_wire = b"X" * (case.wire_limit + 1)

        def oversized_preview(*args, **kwargs):
            result = preflight_context(*args, **kwargs)
            return replace(result, sizing=replace(result.sizing, input_bytes=len(oversized_wire)),
                           wire_digest=hashlib.sha256(oversized_wire).hexdigest())

        def oversized_final(*args, **kwargs):
            return SimpleNamespace(wire=oversized_wire)

        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            repo, commit = build_history(root, case.repository)
            tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
            files = pinned_files(repo, commit)
            args = (case, commit, tree, files, trial._prepare(case, commit, root / "state"))
            for preflight, finalizer, reason in (
                (preflight_context, changed, "final_packet_changed"),
                (preflight_context, refused, "final_packet_refused"),
                (oversized_preview, oversized_final, "final_packet_over_budget"),
            ):
                with (self.subTest(reason=reason),
                      patch.object(trial, "_ranker", return_value=CountingRanker()),
                      patch("code_sensei.context_preflight.preflight_context", side_effect=preflight),
                      patch("code_sensei.context_preflight.finalize_context", side_effect=finalizer)):
                    chosen, native = trial._observe(*args, selected=True, graph=SimpleNamespace(identity="7" * 64),
                                                    on_final_wire=lambda *_: self.fail("unchecked wire was observed"))
                    self.assertEqual(native["status"], "ready")
                    self.assertEqual(native["regressions"], [reason])
                    self.assertIsNone(native["wire_bytes"])
                    self.assertNotIn("private-finalization-error", json.dumps(native))
                    original = self._full()
                    selected = self._matching_selected(original)
                    selected["benchmark"]["cases"][0] = trial.benchmark.run_case(
                        case, commit, files, trial._adapter(commit, chosen, native),
                    )
                    selected["native"][case.id] = native
                    report = self.qualification._comparison(original, selected)
                    row = report["cases"][0]["selected"]
                    self.assertEqual((row["decision"], row["reason"]), ("hold", "selector_hold"))
                    self.assertEqual((row["simulated_calls"], row["simulated_spend_micro_usd"],
                                      row["fixture_sent_bytes"], row["model_calls"]), (0, 0, 0, 0))
                    self.assertIn({"case": case.id, "scope": "selected", "reason": reason}, report["regressions"])
                    self.assertEqual(selected["benchmark"]["cases"][0]["outcome"]["attempts"], [])

    def test_populated_prune_preview_must_preserve_tuning_and_held_out_hits(self):
        from evaluation import context_trial as trial

        binding = {"cache_parent": object()}
        tuning, held_out = object(), object()
        def run_control(removed):
            cached = {tuning, held_out}
            entries = len(cached)

            def inspect(repo, **_):
                if repo in cached:
                    return {"status": "hit", "reason": "tree_hit"}
                return {"status": "miss", "reason": "cache_absent"}

            def prune(*, apply, **_):
                nonlocal entries
                count = entries
                if apply:
                    entries = 0
                    cached.clear()
                else:
                    # Model damaged bindings that leave the reported entry count intact.
                    cached.difference_update(removed)
                return {"status": "pruned" if apply else "preview", "entries": count, "bytes": count * 256}

            return trial._prune_index(tuning, binding, [(held_out, binding)], inspect=inspect, prune=prune)

        for removed in (set(), {tuning}, {held_out}):
            with self.subTest(side_effect=bool(removed), tuning_removed=tuning in removed):
                self.assertEqual(run_control(removed)["passed"], not removed)

    def test_prune_control_requires_pinned_cache_absence_and_no_remaining_entries(self):
        from unittest.mock import Mock, call

        from evaluation import context_trial as trial

        binding = {"commit": "1" * 40, "tree": "2" * 40, "grant": object(), "cache_parent": object()}
        repo = object()
        held_out = [(object(), binding | {"commit": rev * 40}) for rev in ("3", "4")]
        hit = {"status": "hit", "reason": "tree_hit"}
        absent = {"status": "miss", "reason": "cache_absent"}
        busy = {"status": "miss", "reason": "cache_busy"}
        empty = {"status": "preview", "entries": 0, "bytes": 0}
        remaining = {"status": "preview", "entries": 1, "bytes": 256}
        busy_preview = {"status": "cache_busy", "entries": 0, "bytes": 0}
        for before, after, preview, first_held_out, passed in (
            (hit, absent, empty, absent, True), (hit, hit, empty, absent, False),
            (hit, busy, empty, absent, False), (absent, absent, empty, absent, False),
            (hit, absent, remaining, absent, False), (hit, absent, busy_preview, absent, False),
            (hit, absent, empty, hit, False), (hit, absent, empty, busy, False),
        ):
            with self.subTest(before=before, after=after, preview=preview, first_held_out=first_held_out):
                inspect = Mock(side_effect=[before, hit, hit, hit, after, first_held_out, absent])
                populated = {"status": "preview", "entries": 7, "bytes": 1024}
                prune = Mock(side_effect=[populated, populated | {"status": "pruned"}, preview])
                result = trial._prune_index(repo, binding, held_out, inspect=inspect, prune=prune)
                self.assertEqual(result["passed"], passed)
                self.assertEqual(result["removed_entries"], 7)
                caller_checks = [call(root, **cached) for root, cached in held_out]
                expected_calls = [call(repo, **binding)] * 2 + caller_checks + [call(repo, **binding)] + caller_checks
                self.assertEqual(inspect.call_args_list, expected_calls)
                self.assertEqual(result["held_out_checked"], 2)
                self.assertEqual(result["held_out_absent"], 2 if first_held_out == absent else 1)
                self.assertEqual(prune.call_args_list, [
                    call(cache_parent=binding["cache_parent"], apply=False, remove_all=True),
                    call(cache_parent=binding["cache_parent"], apply=True, remove_all=True),
                    call(cache_parent=binding["cache_parent"], apply=False, remove_all=True),
                ])

    def test_incompatible_native_ranker_maps_to_hold_with_zero_fallback(self):
        from code_sensei.errors import CodeSenseiError
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES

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

    def test_matches_source_pages_rejects_bool_and_float_counters(self):
        from evaluation import context_benchmark as benchmark
        from evaluation.context_trial import _OFFLINE_PLANNER_PREFIX
        from evaluation.fixtures import CASES

        row = next(row for row in self.baseline["cases"] if row["id"] == "H01-band")
        case = next(case for case in CASES if case.id == row["id"])
        wire = self._planner_wire(row)
        paths = row["selection"]["files"]
        self.assertTrue(self.qualification._matches_source_pages(wire, case, row["commit"], paths))

        envelope = json.loads(wire[len(_OFFLINE_PLANNER_PREFIX):-1].decode("utf-8"))

        def repack(mutated):
            coverage = mutated["payload"]["source_coverage"]
            coverage["digest"] = benchmark.digest({key: value for key, value in coverage.items() if key != "digest"})
            mutated["request_digest"] = benchmark.digest({k: v for k, v in mutated.items() if k != "request_digest"})
            return _OFFLINE_PLANNER_PREFIX + benchmark.wire(mutated) + b"\n"

        mutations = [
            ("coverage.files.float", lambda cov: cov.__setitem__("files", float(cov["files"]))),
            ("coverage.source_bytes.float", lambda cov: cov.__setitem__("source_bytes", float(cov["source_bytes"]))),
            ("entry.start.bool", lambda cov: cov["entries"][0].__setitem__("start", False)),
            ("entry.start.float", lambda cov: cov["entries"][0].__setitem__("start", 0.0)),
            ("entry.bytes.float", lambda cov: cov["entries"][0].__setitem__("bytes", float(cov["entries"][0]["bytes"]))),
            ("batch.start.bool", lambda cov: cov["batches"][0].__setitem__("start", False)),
            ("batch.start.float", lambda cov: cov["batches"][0].__setitem__("start", 0.0)),
            ("batch.bytes.float", lambda cov: cov["batches"][0].__setitem__("bytes", float(cov["batches"][0]["bytes"]))),
        ]
        for label, mutate in mutations:
            with self.subTest(mutation=label):
                candidate = copy.deepcopy(envelope)
                mutate(candidate["payload"]["source_coverage"])
                self.assertFalse(self.qualification._matches_source_pages(repack(candidate), case, row["commit"], paths))
