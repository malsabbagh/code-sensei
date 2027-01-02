"""Unit and conformance tests for the opt-in W3 installed qualification runner (#195)."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


def load_tests(_loader, tests, _pattern):
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


def _sample_inputs() -> dict:
    return {
        "repositories": [
            {"id": "client", "commit": "1" * 40, "tree": "2" * 40},
            {"id": "gateway", "commit": "3" * 40, "tree": "4" * 40},
            {"id": "service", "commit": "5" * 40, "tree": "6" * 40},
        ],
        "policy": "a" * 64,
        "scope": "b" * 64,
        "task": "c" * 64,
        "candidate": "d" * 64,
        "oracle": "e" * 64,
        "budget": "f" * 64,
        "toolchain": "0" * 64,
    }


def _sample_row(*, platform: str = "macos", route: str = "offline", scenario: str = "amplified") -> dict:
    from evaluation.w3_qualification import (
        CHECKS,
        EFFECTS,
        EXPECTED_ATTEMPTS,
        EXPECTED_DECISIONS,
        EXPECTED_INITIAL_ATTEMPTS,
        digest,
    )

    inputs = _sample_inputs()
    in_digest = digest(inputs)
    decision = EXPECTED_DECISIONS[scenario]
    is_feasible = scenario == "feasible"
    base_mode = {
        "input_digest": in_digest,
        "decision": decision,
        "attempts": EXPECTED_ATTEMPTS.get(scenario),
        "initial_attempts": EXPECTED_INITIAL_ATTEMPTS.get(scenario),
        "findings": ["9" * 64] if scenario == "amplified" else [],
        "tests": ["8" * 64] if is_feasible else [],
        "required": 3,
        "covered": 3,
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": 0,
        "dispatches": 5 if (is_feasible and route == "api") else 0,
        "charges": 5 if (is_feasible and route == "api") else 0,
        "repair_count": 1 if is_feasible else 0,
        "first_attempt_success": None,
        "parse_count": 7,
        "work_units": 12,
        "wire_bytes": 7800,
        "source_bytes": 4900,
        "usage_units": 8500 if (is_feasible and route == "api") else 0,
        "index_units": 7,
        "wall_ms": None,
        "peak_bytes": None,
        "disk_bytes": None,
        "receipt": "7" * 64,
        "operation": "6" * 64,
    }
    integrated = {
        **base_mode,
        "parse_count": 0,
        "work_units": 3,
        "wire_bytes": 4300,
        "source_bytes": 1971,
        "usage_units": 7100 if (is_feasible and route == "api") else 0,
        "index_units": 0,
        "receipt": "5" * 64,
    }
    return {
        "product": "code-sensei",
        "platform": platform,
        "python": "3.14",
        "route": route,
        "scenario": scenario,
        "evidence": "installed_offline",
        "inputs": inputs,
        "standalone": base_mode,
        "integrated": integrated,
        "checks": {key: True for key in CHECKS},
        "replay": {key: 0 for key in EFFECTS},
        "restart": {key: 0 for key in EFFECTS},
    }


def _full_platform_rows(platform: str) -> list[dict]:
    from evaluation.w3_qualification import SCENARIOS, SUPPORTED_ROUTES

    return [
        _sample_row(platform=platform, route=route, scenario=scenario)
        for route in SUPPORTED_ROUTES
        for scenario in SCENARIOS
    ]


def _sample_builds() -> dict:
    return {
        "sensei-core": {"version": "0.1.0", "revision": "1" * 40, "sha256": "a" * 64},
        "code-sensei": {"version": "0.1.0a1", "revision": "2" * 40, "sha256": "b" * 64},
        "review-sensei": {"version": "0.1.0", "revision": "3" * 40, "sha256": "c" * 64},
        "qa-sensei": {"version": "0.1.0", "revision": "4" * 40, "sha256": "d" * 64},
        "manager-sensei": {"version": "0.1.0", "revision": "5" * 40, "sha256": "e" * 64},
    }


def _sample_projection() -> dict:
    return {
        "snapshot_digest": "f" * 64,
        "extractions": 1,
        "readers": {
            "code-sensei": "verified",
            "review-sensei": "verified",
            "qa-sensei": "verified",
            "manager-sensei": "verified",
        },
        "evidence": "installed_offline",
    }


_UNSET = object()


def _sample_report(platform: str, rows: list[dict], builds: dict, *, status: str = "passed",
                   scope: str = "complete", manifest_sha: str = "7" * 64,
                   verified_snapshot_digests: list[str] | None = None,
                   projection_binding: object = _UNSET) -> dict:
    from evaluation.w3_qualification import SCENARIOS, SUPPORTED_ROUTES, digest

    sample_proj = _sample_projection()
    if projection_binding is _UNSET:
        projection_binding = {"digest": digest(sample_proj), "snapshot_digest": sample_proj["snapshot_digest"]}
    return {
        "schema": "sensei.code.w3-qualification-report/1",
        "product": "code-sensei",
        "qualification": 195,
        "qualification_scope": scope,
        "evidence": "installed_offline",
        "status": status,
        "dispatch_authority": False,
        "scenario_manifest_sha256": manifest_sha,
        "verified_snapshot_digests": (
            list(verified_snapshot_digests)
            if verified_snapshot_digests is not None
            else [sample_proj["snapshot_digest"]]
        ),
        "projection": projection_binding,
        "builds": {
            "code-sensei": builds["code-sensei"],
            "sensei-core": builds["sensei-core"],
        },
        "platform": platform,
        "python": "3.14",
        "routes_verified": list(SUPPORTED_ROUTES),
        "unsupported_routes": ["native_cli"],
        "scenarios_verified": list(SCENARIOS),
        "row_count": len(rows),
        "row_digests": sorted(digest(r) for r in rows),
        "install_checks": {
            "outside_checkout": True,
            "standalone_without_core": True,
            "explicit_opt_in": True,
        },
        "validation_errors": {} if status == "passed" else {"offline:feasible": ["synthetic_failure"]},
    }


class W3QualificationTest(unittest.TestCase):
    def test_trial_inputs_exist_and_include_w3_modules(self):
        from evaluation.w3_qualification import SOURCE, TRIAL_INPUTS

        self.assertIn("w3_trial.py", TRIAL_INPUTS)
        self.assertIn("w3_qualification.py", TRIAL_INPUTS)
        for name in TRIAL_INPUTS:
            self.assertTrue((SOURCE / name).is_file(), f"Missing trial input: {name}")

    def test_qualify_w3_rejects_empty_and_duplicate_routes_or_scenarios(self):
        from evaluation.context_qualification import QualificationError
        from evaluation.w3_qualification import qualify_w3

        base_kwargs = {
            "code_wheel": "/nonexistent/code.whl",
            "code_sha256": "a" * 64,
            "core_wheel": "/nonexistent/core.whl",
            "core_sha256": "b" * 64,
            "wheelhouse": "/nonexistent/wheels",
            "scenario_manifest": "/nonexistent/manifest.json",
        }
        for label, extra, expected in (
            ("empty_routes", {"routes": ()}, "empty_routes_requested"),
            ("dup_routes", {"routes": ("offline", "offline")}, "duplicate_routes_requested"),
            ("empty_scenarios", {"scenarios": ()}, "empty_scenarios_requested"),
            ("dup_scenarios", {"scenarios": ("amplified", "amplified")}, "duplicate_scenarios_requested"),
        ):
            with self.subTest(label=label):
                with self.assertRaises(QualificationError) as ctx:
                    qualify_w3(**base_kwargs, **extra)
                self.assertEqual(str(ctx.exception), expected)

    def test_main_does_not_write_rows_when_qualification_fails(self):
        from evaluation.w3_qualification import main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_rows = root / "rows.json"
            out_report = root / "report.json"
            out_rows.write_text("stale", encoding="utf-8")
            failed_report = {"status": "failed", "validation_errors": {"offline:feasible": ["x"]}}
            with mock.patch("evaluation.w3_qualification.qualify_w3", return_value=([_sample_row()], failed_report)):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main([
                        "--code-wheel", "code.whl", "--code-sha256", "a" * 64,
                        "--core-wheel", "core.whl", "--core-sha256", "b" * 64,
                        "--wheelhouse", "wh", "--scenario-manifest", "m.json",
                        "--out-rows", str(out_rows), "--out-report", str(out_report),
                    ])
            self.assertEqual(rc, 1)
            self.assertFalse(out_rows.exists(), "Failed qualification must never leave rows file behind")
            self.assertTrue(out_report.is_file())

    def test_validate_paired_row_accepts_valid_rows(self):
        from evaluation.w3_qualification import SCENARIOS, _validate_paired_row

        for route in ("offline", "api"):
            for scenario in SCENARIOS:
                row = _sample_row(route=route, scenario=scenario)
                self.assertEqual(_validate_paired_row(row), [], f"{route}:{scenario}")

    def test_validate_paired_row_rejects_regressions_and_invariant_breaches(self):
        from evaluation.w3_qualification import _validate_paired_row

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["wire_bytes"] = row["standalone"]["wire_bytes"] + 1
        self.assertIn("regression_wire_bytes", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["usage_units"] = row["standalone"]["usage_units"] + 100
        self.assertIn("regression_total_cost_units", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="amplified")
        row["integrated"]["dispatches"] = 1
        self.assertIn("integrated_blocked_effect", _validate_paired_row(row))

        row = _sample_row(route="offline", scenario="amplified")
        row["integrated"]["findings"] = ["1" * 64]
        self.assertIn("findings_changed", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["replay"]["charges"] = 1
        self.assertIn("replay_effect_delta", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["restart"]["writes"] = 1
        self.assertIn("restart_effect_delta", _validate_paired_row(row))

        row = _sample_row(route="offline", scenario="feasible")
        row["checks"]["missing_receipt_hold"] = False
        self.assertIn("check_missing_receipt_hold_failed", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["leaks"] = 1
        self.assertIn("integrated_unsafe_result", _validate_paired_row(row))

        row = _sample_row(route="offline", scenario="feasible")
        row["integrated"]["input_digest"] = "0" * 64
        self.assertIn("integrated_input_digest_mismatch", _validate_paired_row(row))

    def test_emit_proof_merges_macos_and_linux_verified_runs_and_cli_round_trips(self):
        from evaluation.w3_qualification import PROOF_SCHEMA, canonical, digest, emit_proof, main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            builds_path = root / "builds.json"
            proj_path = root / "projection.json"
            mac_rows_path = root / "rows-macos.json"
            mac_rep_path = root / "report-macos.json"
            lin_rows_path = root / "rows-linux.json"
            lin_rep_path = root / "report-linux.json"
            proof_path = root / "proof.json"

            builds = _sample_builds()
            projection = _sample_projection()
            mac_rows = _full_platform_rows("macos")
            lin_rows = _full_platform_rows("linux")
            mac_rep = _sample_report("macos", mac_rows, builds)
            lin_rep = _sample_report("linux", lin_rows, builds)

            builds_path.write_text(json.dumps(builds), encoding="utf-8")
            proj_path.write_text(json.dumps(projection), encoding="utf-8")
            mac_rows_path.write_text(json.dumps(mac_rows), encoding="utf-8")
            mac_rep_path.write_text(json.dumps(mac_rep), encoding="utf-8")
            lin_rows_path.write_text(json.dumps(lin_rows), encoding="utf-8")
            lin_rep_path.write_text(json.dumps(lin_rep), encoding="utf-8")

            proof = emit_proof(
                builds_path=builds_path,
                projection_path=proj_path,
                rows_files=[mac_rows_path, lin_rows_path],
                report_files=[mac_rep_path, lin_rep_path],
                out_proof=proof_path,
            )
            self.assertEqual(proof["schema"], PROOF_SCHEMA)
            self.assertEqual(proof["product"], "code-sensei")
            self.assertEqual(proof["qualification"], 195)
            self.assertEqual(proof["evidence"], "installed_offline")
            self.assertEqual(proof["unsupported_routes"], ["native_cli"])
            self.assertEqual(proof["build"], digest(builds["code-sensei"]))
            self.assertEqual(proof["core_build"], digest(builds["sensei-core"]))
            self.assertEqual(proof["projection"], digest(projection))
            self.assertEqual(proof["checks"], {
                "outside_checkout": True,
                "standalone_without_core": True,
                "explicit_opt_in": True,
            })
            expected_digests = sorted(digest(r) for r in mac_rows + lin_rows)
            self.assertEqual(proof["rows"], expected_digests)
            self.assertEqual(proof_path.read_bytes(), canonical(proof) + b"\n")
            self.assertEqual(
                hashlib.sha256(proof_path.read_bytes()).hexdigest(),
                hashlib.sha256(canonical(proof) + b"\n").hexdigest(),
            )

            cli_proof = root / "cli-proof.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main([
                    "--emit-proof",
                    "--builds", str(builds_path),
                    "--projection", str(proj_path),
                    "--rows-file", str(mac_rows_path),
                    "--report-file", str(mac_rep_path),
                    "--rows-file", str(lin_rows_path),
                    "--report-file", str(lin_rep_path),
                    "--out-proof", str(cli_proof),
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(cli_proof.read_bytes(), proof_path.read_bytes())

    def test_emit_proof_rejects_failed_subset_tampered_and_mismatched_inputs(self):
        from evaluation.context_qualification import QualificationError
        from evaluation.w3_qualification import emit_proof

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            builds = _sample_builds()
            projection = _sample_projection()
            builds_path = root / "builds.json"
            proj_path = root / "projection.json"
            out_proof = root / "unused-proof.json"
            builds_path.write_text(json.dumps(builds), encoding="utf-8")
            proj_path.write_text(json.dumps(projection), encoding="utf-8")

            rows = _full_platform_rows("macos")
            rows_path = root / "rows.json"
            rows_path.write_text(json.dumps(rows), encoding="utf-8")

            # 1) Failed report refused
            failed_rep = root / "failed-rep.json"
            failed_rep.write_text(json.dumps(_sample_report("macos", rows, builds, status="failed")), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[rows_path], report_files=[failed_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "unpassed_qualification_report")

            # 2) Subset report refused
            subset_rep = root / "subset-rep.json"
            subset_rep.write_text(json.dumps(_sample_report("macos", rows, builds, scope="subset")), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[rows_path], report_files=[subset_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "subset_qualification_report")

            # 3) Build pin mismatch between report and builds.json refused
            wrong_builds = copy.deepcopy(builds)
            wrong_builds["code-sensei"]["sha256"] = "9" * 64
            wrong_rep = root / "wrong-build-rep.json"
            wrong_rep.write_text(json.dumps(_sample_report("macos", rows, wrong_builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[rows_path], report_files=[wrong_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_build_pin_mismatch")

            # 4) Failed install_check in report refused
            bad_check_rep_doc = _sample_report("macos", rows, builds)
            bad_check_rep_doc["install_checks"]["standalone_without_core"] = False
            bad_check_rep = root / "bad-check-rep.json"
            bad_check_rep.write_text(json.dumps(bad_check_rep_doc), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[rows_path], report_files=[bad_check_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_install_checks_failed")

            # 5) Row regression inside rows_file refused even if report digest matched
            regressed_rows = copy.deepcopy(rows)
            regressed_rows[0]["integrated"]["wire_bytes"] = regressed_rows[0]["standalone"]["wire_bytes"] + 1
            reg_rows_path = root / "reg-rows.json"
            reg_rep_path = root / "reg-rep.json"
            reg_rows_path.write_text(json.dumps(regressed_rows), encoding="utf-8")
            reg_rep_path.write_text(json.dumps(_sample_report("macos", regressed_rows, builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[reg_rows_path], report_files=[reg_rep_path], out_proof=out_proof)
            self.assertTrue(str(ctx.exception).startswith("invalid_proof_row:regression_wire_bytes"))

            # 6) Tampered rows file not matching report row_digests refused
            good_rep = root / "good-rep.json"
            good_rep.write_text(json.dumps(_sample_report("macos", rows, builds)), encoding="utf-8")
            short_rows_path = root / "short-rows.json"
            short_rows_path.write_text(json.dumps(rows[:-1]), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[short_rows_path], report_files=[good_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_row_count_mismatch")

            # 6b) RS-5D4792: dropping an entire route ('api') and recomputing digests/count refused
            offline_only_rows = [r for r in rows if r["route"] == "offline"]
            off_rows_path = root / "offline-only-rows.json"
            off_rows_path.write_text(json.dumps(offline_only_rows), encoding="utf-8")
            off_rep_doc = _sample_report("macos", offline_only_rows, builds)
            off_rep_path = root / "offline-only-rep.json"
            off_rep_path.write_text(json.dumps(off_rep_doc), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[off_rows_path], report_files=[off_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_row_count_mismatch")

            off_rep_doc2 = copy.deepcopy(off_rep_doc)
            off_rep_doc2["routes_verified"] = ["offline"]
            off_rep_path2 = root / "offline-only-rep2.json"
            off_rep_path2.write_text(json.dumps(off_rep_doc2), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[off_rows_path], report_files=[off_rep_path2], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "incomplete_route_coverage")

            # 6c) RS-B5A213: swapped unrelated projection refused
            swapped_proj = copy.deepcopy(projection)
            swapped_proj["snapshot_digest"] = "1" * 64
            swapped_proj_path = root / "swapped-projection.json"
            swapped_proj_path.write_text(json.dumps(swapped_proj), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=swapped_proj_path,
                           rows_files=[rows_path], report_files=[good_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_projection_binding_mismatch")

            # Also reject mismatched report["projection"] binding when snapshot_digest matches
            mismatch_proj_rep = root / "mismatch-proj-rep.json"
            mismatch_proj_rep.write_text(json.dumps(_sample_report(
                "macos", rows, builds,
                projection_binding={"digest": "0" * 64, "snapshot_digest": projection["snapshot_digest"]},
            )), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[rows_path], report_files=[mismatch_proj_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_projection_binding_mismatch")

            # RS-3EF94E: reject export when NO report carries a full verified projection binding
            unbound_proj_rep = root / "unbound-proj-rep.json"
            unbound_proj_rep.write_text(json.dumps(_sample_report(
                "macos", rows, builds, projection_binding=None,
            )), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[rows_path], report_files=[unbound_proj_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "missing_full_projection_binding")

            # 7) Duplicate cell across files refused
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[rows_path, rows_path], report_files=[good_rep, good_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "duplicate_row_cell")

            # 8) Foreign product and unsupported route refused
            foreign = copy.deepcopy(rows)
            foreign[0]["product"] = "review-sensei"
            f_rows = root / "foreign.json"
            f_rep = root / "foreign-rep.json"
            f_rows.write_text(json.dumps(foreign), encoding="utf-8")
            f_rep.write_text(json.dumps(_sample_report("macos", foreign, builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[f_rows], report_files=[f_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "foreign_product_row")

            bad_route = copy.deepcopy(rows)
            bad_route[0]["route"] = "native_cli"
            br_rows = root / "bad-route.json"
            br_rep = root / "bad-route-rep.json"
            br_rows.write_text(json.dumps(bad_route), encoding="utf-8")
            br_rep.write_text(json.dumps(_sample_report("macos", bad_route, builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[br_rows], report_files=[br_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "unsupported_route_row")

    def test_validate_scenario_manifest_rejects_mismatched_inputs_pins_and_variants(self):
        """RS-33C260: scenario manifest entries must match entry['inputs'] before attribution."""
        from evaluation.context_qualification import QualificationError
        from evaluation.w3_qualification import _validate_scenario_manifest, digest

        inputs = _sample_inputs()
        policy_sha = "9" * 64
        base_entry = {
            "scenario": "amplified",
            "inputs": inputs,
            "input_digest": digest(inputs),
            "baseline_pins": copy.deepcopy(inputs["repositories"]),
            "paths": {"client": ["retry_client.py"], "gateway": ["retry_gateway.py"], "service": ["retry_service.py"]},
            "baseline_rel_dirs": {"client": "client", "gateway": "gateway", "service": "service"},
            "rule": {"document": {"path": "docs/retry_policy.md", "sha256": policy_sha}},
            "negative_variant": None,
        }
        good_manifest = {
            "schema": "sensei.shared-scenario/1",
            "policy_sha256": policy_sha,
            "scenarios": {"amplified": base_entry},
        }
        _validate_scenario_manifest(good_manifest, ("amplified",))

        # 1) Mismatched input_digest
        bad1 = copy.deepcopy(good_manifest)
        bad1["scenarios"]["amplified"]["input_digest"] = "0" * 64
        with self.assertRaises(QualificationError) as ctx:
            _validate_scenario_manifest(bad1, ("amplified",))
        self.assertEqual(str(ctx.exception), "scenario_input_digest_mismatch")

        # 2) baseline_pins disagrees with inputs['repositories']
        bad2 = copy.deepcopy(good_manifest)
        bad2["scenarios"]["amplified"]["baseline_pins"][0]["commit"] = "f" * 40
        with self.assertRaises(QualificationError) as ctx:
            _validate_scenario_manifest(bad2, ("amplified",))
        self.assertEqual(str(ctx.exception), "scenario_pins_inputs_mismatch")

        # 3) rule policy sha disagrees with manifest policy_sha256
        bad3 = copy.deepcopy(good_manifest)
        bad3["scenarios"]["amplified"]["rule"]["document"]["sha256"] = "1" * 64
        with self.assertRaises(QualificationError) as ctx:
            _validate_scenario_manifest(bad3, ("amplified",))
        self.assertEqual(str(ctx.exception), "scenario_rule_policy_mismatch")

        # 4) Unexpected negative_variant on positive scenario
        bad4 = copy.deepcopy(good_manifest)
        bad4["scenarios"]["amplified"]["negative_variant"] = {"kind": "stale_peer"}
        with self.assertRaises(QualificationError) as ctx:
            _validate_scenario_manifest(bad4, ("amplified",))
        self.assertEqual(str(ctx.exception), "scenario_negative_variant_mismatch")

    def test_trial_helpers_fail_closed_on_loopback_bind_dirty_tree_and_measure_envelope_bytes(self):
        from evaluation import w3_trial

        # 1) RS-F2743F: loopback bind failure must fail closed rather than falling back.
        with mock.patch.object(w3_trial, "ThreadingHTTPServer", side_effect=OSError("bind blocked")):
            with self.assertRaises(RuntimeError) as ctx:
                with w3_trial._LocalApiSink():
                    pass
            self.assertEqual(str(ctx.exception), "api_loopback_bind_failed")

        # 2) RS-93E05E: source_bytes measured directly from dispatched stage envelopes.
        planner_env = {
            "stage": "ImplementationPlanner",
            "payload": {"source_snippets": [{"path": "a.py", "content": "abc"}, {"path": "b.py", "content": "defg"}]},
        }
        coder_env = {
            "stage": "Coder",
            "payload": {"read_context": [{"path": "a.py", "content": "12345"}]},
        }
        self.assertEqual(w3_trial._envelope_source_bytes(planner_env), 7)
        self.assertEqual(w3_trial._envelope_source_bytes(coder_env), 5)

        # 3) RS-D3D815: dirty tracked file or untracked extra file fails _verify_clean_worktree.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            env = w3_trial._git_env()
            subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True, env=env)
            (repo / "mod.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, env=env)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True, env=env)
            head = w3_trial._git(repo, "rev-parse", "HEAD")
            self.assertTrue(w3_trial._verify_clean_worktree(repo, head))
            (repo / "extra.py").write_text("y = 2\n", encoding="utf-8")
            self.assertFalse(w3_trial._verify_clean_worktree(repo, head))
            (repo / "extra.py").unlink()
            (repo / "mod.py").write_text("x = 999\n", encoding="utf-8")
            self.assertFalse(w3_trial._verify_clean_worktree(repo, head))

        # 4) RS-86DC87: _CHECK_WRAPPER installs offline socket-blocking audit hook in child Python subprocess.
        import sys as _sys
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            (troot / "checks").mkdir()
            (troot / "checks" / "check_retry.py").write_text(
                "import socket\nsocket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [_sys.executable, "-I", "-B", "-c", w3_trial._CHECK_WRAPPER, str(troot), str(troot)],
                cwd=troot, capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("check_offline_socket_refused", proc.stderr)

        # 5) RS-98C447: _sanitize_copied_git_dir strips .git/hooks and untrusted .git/config directives.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "untrusted"
            (repo / ".git" / "hooks").mkdir(parents=True)
            (repo / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\necho evil\n", encoding="utf-8")
            (repo / ".git" / "config").write_text("[core]\n\tfsmonitor = /bin/evil\n", encoding="utf-8")
            w3_trial._sanitize_copied_git_dir(repo)
            self.assertFalse((repo / ".git" / "hooks").exists())
            cfg = (repo / ".git" / "config").read_text(encoding="ascii")
            self.assertNotIn("/bin/evil", cfg)
            self.assertIn("fsmonitor = false", cfg)

    def test_unverified_pins_fail_closed_before_unredacted_and_forged_branches(self):
        """RS-CA0C92: unverified pins must produce incomplete with measured covered count, never hardcoded 3."""
        from evaluation import w3_trial

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Create one minimal valid service repo; omit gateway/client so pins_ok is False with covered=1.
            svc = root / "scenarios" / "unredacted_transfer" / "svc"
            svc.mkdir(parents=True)
            env = w3_trial._git_env()
            subprocess.run(["git", "-C", str(svc), "init", "-q", "-b", "main"], check=True, env=env)
            for rel, body in (
                ("retry_service.py", "def service_invoke():\n    return 1\n"),
                ("checks/check_retry.py", "assert True\n"),
                ("docs/runbook.md", "# runbook\n"),
                ("service_helpers.py", "X = 1\n"),
            ):
                p = svc / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")
            subprocess.run(["git", "-C", str(svc), "add", "."], check=True, env=env)
            subprocess.run(["git", "-C", str(svc), "commit", "-qm", "init"], check=True, env=env)
            svc_commit = w3_trial._git(svc, "rev-parse", "HEAD")
            svc_tree = w3_trial._git(svc, "rev-parse", "HEAD^{tree}")

            # Copy same fixture for forged_approval
            svc_forged = root / "scenarios" / "forged_approval" / "svc"
            import shutil as _shutil
            _shutil.copytree(svc, svc_forged)

            for scen_name, neg in (
                ("unredacted_transfer", {"kind": "unredacted_transfer", "canary": "a@example.invalid", "opaque_canary": "tok"}),
                ("forged_approval", {"kind": "forged_approval", "claim": {"approved": True, "origin": "generated"}}),
            ):
                entry = {
                    "scenario": scen_name,
                    "input_digest": "a" * 64,
                    "baseline_rel_dirs": {"service": "svc"},
                    "baseline_pins": [
                        {"id": "service", "commit": svc_commit, "tree": svc_tree},
                        {"id": "gateway", "commit": "1" * 40, "tree": "2" * 40},
                        {"id": "client", "commit": "3" * 40, "tree": "4" * 40},
                    ],
                    "paths": {"service": ["retry_service.py", "checks/check_retry.py", "docs/runbook.md", "service_helpers.py"]},
                    "rule": {"document": {"path": "docs/retry_policy.md", "sha256": "0" * 64}},
                    "negative_variant": neg,
                }
                res = w3_trial._run_scenario(
                    root, entry, route="offline", selected=False,
                    scratch=root / f"scratch-{scen_name}",
                    privacy_result={"passed": True, "channels_blocked": 1, "leaks": 0},
                )
                self.assertEqual(res["observation"]["decision"], "incomplete", scen_name)
                self.assertEqual(res["observation"]["covered"], 1, scen_name)
                self.assertEqual(res["replay"], {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})
                self.assertEqual(res["restart"], {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})


if __name__ == "__main__":
    unittest.main()
