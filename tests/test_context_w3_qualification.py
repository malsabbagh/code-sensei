"""Unit and conformance tests for the opt-in W3 installed qualification runner (#195)."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path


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


class W3QualificationTest(unittest.TestCase):
    def test_trial_inputs_exist_and_include_w3_modules(self):
        from evaluation.w3_qualification import SOURCE, TRIAL_INPUTS

        self.assertIn("w3_trial.py", TRIAL_INPUTS)
        self.assertIn("w3_qualification.py", TRIAL_INPUTS)
        for name in TRIAL_INPUTS:
            self.assertTrue((SOURCE / name).is_file(), f"Missing trial input: {name}")

    def test_validate_paired_row_accepts_valid_rows(self):
        from evaluation.w3_qualification import SCENARIOS, _validate_paired_row

        for route in ("offline", "api"):
            for scenario in SCENARIOS:
                row = _sample_row(route=route, scenario=scenario)
                self.assertEqual(_validate_paired_row(row), [], f"{route}:{scenario}")

    def test_validate_paired_row_rejects_regressions_and_invariant_breaches(self):
        from evaluation.w3_qualification import _validate_paired_row

        # Regression in wire_bytes
        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["wire_bytes"] = row["standalone"]["wire_bytes"] + 1
        self.assertIn("regression_wire_bytes", _validate_paired_row(row))

        # Regression in total_cost_units
        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["usage_units"] = row["standalone"]["usage_units"] + 100
        self.assertIn("regression_total_cost_units", _validate_paired_row(row))

        # Blocked scenario with dispatch or charge
        row = _sample_row(route="api", scenario="amplified")
        row["integrated"]["dispatches"] = 1
        self.assertIn("integrated_blocked_effect", _validate_paired_row(row))

        # Findings drift between standalone and integrated
        row = _sample_row(route="offline", scenario="amplified")
        row["integrated"]["findings"] = ["1" * 64]
        self.assertIn("findings_changed", _validate_paired_row(row))

        # Non-zero replay effect delta
        row = _sample_row(route="api", scenario="feasible")
        row["replay"]["charges"] = 1
        self.assertIn("replay_effect_delta", _validate_paired_row(row))

        # Non-zero restart effect delta
        row = _sample_row(route="api", scenario="feasible")
        row["restart"]["writes"] = 1
        self.assertIn("restart_effect_delta", _validate_paired_row(row))

        # Failed check
        row = _sample_row(route="offline", scenario="feasible")
        row["checks"]["missing_receipt_hold"] = False
        self.assertIn("check_missing_receipt_hold_failed", _validate_paired_row(row))

        # Leak detected
        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["leaks"] = 1
        self.assertIn("integrated_unsafe_result", _validate_paired_row(row))

        # Input digest mismatch
        row = _sample_row(route="offline", scenario="feasible")
        row["integrated"]["input_digest"] = "0" * 64
        self.assertIn("integrated_input_digest_mismatch", _validate_paired_row(row))

    def test_emit_proof_merges_macos_and_linux_rows_and_cli_round_trips(self):
        from evaluation.w3_qualification import PROOF_SCHEMA, canonical, digest, emit_proof, main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            builds_path = root / "builds.json"
            proj_path = root / "projection.json"
            mac_rows_path = root / "rows-macos.json"
            lin_rows_path = root / "rows-linux.json"
            proof_path = root / "proof.json"

            builds = _sample_builds()
            projection = _sample_projection()
            mac_rows = [_sample_row(platform="macos", route="offline", scenario="amplified"),
                        _sample_row(platform="macos", route="api", scenario="feasible")]
            lin_rows = [_sample_row(platform="linux", route="offline", scenario="amplified"),
                        _sample_row(platform="linux", route="api", scenario="feasible")]

            builds_path.write_text(json.dumps(builds), encoding="utf-8")
            proj_path.write_text(json.dumps(projection), encoding="utf-8")
            mac_rows_path.write_text(json.dumps(mac_rows), encoding="utf-8")
            lin_rows_path.write_text(json.dumps(lin_rows), encoding="utf-8")

            proof = emit_proof(
                builds_path=builds_path,
                projection_path=proj_path,
                rows_files=[mac_rows_path, lin_rows_path],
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

            # CLI --emit-proof round trip
            cli_proof = root / "cli-proof.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main([
                    "--emit-proof",
                    "--builds", str(builds_path),
                    "--projection", str(proj_path),
                    "--rows-file", str(mac_rows_path),
                    "--rows-file", str(lin_rows_path),
                    "--out-proof", str(cli_proof),
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(cli_proof.read_bytes(), proof_path.read_bytes())

    def test_emit_proof_rejects_duplicates_foreign_product_and_unsupported_route(self):
        from evaluation.context_qualification import QualificationError
        from evaluation.w3_qualification import emit_proof

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            builds_path = root / "builds.json"
            proj_path = root / "projection.json"
            out_proof = root / "unused-proof.json"
            builds_path.write_text(json.dumps(_sample_builds()), encoding="utf-8")
            proj_path.write_text(json.dumps(_sample_projection()), encoding="utf-8")

            row = _sample_row(platform="macos", route="offline", scenario="amplified")
            dup_path = root / "dup.json"
            dup_path.write_text(json.dumps([row, copy.deepcopy(row)]), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path, rows_files=[dup_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "duplicate_row_cell")

            foreign = copy.deepcopy(row)
            foreign["product"] = "review-sensei"
            foreign_path = root / "foreign.json"
            foreign_path.write_text(json.dumps([foreign]), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path, rows_files=[foreign_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "foreign_product_row")

            bad_route = copy.deepcopy(row)
            bad_route["route"] = "native_cli"
            bad_route_path = root / "bad_route.json"
            bad_route_path.write_text(json.dumps([bad_route]), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path, rows_files=[bad_route_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "unsupported_route_row")


if __name__ == "__main__":
    unittest.main()
