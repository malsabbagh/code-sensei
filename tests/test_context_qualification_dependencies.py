"""Source regression for dependency parity between installed context trials."""

from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


def load_tests(_loader, tests, _pattern):
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


class ContextQualificationDependencyTests(unittest.TestCase):
    def test_trial_audit_rejects_direct_process_creation(self):
        from evaluation.context_trial import _audit

        _audit("subprocess.Popen", ("git", ["git", "--version"], None, None))
        with self.assertRaisesRegex(RuntimeError, "trial_foreign_process_refused"):
            _audit("subprocess.Popen", ("other", ["other", "--version"], None, None))
        for event in ("os.posix_spawn", "os.fork", "os.forkpty"):
            with self.subTest(event=event), self.assertRaisesRegex(RuntimeError, "trial_external_effect_refused"):
                _audit(event, ())

    def test_empty_core_path_cannot_silently_select_standalone(self):
        from evaluation import context_qualification as qualification

        with TemporaryDirectory() as wheelhouse:
            code = Path(wheelhouse) / "code_sensei-fixture.whl"
            code.write_bytes(b"fixture")
            with (patch.object(qualification, "_trial", side_effect=AssertionError("invalid pin reached trial")) as trial,
                  self.assertRaisesRegex(qualification.QualificationError, "invalid_wheel_name")):
                qualification.qualify(
                    wheelhouse=wheelhouse, code_wheel=code,
                    code_sha256=sha256(code.read_bytes()).hexdigest(),
                    core_wheel="", core_sha256="b" * 64,
                )
            trial.assert_not_called()

    def test_dependency_drift_prevents_a_clean_comparison(self):
        from evaluation import context_benchmark as benchmark
        from evaluation import context_qualification as qualification
        from evaluation.context_trial import planner_identity

        stable = benchmark.benchmark()["stable"]
        holds = {"H08-peer": ["missing"], "H09-capacity": ["capacity"]}
        wire = b"synthetic finalized wire"
        proof = {"wire_bytes": len(wire), "wire_sha256": sha256(wire).hexdigest()}
        full = {
            "mode": "full",
            "benchmark": stable,
            "controls": {control: {"passed": True} for control in qualification._REQUIRED_CONTROLS["full"]},
            "native": {
                case: {
                    "regressions": [], "status": "hold" if case in holds else "ready", "reasons": holds.get(case, []),
                    **(proof if case not in holds else {}),
                    "selected_sha256": benchmark.digest(paths),
                    **({"failure_bytes": [65, 64]} if case == "H09-capacity" else {}),
                }
                for case, paths in ((row["id"], row["selection"]["files"]) for row in stable["cases"])
            },
            "environment": {"dependencies": {"jsonschema": "4.26.0"}, "sensei_core": None},
        }
        selected = deepcopy(full)
        selected["mode"] = "selected"
        selected["benchmark"]["mode"] = "selected"
        selected["environment"]["sensei_core"] = "0.1.0"
        selected["controls"] = {control: {"passed": True} for control in qualification._REQUIRED_CONTROLS["selected"]}
        selected["controls"]["rollback_full"] = {
            "passed": True,
            "stable_sha256": benchmark.digest(stable),
            "native_fingerprints": {case: benchmark.digest(planner_identity(native))
                                    for case, native in full["native"].items()},
        }
        for version, status, code, regressions in (
            ("4.26.0", "compared", 0, []),
            ("4.27.0", "regression", 1, [{"scope": "selection", "reason": "dependency_versions_changed"}]),
        ):
            with self.subTest(version=version), TemporaryDirectory() as wheelhouse:
                selected["environment"]["dependencies"]["jsonschema"] = version
                output = StringIO()
                with (patch.object(qualification, "_stage_wheel"),
                      patch.object(qualification, "_trial", side_effect=[full, selected]),
                      redirect_stdout(output)):
                    observed = qualification.main([
                        "--wheelhouse", wheelhouse,
                        "--code-wheel", "code.whl", "--code-sha256", "a" * 64,
                        "--core-wheel", "core.whl", "--core-sha256", "b" * 64,
                    ])
                report = json.loads(output.getvalue())
                self.assertEqual(report["comparison_status"], status)
                self.assertEqual(observed, code)
                self.assertTrue(report["comparison"]["baseline_verified"])
                self.assertEqual(report["comparison"]["regressions"], regressions)
                self.assertEqual(report["decision"], "hold")
