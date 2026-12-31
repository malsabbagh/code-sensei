"""Source regressions for installed context trial boundaries."""

from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load_tests(_loader, tests, _pattern):
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


class ContextTrialControlTests(unittest.TestCase):
    def test_shared_planner_projection_cannot_drop_required_caption_source(self):
        from test_context_selection import FixtureRanker

        from code_sensei.staged_workflow import build_planner_input
        from evaluation import context_trial as trial
        from evaluation.fixtures import ALIAS, CASES, build_history, git, pinned_files

        class CountingRanker(FixtureRanker):
            @property
            def calls(self):
                return len(self.seen)

        def omit_caption(*, source_snippets, **kwargs):
            self.assertIn(ALIAS, {row["path"] for row in source_snippets})
            return build_planner_input(
                source_snippets=[row for row in source_snippets if row["path"] != ALIAS], **kwargs,
            )

        case = next(case for case in CASES if case.id == "H03-caption")
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            repo, commit = build_history(root, case.repository)
            tree = git(repo, "rev-parse", "HEAD^{tree}").decode().strip()
            files = pinned_files(repo, commit)
            args = (case, commit, tree, files, trial._prepare(case, commit, root / "state"))
            options = {"selected": True, "graph": SimpleNamespace(identity="7" * 64)}
            observed = []

            def check_final_wire(wire, _redactions):
                envelope = json.loads(wire.rsplit(b"\n\nSTAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
                pieces = envelope["payload"]["source_snippets"]
                observed.append("".join(row["content"] for row in pieces if row["path"] == ALIAS))

            with patch.object(trial, "_ranker", side_effect=lambda _graph: CountingRanker()):
                paths, ready = trial._observe(*args, **options, on_final_wire=check_final_wire)
                self.assertIn(ALIAS, paths)
                self.assertEqual((ready["status"], ready["regressions"]), ("ready", []))
                self.assertEqual(observed, [files[ALIAS]])
                with patch("code_sensei.staged_workflow.build_planner_input", side_effect=omit_caption) as project:
                    paths, held = trial._observe(
                        *args, **options, on_final_wire=lambda *_: self.fail("incomplete wire reached replay"),
                    )
                    project.assert_called_once()

            self.assertIn(ALIAS, paths)
            self.assertEqual((held["status"], held["reasons"], held["wire_bytes"]), ("hold", ["projection"], None))
            replay = trial.benchmark.run_case(case, commit, files, trial._adapter(commit, paths, held))
            self.assertEqual((replay["preflight"], replay["usage"]["simulated_calls"]), ("selector_hold", 0))

    def test_scope_digest_control_detects_a_reader_that_only_checks_its_grant(self):
        from evaluation import context_trial as trial

        repository, path = "workshop", "src/caption.py"
        paths = [path, "src/label.py"]
        scope_digest = trial.benchmark.digest(paths)
        facts = [{"repo": repository, "path": item} for item in paths]
        snapshot = {"scope_digest": scope_digest, "facts": facts}
        pin = trial.benchmark.digest(snapshot)
        grant = {"scope_digest": scope_digest, "paths": {repository: paths}, "snapshot_digest": pin}
        raw = trial.benchmark.wire(snapshot | {"digest": pin})

        def reader(candidate, *, grant, roots):
            body = json.loads(candidate)
            self.assertEqual(body.pop("digest"), grant["snapshot_digest"])
            self.assertEqual(trial.benchmark.digest(body), grant["snapshot_digest"])
            allowed = grant["paths"][repository]
            valid = grant["scope_digest"] == trial.benchmark.digest(allowed) and all(
                fact["path"] in allowed for fact in body["facts"]
            )
            return {"status": "verified" if valid else "denied"}

        with patch("code_sensei.core_snapshot.verify_snapshot", side_effect=reader) as verify:
            controls = trial._snapshot_scope_controls(raw, grant, {}, repository, path)
        self.assertEqual(controls["scope_digest_mismatch"], {"passed": False, "status": "verified"})
        self.assertTrue(controls["narrower_scope"]["passed"])
        mismatch = verify.call_args_list[0]
        checked = json.loads(mismatch.args[0])
        self.assertEqual(mismatch.kwargs["grant"], grant | {"snapshot_digest": checked.pop("digest")})
        self.assertNotEqual(checked.pop("scope_digest"), scope_digest)
        self.assertEqual(checked, {"facts": facts})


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
            "finalized_wire_hex": {row["id"]: wire.hex() for row in stable["cases"] if row["id"] not in holds},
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
