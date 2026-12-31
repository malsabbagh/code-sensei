"""Source regressions for installed context trial boundaries."""

from contextlib import redirect_stdout
from dataclasses import replace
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
    def test_tuning_replay_requires_frozen_source_even_when_native_digests_agree(self):
        from test_context_qualification import PlannerWireFixtures
        from test_context_selection import FixtureRanker

        from code_sensei.context_preflight import preflight_context
        from evaluation import context_trial as trial
        from evaluation.fixtures import CASES, TUNE

        class CountingRanker(FixtureRanker):
            @property
            def calls(self):
                return len(self.seen)

        case = next(case for case in CASES if case.split == "tuning")
        altered = {}

        def accept_altered(subject, *args, **kwargs):
            preview = preflight_context(subject, *args, **kwargs)
            self.assertEqual(preview.status, "ready")
            self.assertIn(TUNE, preview.selected)
            wire = PlannerWireFixtures._planner_wire(
                {"id": case.id, "repository": case.repository, "commit": subject.to_document()["base_commit"]},
                paths=preview.selected, replacements={TUNE: "def grams(kg):\n    return kg * 2\n"},
            )
            altered["wire"] = wire
            return replace(preview, sizing=replace(preview.sizing, input_bytes=len(wire)),
                           wire_digest=sha256(wire).hexdigest())

        with (
            TemporaryDirectory() as scratch,
            patch.object(trial, "_index_binding", return_value={}),
            patch.object(trial, "_index", return_value=(SimpleNamespace(identity="7" * 64), {})),
            patch.object(trial, "_ranker", side_effect=lambda _graph: CountingRanker()),
            patch.object(trial, "_snapshot_controls", return_value={}),
        ):
            root = Path(scratch).resolve()
            clean = root / "clean"
            clean.mkdir()
            report = trial._tuning_control(clean, root / "cache", [])["tuning_native_selection"]
            self.assertTrue(report["passed"])
            self.assertEqual(report["fixture_decision"], "verified")

            with (
                patch("code_sensei.context_preflight.preflight_context", side_effect=accept_altered),
                patch("code_sensei.context_preflight.finalize_context",
                      side_effect=lambda *_args, **_kwargs: SimpleNamespace(wire=altered["wire"])) as finalize,
            ):
                changed = root / "changed"
                changed.mkdir()
                report = trial._tuning_control(changed, root / "cache", [])["tuning_native_selection"]
                finalize.assert_called_once()

        self.assertFalse(report["passed"])
        self.assertEqual(report["native"]["regressions"], ["invalid_native_wire_source_pages"])
        self.assertIsNone(report["native"]["wire_bytes"])
        self.assertIsNone(report["native"]["wire_sha256"])
        self.assertEqual(report["fixture_decision"], "hold")
        self.assertGreater(report["fixture_full_bytes"], 0)
        self.assertEqual(report["fixture_selected_bytes"], 0)

    def test_shared_planner_projection_cannot_drop_required_caption_source(self):
        from test_context_qualification import PlannerWireFixtures
        from test_context_selection import FixtureRanker

        from code_sensei.context_preflight import preflight_context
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
                selected_paths, ready = trial._observe(*args, **options, on_final_wire=check_final_wire)
                self.assertIn(ALIAS, selected_paths)
                self.assertEqual((ready["status"], ready["regressions"]), ("ready", []))
                self.assertEqual(observed, [files[ALIAS]])
                with patch("code_sensei.staged_workflow.build_planner_input", side_effect=omit_caption) as project:
                    paths, held = trial._observe(
                        *args, **options, on_final_wire=lambda *_: self.fail("incomplete wire reached replay"),
                    )
                    project.assert_called_once()

                # Simulate both installed stages agreeing on an incomplete wire.
                wire = PlannerWireFixtures._planner_wire(
                    {"id": case.id, "repository": case.repository, "commit": commit},
                    paths=[path for path in selected_paths if path != ALIAS],
                )

                def accept_incomplete(*args, **kwargs):
                    preview = preflight_context(*args, **kwargs)
                    return replace(preview, sizing=replace(preview.sizing, input_bytes=len(wire)),
                                   wire_digest=sha256(wire).hexdigest())

                with (
                    patch("code_sensei.context_preflight.preflight_context", side_effect=accept_incomplete),
                    patch("code_sensei.context_preflight.finalize_context", return_value=SimpleNamespace(wire=wire)),
                ):
                    checked_paths, incomplete = trial._observe(
                        *args, **options, on_final_wire=lambda *_: self.fail("incomplete wire reached replay"),
                    )

            self.assertIn(ALIAS, paths)
            self.assertEqual((held["status"], held["reasons"], held["wire_bytes"]), ("hold", ["projection"], None))
            replay = trial.benchmark.run_case(case, commit, files, trial._adapter(commit, paths, held))
            self.assertEqual((replay["preflight"], replay["usage"]["simulated_calls"]), ("selector_hold", 0))
        self.assertEqual(checked_paths, selected_paths)
        self.assertEqual(incomplete["regressions"], ["invalid_native_wire_source_pages"])
        self.assertIsNone(incomplete["wire_bytes"])
        adapter = trial._fixture_adapter(case, commit, checked_paths, incomplete)
        replay = trial.benchmark.run_case(case, commit, files, adapter)
        self.assertEqual(replay["preflight"], "selector_hold")
        self.assertFalse(replay["outcome"]["verified"])
        self.assertEqual(
            (replay["usage"]["simulated_calls"], replay["usage"]["simulated_spend_micro_usd"]), (0, 0),
        )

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

    def test_trial_cannot_emit_a_clean_report_after_caught_audit_refusal(self):
        from evaluation import context_trial as trial

        hooks = []
        output = StringIO()

        def fallback(selected):
            self.assertTrue(selected)
            with self.assertRaisesRegex(RuntimeError, "^trial_external_effect_refused$"):
                hooks[-1]("socket.__new__", ())
            return {"fallback": True}

        with (patch.object(trial.sys, "argv", ["context_trial", "selected"]),
              patch.object(trial.sys, "addaudithook", side_effect=hooks.append),
              redirect_stdout(output)):
            with (patch.object(trial, "run", side_effect=fallback),
                  self.assertRaisesRegex(RuntimeError, "^trial_external_effect_refused$")):
                trial.main()
            self.assertEqual(output.getvalue(), "")
            hooks[0]("socket.__new__", ())  # The completed trial's hook is inert.
            with patch.object(trial, "run", return_value={"clean": True}):
                trial.main()
        self.assertEqual(json.loads(output.getvalue()), {"clean": True})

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
        from test_context_qualification import PlannerWireFixtures

        from evaluation import context_benchmark as benchmark
        from evaluation import context_qualification as qualification

        fixtures = PlannerWireFixtures()
        fixtures.baseline = benchmark.benchmark()["stable"]
        full = fixtures._full()
        full["environment"] = {"dependencies": {"jsonschema": "4.26.0"}, "sensei_core": None}
        selected = fixtures._matching_selected(full)
        selected["environment"]["sensei_core"] = "0.1.0"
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
