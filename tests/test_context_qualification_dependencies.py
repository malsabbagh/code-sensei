"""Source regressions for installed context trial boundaries."""

import json
import shutil
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile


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
    @staticmethod
    def _wheel(directory, name, *requirements, extras=()):
        path = directory / f"{name}-1.0-py3-none-any.whl"
        info = f"{name}-1.0.dist-info"
        with ZipFile(path, "w") as archive:
            metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n"
            metadata += "".join(f"Provides-Extra: {extra}\n" for extra in extras)
            archive.writestr(f"{info}/METADATA", metadata + "".join(f"Requires-Dist: {r}\n" for r in requirements))
            archive.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
            archive.writestr(f"{info}/RECORD", "")
        return path

    def test_direct_requirements_are_refused_in_product_and_dependency_wheels(self):
        from evaluation import context_qualification as q

        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            declared = root / "declared"
            declared.mkdir()
            direct = "other @ file:///other-1.0-py3-none-any.whl ; python_version < '3'"
            product = self._wheel(root, "code_sensei", direct)
            with patch.object(q, "_run") as run, self.assertRaisesRegex(q.QualificationError, "direct_wheel_dependency"):
                q._install_trial_wheels(root / "python", declared, (product,), cwd=root, env={})
            run.assert_not_called()
            self._wheel(declared, "dependency", direct)
            with self.assertRaisesRegex(q.QualificationError, "direct_wheel_dependency"):
                q._stage_dependency_wheels(declared, root / "staged")

    def test_resolved_wheel_outside_the_staged_inputs_never_reaches_install(self):
        from evaluation import context_qualification as q

        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            declared = root / "wheels"
            declared.mkdir()
            product = self._wheel(root, "code_sensei", "dependency")
            elsewhere = self._wheel(root, "dependency")
            self._wheel(declared, "dependency")

            def fake_resolve(command, **_options):
                self.assertEqual(command[3], "compile")
                (root / "pylock.toml").write_text(
                    'lock-version = "1.0"\n[[packages]]\n'
                    f'archive = {{ path = {json.dumps(str(product))} }}\n[[packages]]\n'
                    f'wheels = [{{ url = "{elsewhere.as_uri()}" }}]\n', encoding="utf-8",
                )

            with (patch.object(q, "_run", side_effect=fake_resolve) as run,
                  self.assertRaisesRegex(q.QualificationError, "invalid_dependency_resolution")):
                q._install_trial_wheels(root / "python", declared, (product,), cwd=root, env={})
            run.assert_called_once()

    def test_install_trial_wheels_rechecks_product_and_dependency_digests(self):
        from evaluation import context_qualification as q

        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            declared = root / "declared"
            declared.mkdir()
            product = self._wheel(root, "code_sensei", "dependency")
            dep = self._wheel(declared, "dependency")
            product_sha = sha256(product.read_bytes()).hexdigest()
            dep_sha = sha256(dep.read_bytes()).hexdigest()
            dep_digests = {}
            staged = q._stage_dependency_wheels(declared, root / "staged", digests=dep_digests)
            self.assertEqual(dep_digests, {dep.name: dep_sha})

            with patch.object(q, "_run") as run, self.assertRaisesRegex(q.QualificationError, "wheel_digest_mismatch"):
                q._install_trial_wheels(
                    root / "python", staged, (product,), cwd=root, env={},
                    product_digests={product.name: "0" * 64}, dependency_digests=dep_digests,
                )
            run.assert_not_called()

            def tamper_during_compile(command, **_options):
                (root / "pylock.toml").write_text(
                    'lock-version = "1.0"\n[[packages]]\n'
                    f'archive = {{ path = {json.dumps(str(product))} }}\n[[packages]]\n'
                    f'wheels = [{{ url = "{(staged / dep.name).as_uri()}" }}]\n', encoding="utf-8",
                )
                self._wheel(root, "code_sensei", "tampered")

            with patch.object(q, "_run", side_effect=tamper_during_compile) as run, \
                    self.assertRaisesRegex(q.QualificationError, "wheel_digest_mismatch"):
                q._install_trial_wheels(
                    root / "python", staged, (product,), cwd=root, env={},
                    product_digests={product.name: product_sha}, dependency_digests=dep_digests,
                )
            run.assert_called_once()

            # Restore clean product wheel and verify dependency-specific digest checks.
            product = self._wheel(root, "code_sensei", "dependency")
            product_sha = sha256(product.read_bytes()).hexdigest()
            with patch.object(q, "_run") as run, self.assertRaisesRegex(q.QualificationError, "wheel_digest_mismatch"):
                q._install_trial_wheels(
                    root / "python", staged, (product,), cwd=root, env={},
                    product_digests={product.name: product_sha},
                    dependency_digests={dep.name: "0" * 64},
                )
            run.assert_not_called()

            def tamper_dependency_during_compile(command, **_options):
                (root / "pylock.toml").write_text(
                    'lock-version = "1.0"\n[[packages]]\n'
                    f'archive = {{ path = {json.dumps(str(product))} }}\n[[packages]]\n'
                    f'wheels = [{{ url = "{(staged / dep.name).as_uri()}" }}]\n', encoding="utf-8",
                )
                target = staged / dep.name
                os.chmod(target, 0o644)
                self._wheel(staged, "dependency", "tampered")

            import os
            with patch.object(q, "_run", side_effect=tamper_dependency_during_compile) as run, \
                    self.assertRaisesRegex(q.QualificationError, "wheel_digest_mismatch"):
                q._install_trial_wheels(
                    root / "python", staged, (product,), cwd=root, env={},
                    product_digests={product.name: product_sha}, dependency_digests=dep_digests,
                )
            run.assert_called_once()

    @unittest.skipUnless(shutil.which("uv"), "uv is needed for the offline wheel resolver")
    def test_resolved_local_transitive_wheels_install_without_an_index(self):
        from evaluation import context_qualification as q

        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            declared = root / "declared"
            declared.mkdir()
            product = self._wheel(root, "code_sensei", "dependency[extra]>=1")
            self._wheel(declared, "dependency", "leaf; extra == 'extra'", extras=("extra",))
            self._wheel(declared, "leaf")
            self._wheel(declared, "unused")
            (declared / "index.html").write_text("unused", encoding="utf-8")
            staged = q._stage_dependency_wheels(declared, root / "local wheels")
            self.assertFalse((staged / "index.html").exists())
            env = q._environment(root)
            q._run([sys.executable, "-I", "-B", "-m", "venv", "--without-pip", str(root / "venv")],
                   cwd=root, env=env, timeout=30, failure="create_test_venv")
            python = root / "venv/bin/python"
            q._install_trial_wheels(python, staged, (product,), cwd=root, env=env)
            inspect = ("from importlib.metadata import distributions; "
                       "print(' '.join(sorted(d.metadata['Name'] for d in distributions())))")
            installed = q._run(
                [str(python), "-I", "-B", "-c", inspect],
                cwd=root, env=env, timeout=15, failure="inspect_test_venv",
            )
            self.assertEqual(installed.split(), [b"code_sensei", b"dependency", b"leaf"])

    def test_malformed_nested_lane_evidence_exits_two_with_a_fixed_reason(self):
        from test_context_qualification import PlannerWireFixtures

        from evaluation import context_benchmark as benchmark
        from evaluation import context_qualification as q

        fixtures = PlannerWireFixtures()
        fixtures.baseline = benchmark.benchmark()["stable"]
        full = fixtures._full()
        full["environment"] = {"dependencies": {}}
        for field in ([], {"planner": 9}, {"planner": [None]}):
            with self.subTest(field=field), TemporaryDirectory() as wheelhouse:
                selected = fixtures._matching_selected(full)
                selected["benchmark"]["cases"][0]["payload"]["simulated_stage_bytes"] = field
                stdout, stderr = StringIO(), StringIO()
                with (patch.object(q, "_stage_wheel"), patch.object(q, "_trial", side_effect=[full, selected]),
                      redirect_stdout(stdout), redirect_stderr(stderr)):
                    exit_code = q.main([
                        "--wheelhouse", wheelhouse, "--code-wheel", "code.whl", "--code-sha256", "a" * 64,
                        "--core-wheel", "core.whl", "--core-sha256", "b" * 64,
                    ])
                self.assertEqual(exit_code, 2)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(json.loads(stderr.getvalue()), {
                    "status": "unverified", "reason": "invalid_installed_trial_result",
                })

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

    def test_qualify_stages_independent_readonly_wheel_copies_per_trial(self):
        import os
        import stat
        from test_context_qualification import PlannerWireFixtures

        from evaluation import context_benchmark as benchmark
        from evaluation import context_qualification as q

        fixtures = PlannerWireFixtures()
        fixtures.baseline = benchmark.benchmark()["stable"]
        full = fixtures._full()
        full["environment"] = {"dependencies": {}}
        selected = fixtures._matching_selected(full)
        selected["environment"] = {"dependencies": {}}
        seen = []

        def fake_trial(root, wheelhouse, code, core=None, *, product_digests=None, dependency_digests=None):
            seen.append((wheelhouse, code, core))
            self.assertEqual(product_digests[code.name], sha256(code.read_bytes()).hexdigest())
            if core is not None:
                self.assertEqual(product_digests[core.name], sha256(core.read_bytes()).hexdigest())
            present = sorted(wheelhouse.glob("*.whl"))
            self.assertEqual({wheel.name for wheel in present}, set(expected_dep_digests))
            self.assertEqual(dependency_digests, expected_dep_digests)
            for wheel in present:
                self.assertEqual(expected_dep_digests[wheel.name], sha256(wheel.read_bytes()).hexdigest())
            for wheel in (code, core, *present):
                if wheel is not None:
                    self.assertEqual(stat.S_IMODE(os.stat(wheel).st_mode), 0o444)
            return full if core is None else selected

        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            declared = root / "declared"
            declared.mkdir()
            code_whl = self._wheel(root, "code_sensei")
            core_whl = self._wheel(root, "sensei_core")
            dep_whl = self._wheel(declared, "dependency")
            expected_dep_digests = {dep_whl.name: sha256(dep_whl.read_bytes()).hexdigest()}
            with patch.object(q, "_trial", side_effect=fake_trial):
                report = q.qualify(
                    code_wheel=code_whl, code_sha256=sha256(code_whl.read_bytes()).hexdigest(),
                    core_wheel=core_whl, core_sha256=sha256(core_whl.read_bytes()).hexdigest(),
                    wheelhouse=declared,
                )
        self.assertEqual(report["comparison_status"], "compared")
        self.assertEqual(len(seen), 2)
        (full_deps, full_code, _), (sel_deps, sel_code, sel_core) = seen
        self.assertNotEqual(full_code, sel_code)
        self.assertNotEqual(full_deps, sel_deps)
        self.assertIsNotNone(sel_core)

    def test_validate_wheel_requirements_streams_bounded_metadata_ignoring_header_size(self):
        from evaluation import context_qualification as q

        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            wheel = self._wheel(root, "code_sensei")
            with ZipFile(wheel) as zf:
                info = next(i for i in zf.infolist() if i.filename.endswith("/METADATA"))
            info.file_size = 1  # Lie about uncompressed size in zip metadata header.

            class OversizedStream:
                def __enter__(self):
                    return self

                def __exit__(self, *_args):
                    return False

                def read(self, size):
                    self.requested = size
                    return b"X" * (q.METADATA_LIMIT + 1)

            stream = OversizedStream()
            with (
                patch.object(ZipFile, "infolist", return_value=[info]),
                patch.object(ZipFile, "open", return_value=stream),
                self.assertRaisesRegex(q.QualificationError, "invalid_wheel_metadata"),
            ):
                q._validate_wheel_requirements(wheel)
            self.assertEqual(stream.requested, q.METADATA_LIMIT + 1)

    def test_locked_wheels_normalizes_relative_paths_and_rejects_symlinks_outside(self):
        from evaluation import context_qualification as q

        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            wheelhouse = root / "wheels"
            wheelhouse.mkdir()
            operator = root / "operator"
            operator.mkdir()
            product = self._wheel(root, "code_sensei")
            dep = self._wheel(wheelhouse, "dependency")
            outside = self._wheel(root, "outside")
            alias = wheelhouse / "alias-1.0-py3-none-any.whl"
            alias.symlink_to(outside)

            lock = operator / "pylock.toml"
            lock.write_text(
                'lock-version = "1.0"\n'
                '[[packages]]\narchive = { path = "../code_sensei-1.0-py3-none-any.whl" }\n'
                '[[packages]]\nwheels = [{ path = "../wheels/dependency-1.0-py3-none-any.whl" }]\n',
                encoding="utf-8",
            )
            q._locked_wheels(lock, (product,), wheelhouse)
            self.assertTrue(dep.exists())

            lock.write_text(
                'lock-version = "1.0"\n'
                '[[packages]]\narchive = { path = "../code_sensei-1.0-py3-none-any.whl" }\n'
                '[[packages]]\nwheels = [{ path = "../wheels/alias-1.0-py3-none-any.whl" }]\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(q.QualificationError, "invalid_dependency_resolution"):
                q._locked_wheels(lock, (product,), wheelhouse)

    def test_comparison_rejects_non_list_native_regressions_without_iterating_string(self):
        from test_context_qualification import PlannerWireFixtures

        from evaluation import context_benchmark as benchmark
        from evaluation import context_qualification as q

        fixtures = PlannerWireFixtures()
        fixtures.baseline = benchmark.benchmark()["stable"]
        full = fixtures._full()
        full["native"]["H01-band"]["regressions"] = "bad"
        report = q._comparison(full, None)
        self.assertIn(
            {"case": "H01-band", "scope": "full", "reason": "invalid_native_observation"},
            report["regressions"],
        )
        self.assertNotIn(
            {"case": "H01-band", "scope": "full", "reason": "b"},
            report["regressions"],
        )

    def test_standalone_environment_rejects_importable_sensei_core_without_dist_info(self):
        import importlib.metadata as metadata
        import importlib.util
        import types

        from evaluation import context_trial as trial

        def missing_core(name):
            raise metadata.PackageNotFoundError(name)

        with (
            patch.object(trial, "_distribution", return_value="1.0.0"),
            patch.object(trial.metadata, "distribution", side_effect=missing_core),
            patch.object(trial.metadata, "version", return_value="1.0.0"),
            patch.object(trial, "git", return_value=b"git version 2.0"),
        ):
            with patch.dict(sys.modules, {"sensei_core": types.ModuleType("sensei_core")}):
                with self.assertRaisesRegex(RuntimeError, "trial_standalone_contains_core"):
                    trial._environment(False)

            without_core = {k: v for k, v in sys.modules.items() if k != "sensei_core"}
            with (
                patch.dict(sys.modules, without_core, clear=True),
                patch.object(importlib.util, "find_spec", return_value=object()),
            ):
                with self.assertRaisesRegex(RuntimeError, "trial_standalone_contains_core"):
                    trial._environment(False)

            with (
                patch.dict(sys.modules, without_core, clear=True),
                patch.object(importlib.util, "find_spec", return_value=None),
            ):
                self.assertIsNone(trial._environment(False)["sensei_core"])
