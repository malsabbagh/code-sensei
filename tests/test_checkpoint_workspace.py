"""Comprehensive conformance and recovery tests for CodeSensei #139 / Manager #124."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid

from code_sensei.api import RunService
from code_sensei.cli import main as cli_main
from code_sensei.errors import CodeSenseiError
from code_sensei.staged_runner import (
    _ckpt_key,
    reconcile_staged_workflow,
    replay_staged_workflow,
    run_staged_workflow,
)
from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA
from code_sensei.store import Store
from code_sensei.validation import digest
from code_sensei import workspace_checkpoint as wsc

_PIN_PATH = Path(__file__).resolve().parent / "fixtures" / "workspace_v1" / "code_contract_pin.json"


def _fixture_dir() -> Path | None:
    raw = os.environ.get("SENSEI_WORKSPACE_FIXTURES_DIR")
    if not raw:
        return None
    p = Path(raw)
    return p if p.is_dir() else None


def _init_repo(root: Path) -> tuple[Path, str]:
    repo = root / f"repo-{uuid.uuid4().hex[:8]}"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    (repo / "app.py").write_text("def greet():\n    return 'old'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, stdout=subprocess.PIPE)
    base = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    return repo, base


def _config() -> dict:
    return {
        "schema": STAGE_CONFIG_SCHEMA,
        "default_route": {
            "provider": "claude-code",
            "model": "sonnet",
            "route_id": "default-claude",
            "qualified": True,
            "health": "healthy",
            "capabilities": ["plan", "edit", "review"],
        },
        "stage_overrides": {
            "ImplementationPlanner": {
                "provider": "claude-code",
                "model": "sonnet",
                "route_id": "planner-claude",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["plan"],
            },
            "Coder": {
                "provider": "codex",
                "model": "gpt-5.6-luna",
                "route_id": "coder-codex",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["edit"],
            },
            "SelfReviewer": {
                "provider": "claude-code",
                "model": "haiku",
                "route_id": "reviewer-claude",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["review"],
            },
        },
        "qualified_skills": {
            "ImplementationPlanner": [{"skill_id": "prove-it-works", "version": "1.0", "sha256": "1" * 64}],
            "Coder": [{"skill_id": "test-behavior-not-implementation", "version": "1.0", "sha256": "2" * 64}],
            "SelfReviewer": [{"skill_id": "prove-it-works", "version": "1.0", "sha256": "1" * 64}],
        },
        "method_version": "1.0",
        "prompt_versions": {
            "ImplementationPlanner": "1.0",
            "Coder": "1.0",
            "SelfReviewer": "1.0",
        },
    }


def _task(*, check_marker: Path | None = None, build_mode: str = "not_applicable") -> dict:
    check_cmd = [
        sys.executable,
        "-c",
        (
            f"import pathlib, app; "
            f"p=pathlib.Path({str(check_marker)!r}); "
            f"p.write_text(str(int(p.read_text())+1) if p.exists() else '1'); "
            f"assert app.greet() == 'new'"
        )
        if check_marker is not None
        else "import app; assert app.greet() == 'new'",
    ]
    task = {
        "story_id": "S1",
        "story_revision": 1,
        "goal": "Update greet to return 'new'",
        "non_goals": ["Do not modify unrelated files"],
        "acceptance_criteria": ["greet returns 'new'"],
        "permitted_write_scope": ["app.py"],
        "read_scope": ["app.py"],
        "permitted_effects": ["modify"],
        "intended_outcome_ids": ["C1"],
        "checks": [
            {
                "check_id": "chk-greet",
                "command": check_cmd,
                "kind": "behavioral",
                "mandatory": True,
                "outcome_ids": ["C1"],
            }
        ],
    }
    if build_mode == "required":
        task["permitted_runner_outputs"] = ["dist/"]
        task["build"] = {
            "mode": "required",
            "command": [
                sys.executable,
                "-c",
                "import pathlib, sys; d=pathlib.Path('dist'); d.mkdir(exist_ok=True); "
                "c=pathlib.Path(sys.argv[1]); "
                "c.write_text(str(int(c.read_text())+1) if c.exists() else '1'); "
                "(d/'pkg.bin').write_bytes(b'artifact-v1')",
                str(check_marker) if check_marker is not None else "",
            ],
            "output_path": "dist/pkg.bin",
            "output_kind": "archive",
            "scope": "story",
            "stage": "pre_merge",
            "builder_id": "local-test-builder",
            "builder_profile": "python-fixture/1",
            "evidence_mode": "actual",
            "recipe_paths": ["app.py"],
            "materials_paths": ["app.py"],
        }
    return task


def _make_executor(calls: list[dict], *, clean_sr: bool = True):
    def _exec(*, stage: str, route: dict, envelope: dict, attempt_id: str, output_schema: dict) -> dict:
        calls.append({"stage": stage, "attempt_id": attempt_id})
        if stage == "ImplementationPlanner":
            return {
                "output": {
                    "summary": "Update greet return value.",
                    "steps": [
                        {
                            "step_id": "step-1",
                            "order": 1,
                            "description": "Change return value in app.py",
                            "target_paths": ["app.py"],
                            "verification_checks": ["chk-greet"],
                        }
                    ],
                    "scope_summary": ["app.py"],
                    "risks": [],
                },
                "observed_route": {"provider": "claude-code", "model": "sonnet"},
                "usage_cost": {"provider": "claude-code", "usage": {"input_tokens": 10, "output_tokens": 5}},
                "calls": 1,
            }
        if stage == "Coder":
            return {
                "output": {
                    "summary": "Updated greet to return 'new'.",
                    "changes": [{"path": "app.py", "content": "def greet():\n    return 'new'\n"}],
                    "claimed_steps": ["step-1"],
                    "claimed_outcomes": ["C1"],
                    "claimed_effects": ["modify"],
                    "claimed_checks": ["chk-greet"],
                    "unresolved_work": [],
                },
                "observed_route": {"provider": "codex", "model": "gpt-5.6-luna"},
                "usage_cost": {"provider": "codex", "usage": {"input_tokens": 20, "output_tokens": 10}},
                "calls": 1,
            }
        if stage == "SelfReviewer":
            return {
                "output": {
                    "summary": "Diff looks clean." if clean_sr else "Needs fix.",
                    "clean": clean_sr,
                    "findings": [],
                },
                "observed_route": {"provider": "claude-code", "model": "haiku"},
                "usage_cost": {"provider": "claude-code", "usage": {"input_tokens": 12, "output_tokens": 4}},
                "calls": 1,
            }
        raise AssertionError(f"unexpected stage: {stage}")
    return _exec


def _run_cli(*argv: str, env: dict[str, str] | None = None) -> tuple[int, dict]:
    buf = io.StringIO()
    err = io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    try:
        sys.stdout, sys.stderr = buf, err
        with mock.patch.dict(os.environ, env or {}, clear=False):
            if env is not None and "SENSEI_DIR" not in env:
                os.environ.pop("SENSEI_DIR", None)
            rc = cli_main(list(argv))
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    raw = buf.getvalue().strip()
    return rc, json.loads(raw) if raw else {}


class _InjectedCrash(RuntimeError):
    pass


class CheckpointWorkspaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="cs139-")
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.ws_root = self.root / "sensei-ws"
        self.subject_ref = hashlib.sha256(b"subject-v1").hexdigest()

    def test_staged_export_reuses_projection_time_but_rejects_real_event_changes(self) -> None:
        first_time = "2026-12-26T12:00:01Z"
        later_time = "2026-12-26T12:00:02Z"
        for has_native_time in (False, True):
            with self.subTest(has_native_time=has_native_time):
                run_id = str(uuid.uuid4())
                ws = wsc.init_code_run_workspace(
                    self.ws_root, repository_id="github:demo/staged-export-time",
                    native_run_id=run_id, subject_ref=self.subject_ref,
                )
                entry = {
                    "workspace_stage_id": "code:attempt", "sequence": 1,
                    "acknowledgment_state": "acknowledged", "execution_state": "failed",
                    "effect_certainty": "confirmed", "next_safe_action": "inspect",
                    "native_operation_id": "native-attempt",
                }
                if has_native_time:
                    entry["at"] = first_time
                journal = {"operation_key": "staged-export-time", "stages": {"attempt": entry}}
                with Store(ws["state_dir"]) as store:
                    store.set_setting(_ckpt_key(run_id), journal)
                    store.set_setting(f"staged-workflow-live-run:{run_id}", {
                        "operation_key": "staged-export-time", "handoff_digest": "b" * 64,
                        "verified_pass": False,
                    })

                def publish(at: str, **kwargs):
                    with mock.patch.object(wsc, "_now", return_value=at):
                        return wsc.export_code_run_to_workspace(
                            self.ws_root, run_namespace=ws["run_namespace"], **kwargs,
                        )

                self.assertEqual(publish(first_time)["events_added"], 2)
                event_file = Path(ws["run_dir"]) / "events" / wsc.CODE_EVENTS_FILENAME
                first_bytes = event_file.read_bytes()
                first_events = [json.loads(line) for line in first_bytes.splitlines()]
                self.assertEqual([row["emitted_at"] for row in first_events], [first_time, first_time])

                self.assertEqual(publish(later_time)["events_added"], 0)
                self.assertEqual(event_file.read_bytes(), first_bytes)
                with self.assertRaises(CodeSenseiError) as changed:
                    publish(later_time, correlation_id="CORR-changed")
                self.assertEqual(changed.exception.code, "corrupt_event_log")
                self.assertEqual(event_file.read_bytes(), first_bytes)

                if has_native_time:
                    entry["at"] = later_time
                    with Store(ws["state_dir"]) as store:
                        store.set_setting(_ckpt_key(run_id), journal)
                    with self.assertRaises(CodeSenseiError) as changed_native:
                        publish(later_time)
                    self.assertEqual(changed_native.exception.code, "corrupt_event_log")
                    self.assertEqual(event_file.read_bytes(), first_bytes)

    def test_core_and_provider_fallback_reuse_projection_time(self) -> None:
        first_time = "2026-12-26T12:00:01Z"
        later_time = "2026-12-26T12:00:02Z"
        for source in ("core", "provider"):
            with self.subTest(source=source), ExitStack() as stack:
                run_id = str(uuid.uuid4())
                ws = wsc.init_code_run_workspace(
                    self.ws_root, repository_id="github:demo/fallback-export-time",
                    native_run_id=run_id, subject_ref=self.subject_ref,
                )
                if source == "core":
                    # A legacy timestamp-less row from the native event reader.
                    stack.enter_context(mock.patch.object(Store, "run", return_value={
                        "run_id": run_id, "state": "created", "revision": 1,
                    }))
                    stack.enter_context(mock.patch.object(Store, "events", return_value=[{
                        "event_id": "native-created", "seq": 1, "type": "run.created",
                    }]))
                    kind = "code.workflow.run.created"
                else:
                    with Store(ws["state_dir"]) as store:
                        store.set_setting(f"provider-run:{run_id}", {
                            "format": "configured-provider-run/1", "state": "blocked", "revision": 1,
                        })
                    kind = "code.provider_run.blocked.v1"

                def publish(at: str):
                    with mock.patch.object(wsc, "_now", return_value=at):
                        return wsc.export_code_run_to_workspace(
                            self.ws_root, run_namespace=ws["run_namespace"],
                        )

                self.assertEqual(publish(first_time)["events_added"], 1)
                event_file = Path(ws["run_dir"]) / "events" / wsc.CODE_EVENTS_FILENAME
                first_bytes = event_file.read_bytes()
                row = json.loads(first_bytes)
                self.assertEqual((row["event_kind"], row["emitted_at"]), (kind, first_time))
                self.assertEqual(publish(later_time)["events_added"], 0)
                self.assertEqual(event_file.read_bytes(), first_bytes)

    def test_contract_pin_and_vendored_schemas(self) -> None:
        pin = json.loads(_PIN_PATH.read_text(encoding="utf-8"))
        self.assertEqual(pin["contract_version"], wsc.CONTRACT_VERSION)
        self.assertEqual(pin["layout_version"], wsc.WORKSPACE_LAYOUT_VERSION)
        self.assertEqual(pin["manager_124_commit_pin"], wsc.MANAGER_124_COMMIT_PIN)
        self.assertEqual(pin["manager_124_fixture_manifest_sha256"], wsc.MANAGER_124_FIXTURE_MANIFEST_SHA256)
        caps = wsc.code_capability_matrix()
        self.assertEqual(caps, pin["capabilities"])
        # Verify vendored schema hashes match pin exactly.
        from importlib import resources
        sdir = resources.files("code_sensei.resources").joinpath("schemas", "workspace-v1")
        for fname, expected_sha in pin["schema_digests"].items():
            actual = hashlib.sha256(sdir.joinpath(fname).read_bytes()).hexdigest()
            self.assertEqual(actual, expected_sha, f"Schema drift in {fname}")

    def test_manager_124_fixtures_when_configured(self) -> None:
        fixtures = _fixture_dir()
        if fixtures is None:
            # Installed qualification enforces a closed platform-skip inventory;
            # verify the vendored contract pin metadata cleanly when external
            # Manager #124 fixtures are not mounted in CI.
            pin = json.loads(_PIN_PATH.read_text(encoding="utf-8"))
            self.assertEqual(pin["manager_124_fixture_manifest_sha256"], wsc.MANAGER_124_FIXTURE_MANIFEST_SHA256)
            return
        report = wsc.verify_manager_124_fixtures(fixtures)
        self.assertTrue(report["verified"])
        self.assertTrue(report["matches_pinned_sha256"])
        self.assertGreaterEqual(report["invalid_controls_verified"], 10)

    def test_root_resolution_precedence_and_conflicts(self) -> None:
        pin = json.loads(_PIN_PATH.read_text(encoding="utf-8"))
        for case in pin["root_resolution_cases"]:
            if case["expected"] == "valid":
                res = wsc.resolve_sensei_root(
                    cli_sensei_dir=case.get("cli_sensei_dir"),
                    env=case.get("env", {}),
                    config_path=case.get("config_path"),
                    config_data=case.get("config_data"),
                    explicit_roots=case.get("explicit_roots"),
                    check_filesystem=False,
                )
                self.assertEqual(res["configured"], case["expect_configured"], case["name"])
                self.assertEqual(res["source"], case["expect_source"], case["name"])
                expected_root = case["expect_root"]
                if expected_root is None:
                    self.assertIsNone(res["root"], case["name"])
                else:
                    self.assertEqual(os.path.normpath(res["root"]), os.path.normpath(os.path.abspath(expected_root)), case["name"])
            else:
                with self.assertRaises(CodeSenseiError) as ctx:
                    wsc.resolve_sensei_root(
                        cli_sensei_dir=case.get("cli_sensei_dir"),
                        env=case.get("env", {}),
                        config_path=case.get("config_path"),
                        config_data=case.get("config_data"),
                        explicit_roots=case.get("explicit_roots"),
                        check_filesystem=False,
                    )
                self.assertEqual(ctx.exception.code, case["expected_error_code"], case["name"])

        # Combining --state-dir and --sensei-dir must fail closed.
        rc, out = _run_cli(
            "--state-dir", str(self.root / "legacy"),
            "--sensei-dir", str(self.ws_root),
            "--json",
            "workspace", "resolve-root",
        )
        self.assertEqual(rc, 2)
        self.assertEqual(out["errors"][0]["code"], "conflicting_workspace_root")

        # Symlink root refused.
        real_dir = self.root / "real-ws"
        real_dir.mkdir(mode=0o700)
        sym = self.root / "sym-ws"
        sym.symlink_to(real_dir)
        with self.assertRaises(CodeSenseiError) as ctx_sym:
            wsc.resolve_sensei_root(cli_sensei_dir=str(sym), env={})
        self.assertEqual(ctx_sym.exception.code, "unsafe_workspace_path")

        # CLI unset retains standalone default.
        rc_unset, out_unset = _run_cli("--json", "workspace", "resolve-root", env={})
        self.assertEqual(rc_unset, 0)
        self.assertFalse(out_unset["data"]["configured"])
        self.assertEqual(out_unset["data"]["source"], "unset")

    def test_namespace_collision_and_non_destructive_adopt_rollback(self) -> None:
        ns1 = wsc.derive_run_namespace("run-001", "github:org/repo-a")
        ns2 = wsc.derive_run_namespace("run-001", "github:org/repo-b")
        self.assertNotEqual(ns1, ns2)
        with self.assertRaises(CodeSenseiError) as ctx_trav:
            wsc.validate_run_namespace("../escape--0123456789ab")
        self.assertEqual(ctx_trav.exception.code, "invalid_run_namespace")

        # Create a legacy standalone Store, adopt non-destructively, then rollback projection only.
        legacy_dir = self.root / "legacy-state"
        with Store(legacy_dir) as legacy:
            orig_uuid = legacy.store_uuid
            legacy.set_setting("sentinel", {"ok": True})
        run_id = str(uuid.uuid4())
        adopted = wsc.init_code_run_workspace(
            self.ws_root,
            repository_id="github:org/repo-a",
            native_run_id=run_id,
            subject_ref=self.subject_ref,
            adopt_state_dir=legacy_dir,
        )
        self.assertTrue(adopted["adopted"])
        self.assertEqual(adopted["manifest"]["authority_mode"], "adopted_native")
        self.assertEqual(adopted["manifest"]["native_store"]["identity_sha256"], hashlib.sha256(orig_uuid.encode()).hexdigest())

        # Collision with different repo rejected.
        with self.assertRaises(CodeSenseiError) as ctx_col:
            wsc.init_code_run_workspace(
                self.ws_root,
                repository_id="github:org/repo-b",
                native_run_id=run_id,
                subject_ref=self.subject_ref,
                explicit_namespace=adopted["run_namespace"],
            )
        self.assertEqual(ctx_col.exception.code, "run_namespace_collision")

        # Rollback removes only projection dir; legacy Store intact.
        rb = wsc.rollback_code_adoption(self.ws_root, run_namespace=adopted["run_namespace"])
        self.assertTrue(rb["rolled_back"])
        self.assertFalse(rb["native_store_mutated"])
        self.assertFalse(Path(adopted["run_dir"]).exists())
        with Store(legacy_dir, _lookup_only=True) as check_legacy:
            self.assertEqual(check_legacy.store_uuid, orig_uuid)
            self.assertEqual(check_legacy.setting("sentinel"), {"ok": True})

    def test_legacy_prelaunch_resumes_only_with_matching_v1_and_proven_no_dispatch(self) -> None:
        from code_sensei.persona_workflow import explain_staged_workflow

        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())
        calls = []
        args = dict(repository=repo, base_commit=base, config=_config(), task=_task(), run_id=run_id,
                    operation_key="legacy-before-launch", max_repairs=0, stage_executor=_make_executor(calls))

        def stop(event, entry):
            if event == "before_launch:ImplementationPlanner":
                raise _InjectedCrash("intent only")

        with Store(self.root / "state") as store:
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(store, **args, _checkpoint_hook=stop)
            key = _ckpt_key(run_id)
            journal = store.setting(key)
            journal.pop("completion_bindings")
            v1 = explain_staged_workflow(_config(), repository=repo, max_repairs=0, workflow_version=1)
            journal["effective_workflow_digest"] = v1["effective_workflow_digest"]
            for change in ({"dispatched": True}, {"effect_certainty": "unknown"}, {"native_operation_id": "other"}, {}):
                with self.subTest(change=change):
                    bad = json.loads(json.dumps(journal))
                    if change:
                        bad["stages"]["plan"].update(change)
                    else:
                        bad["effective_workflow_digest"] = "a" * 64
                    store.set_setting(key, bad)
                    self.assertEqual(reconcile_staged_workflow(store, **args)["state"], "held")
                    self.assertEqual(store.setting(key), bad)
                    self.assertEqual(calls, [])
            store.set_setting(key, journal)
            result = reconcile_staged_workflow(store, **args)
            self.assertTrue(result.get("verified_pass"), result.get("reason"))
            self.assertEqual(store.setting(key)["legacy_effective_workflow_digest"], v1["effective_workflow_digest"])
            self.assertEqual(store.setting(key)["completion_bindings"], 1)
            self.assertEqual(replay_staged_workflow(store, run_id=run_id)["new_model_calls"], 0)
            self.assertEqual(len(calls), 3)

    def test_captured_predecessor_planner_intent_resumes_only_once(self) -> None:
        # Captured from 5e0dc2ef4fb0ea69c66282bcc11c07b400a152b3 at
        # before_launch:ImplementationPlanner, with the synthetic inputs below.
        path = Path(__file__).parent / "fixtures" / "staged-prelaunch-5e0dc2e.json"
        journal = json.loads(path.read_text(encoding="utf-8"))
        stamp = "2021-11-04T12:34:56+00:00"
        with mock.patch.dict(os.environ, GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp,
                             GIT_AUTHOR_NAME="Test", GIT_COMMITTER_NAME="Test",
                             GIT_AUTHOR_EMAIL="test@example.com", GIT_COMMITTER_EMAIL="test@example.com",
                             GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_DEFAULT_HASH="sha1"):
            repo, base = _init_repo(self.root)
        self.assertEqual(base, journal["base_commit"])
        task = _task()
        task["repository"] = "legacy-demo"
        task["checks"][0]["command"][0] = "python3"
        calls = []
        run_id = journal["run_id"]
        args = dict(repository=repo, base_commit=base, config=_config(), task=task, run_id=run_id,
                    operation_key=journal["operation_key"], max_repairs=0, stage_executor=_make_executor(calls))
        with Store(self.root / "state") as store:
            store.set_setting(_ckpt_key(run_id), journal)
            result = reconcile_staged_workflow(store, **args)
            self.assertTrue(result.get("verified_pass"), result.get("reason"))
            saved = store.setting(_ckpt_key(run_id))
            self.assertEqual(saved["stages"]["plan"]["native_operation_id"],
                             journal["stages"]["plan"]["native_operation_id"])
            self.assertEqual(saved["legacy_effective_workflow_digest"], journal["effective_workflow_digest"])
            self.assertEqual(reconcile_staged_workflow(store, **args)["new_model_calls"], 0)
            self.assertEqual([call["stage"] for call in calls], ["ImplementationPlanner", "Coder", "SelfReviewer"])

    def test_legacy_prepare_only_journals_resume_without_an_invented_launch(self) -> None:
        from code_sensei.persona_workflow import explain_staged_workflow

        repo, base = _init_repo(self.root)
        v1 = explain_staged_workflow(_config(), repository=repo, max_repairs=0, workflow_version=1)
        def stop_after_checkpoint(store, key, sequence):
            transaction = store.transaction

            @contextmanager
            def observed_transaction():
                with transaction() as db:
                    yield db
                # Sequence 0 is committed with the operation claim. Later
                # checkpoints use set_setting, which also commits here.
                journal = store.setting(key)
                if journal is not None and journal["sequence"] == sequence:
                    raise _InjectedCrash("before planner intent")

            return observed_transaction

        for sequence in (0, 1, 2):
            with self.subTest(sequence=sequence), Store(self.root / f"state-{sequence}") as store:
                calls = []
                run_id = str(uuid.uuid4())
                key = _ckpt_key(run_id)
                args = dict(repository=repo, base_commit=base, config=_config(), task=_task(), run_id=run_id,
                            operation_key=f"legacy-prepare-{sequence}", max_repairs=0, stage_executor=_make_executor(calls))
                save = store.set_setting
                with (
                    mock.patch.object(store, "transaction", stop_after_checkpoint(store, key, sequence)),
                    self.assertRaisesRegex(_InjectedCrash, "before planner intent"),
                ):
                    run_staged_workflow(store, **args)
                self.assertEqual(calls, [])
                journal = store.setting(key)
                self.assertEqual(journal["sequence"], sequence)
                if sequence == 0:
                    self.assertEqual(journal["stages"], {})
                else:
                    self.assertEqual(set(journal["stages"]), {"prepare"})
                    self.assertEqual(journal["stages"]["prepare"]["acknowledgment_state"],
                                     "intent_committed" if sequence == 1 else "acknowledged")
                journal.pop("completion_bindings")
                journal["effective_workflow_digest"] = v1["effective_workflow_digest"]
                save(key, journal)
                if sequence == 2:
                    corrupt = json.loads(json.dumps(journal))
                    corrupt["stages"]["prepare"]["prepared_task_digest"] = "f" * 64
                    save(key, corrupt)
                    with self.assertRaisesRegex(CodeSenseiError, "prepared task changed"):
                        reconcile_staged_workflow(store, **args)
                    self.assertEqual(store.setting(key), corrupt)
                    self.assertEqual(calls, [])
                    save(key, journal)
                result = reconcile_staged_workflow(store, **args)
                self.assertTrue(result.get("verified_pass"), result.get("reason"))
                self.assertEqual(store.setting(key)["legacy_effective_workflow_digest"], v1["effective_workflow_digest"])
                self.assertEqual(len(calls), 3)
                self.assertEqual(replay_staged_workflow(store, run_id=run_id)["new_model_calls"], 0)

    def test_legacy_staged_receipt_holds_without_replacement_or_migration(self) -> None:
        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())
        calls = []
        args = dict(repository=repo, base_commit=base, config=_config(), task=_task(), run_id=run_id,
                    operation_key="legacy-interrupted", max_repairs=0, stage_executor=_make_executor(calls))

        def stop(event, entry):
            if event == "after_result_before_receipt:ImplementationPlanner":
                raise _InjectedCrash("result saved")

        with Store(self.root / "state") as store:
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(store, **args, _checkpoint_hook=stop)
            journal = store.setting(_ckpt_key(run_id))
            journal.pop("completion_bindings", None)
            stage = journal["stages"]["plan"]
            self.assertEqual(stage["acknowledgment_state"], "receipt_staged")
            for key in ("input_fingerprint", "finish_reason", "completion_digest"):
                stage.pop(key, None)
            original = store.get_blob(stage["wire_blob_sha"])
            # Prior workflows also predate the budget in the effective workflow digest.
            for fingerprint in (journal["effective_workflow_digest"], "a" * 64):
                journal["effective_workflow_digest"] = fingerprint
                store.set_setting(_ckpt_key(run_id), journal)
                held = reconcile_staged_workflow(store, **args)
                self.assertEqual(held["state"], "held")
                self.assertEqual(held["reason"], "legacy_stage_completion_unrecorded")
                self.assertIn("original CodeSensei version", held["message"])
                self.assertEqual(held["new_model_calls"], 0)
                self.assertEqual(len(calls), 1)
                self.assertEqual(store.setting(_ckpt_key(run_id)), journal)
                self.assertEqual(store.get_blob(stage["wire_blob_sha"]), original)

    def test_saved_review_stays_replayable_after_sanitized_check_diagnostics(self):
        repo, base = _init_repo(self.root)
        task = _task()
        check = task["checks"][0]
        check["repair_evidence"] = "sensei.code.assertion-failure/1.0"
        check["command"] = [sys.executable, "-B", "-c",
                            "import json; print(json.dumps(dict(schema='sensei.code.assertion-failure/1.0', "
                            "check_id='chk-greet', outcome_ids=['C1'], expected='old', "
                            "observed='observation'+chr(64)+'example.invalid'))); raise SystemExit(1)"]
        calls = []
        execute = _make_executor(calls)

        def executor(**kwargs):
            response = execute(**kwargs)
            if kwargs["stage"] == "Coder":
                response["output"]["changes"][0]["content"] += "# review" + chr(64) + "example.invalid\n"
            return response

        def stop(event, entry):
            if event == "after_result_before_receipt:SelfReviewer":
                raise _InjectedCrash("review saved")

        args = dict(repository=repo, base_commit=base, config=_config(), task=task, run_id=str(uuid.uuid4()),
                    operation_key="diagnostic-replay", max_repairs=0, stage_executor=executor)
        with Store(self.root / "state") as store:
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(store, **args, _checkpoint_hook=stop)
            stages = store.setting(_ckpt_key(args["run_id"]))["stages"]
            saved_review = stages["self-review:0"]
            self.assertEqual(saved_review["acknowledgment_state"], "receipt_staged")
            checks = stages["checks:0"]
            meta = json.loads(store.get_blob(checks["checks_blob_sha"]))["candidate_check_meta"]["chk-greet"]
            self.assertEqual(meta["reason"], "assertion_report")
            self.assertNotIn(b"example.invalid", store.get_blob(meta["diagnostic_sha256"]))
            with mock.patch("code_sensei.staged_runner._run_independent_checks_with_diagnostics") as repeated:
                receipt = reconcile_staged_workflow(store, **args)
                repeated.assert_not_called()
            restored = store.setting(_ckpt_key(args["run_id"]))["stages"]["self-review:0"]
            self.assertEqual(restored["acknowledgment_state"], "acknowledged")
            for key in ("wire_blob_sha", "input_fingerprint", "completion_digest", "finish_reason"):
                self.assertEqual(receipt["stage_completions"]["self-review:0"][key], saved_review[key])
            self.assertTrue(receipt["reconciled"])
            self.assertEqual(receipt["status"], "rejected")
            self.assertEqual(receipt["repair_trigger"], "independent_check_failure")
            self.assertEqual(receipt["integrity_receipt"]["status"], "rejected")
            self.assertEqual([(c["check_id"], c["status"]) for c in receipt["candidate_checks"]],
                             [("chk-greet", "failed")])
            self.assertEqual(receipt["new_model_calls"], 0)
            self.assertFalse(receipt["verified_pass"])
            self.assertEqual([item["stage"] for item in calls], ["ImplementationPlanner", "Coder", "SelfReviewer"])

    def test_provider_deadlines_do_not_change_base_or_candidate_check_timeouts(self) -> None:
        from code_sensei import staged_runner
        repo, base = _init_repo(self.root)
        with Store(self.root / "state") as store:
            for source, overrides, env, check_timeout in (
                ("invocation", {"timeout_seconds": 30}, {}, None),
                ("env", {}, {"SENSEI_CODE_TIMEOUT_SECONDS": "30"}, None),
                ("task", {"timeout_seconds": 30}, {}, 45),
            ):
                with self.subTest(source=source), mock.patch.dict(os.environ, env, clear=False):
                    executor = mock.Mock(side_effect=_make_executor([]))
                    task = {**_task(), "run_base_checks": True}
                    if check_timeout is not None:
                        task["check_timeout_seconds"] = check_timeout
                    run_id = str(uuid.uuid4())
                    with mock.patch.object(staged_runner, "run_bounded", wraps=staged_runner.run_bounded) as run:
                        run_staged_workflow(store, repository=repo, base_commit=base, config=_config(), task=task,
                                            run_id=run_id, operation_key=f"separate-{source}", max_repairs=0,
                                            stage_executor=executor, invocation=overrides)
                    saved = store.setting(_ckpt_key(run_id))["stages"]["checks:0"]
                    self.assertEqual(saved["checks_spec_digest"], digest(
                        {"checks": staged_runner._normalize_checks(task["checks"]),
                         "timeout_seconds": check_timeout or 300}, exclude_digest=False))
                    self.assertEqual([c.kwargs["timeout_seconds"] for c in run.call_args_list],
                                     [check_timeout or 300] * 2)
                    self.assertEqual([c.kwargs["route"]["budget"]["timeout_seconds"]["effective"]
                                      for c in executor.call_args_list], [30, 30, 30])

    def test_all_six_interruption_points_and_double_replay(self) -> None:
        # 1. Crash BEFORE model launch (intent_committed, dispatched=False) -> eligible to complete once.
        repo1, base1 = _init_repo(self.root)
        run1 = str(uuid.uuid4())
        op1 = "op-before-launch"
        ws1 = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/app", native_run_id=run1, subject_ref=self.subject_ref)
        calls1: list[dict] = []
        marker1 = self.root / "chk1.count"
        with Store(ws1["state_dir"]) as st1:
            def crash_before(ev: str, _entry: dict) -> None:
                if ev == "before_launch:ImplementationPlanner":
                    raise _InjectedCrash("before_launch")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st1, repository=repo1, base_commit=base1, config=_config(), task=_task(check_marker=marker1),
                    run_id=run1, operation_key=op1, max_repairs=0, stage_executor=_make_executor(calls1),
                    sensei_dir=self.ws_root, workspace_run_namespace=ws1["run_namespace"],
                    _checkpoint_hook=crash_before,
                )
            self.assertEqual(len(calls1), 0)
            res1 = reconcile_staged_workflow(
                st1, run_id=run1, repository=repo1, base_commit=base1, config=_config(), task=_task(check_marker=marker1),
                operation_key=op1, max_repairs=0, stage_executor=_make_executor(calls1),
                sensei_dir=self.ws_root, workspace_run_namespace=ws1["run_namespace"],
            )
            self.assertTrue(res1["verified_pass"])
            self.assertEqual(len(calls1), 3)  # plan + coder + sr exactly once
            self.assertEqual(int(marker1.read_text()), 1)
            # Replay twice -> zero additional calls/checks/handoffs.
            r1a = replay_staged_workflow(st1, run_id=run1)
            r1b = replay_staged_workflow(st1, run_id=run1)
            self.assertTrue(r1a["replayed"] and r1b["replayed"])
            self.assertEqual(r1a["new_model_calls"], 0)
            self.assertEqual(r1b["new_model_calls"], 0)
            self.assertEqual(r1a["handoff"]["digest"], res1["handoff"]["digest"])
            self.assertEqual(r1b["handoff"]["digest"], res1["handoff"]["digest"])
            self.assertEqual(len(calls1), 3)
            self.assertEqual(int(marker1.read_text()), 1)

        # 2. Crash AFTER provider launch intent BEFORE result -> MUST HOLD (never blindly redispatch).
        repo2, base2 = _init_repo(self.root)
        run2 = str(uuid.uuid4())
        op2 = "op-after-launch"
        ws2 = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/app", native_run_id=run2, subject_ref=self.subject_ref)
        calls2: list[dict] = []
        with Store(ws2["state_dir"]) as st2:
            def crash_after_launch(ev: str, _entry: dict) -> None:
                if ev == "after_launch_intent:Coder":
                    raise _InjectedCrash("after_launch")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st2, repository=repo2, base_commit=base2, config=_config(), task=_task(),
                    run_id=run2, operation_key=op2, max_repairs=0, stage_executor=_make_executor(calls2),
                    sensei_dir=self.ws_root, workspace_run_namespace=ws2["run_namespace"],
                    _checkpoint_hook=crash_after_launch,
                )
            calls_before = len(calls2)
            held = reconcile_staged_workflow(
                st2, run_id=run2, repository=repo2, base_commit=base2, config=_config(), task=_task(),
                operation_key=op2, max_repairs=0, stage_executor=_make_executor(calls2),
                sensei_dir=self.ws_root, workspace_run_namespace=ws2["run_namespace"],
            )
            self.assertEqual(held["state"], "held")
            self.assertEqual(held["acknowledgment_state"], "unknown")
            self.assertEqual(held["next_safe_action"], "hold")
            self.assertEqual(held["new_model_calls"], 0)
            self.assertEqual(len(calls2), calls_before)  # zero blind retry!

        # 3. Crash AFTER result BEFORE durable receipt -> reconciles persisted wire blob (0 new calls for Coder).
        repo3, base3 = _init_repo(self.root)
        run3 = str(uuid.uuid4())
        op3 = "op-after-result"
        ws3 = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/app", native_run_id=run3, subject_ref=self.subject_ref)
        calls3: list[dict] = []
        with Store(ws3["state_dir"]) as st3:
            def crash_after_result(ev: str, _entry: dict) -> None:
                if ev == "after_result_before_receipt:Coder":
                    raise _InjectedCrash("after_result")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st3, repository=repo3, base_commit=base3, config=_config(), task=_task(),
                    run_id=run3, operation_key=op3, max_repairs=0, stage_executor=_make_executor(calls3),
                    _checkpoint_hook=crash_after_result,
                )
            self.assertEqual(len(calls3), 2)  # plan + coder
            res3 = reconcile_staged_workflow(
                st3, run_id=run3, repository=repo3, base_commit=base3, config=_config(), task=_task(),
                operation_key=op3, max_repairs=0, stage_executor=_make_executor(calls3),
            )
            self.assertTrue(res3["verified_pass"])
            self.assertEqual(len(calls3), 3)  # ONLY SelfReviewer ran; plan & coder reused!
            self.assertEqual(res3["new_model_calls"], 1)

        # 4 & 5 & 6. Crash AFTER candidate freeze/checks/build/handoff before status -> ZERO duplicate calls/checks/commits/builds/handoffs.
        repo4, base4 = _init_repo(self.root)
        run4 = str(uuid.uuid4())
        op4 = "op-after-handoff"
        ws4 = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/app", native_run_id=run4, subject_ref=self.subject_ref)
        calls4: list[dict] = []
        marker4 = self.root / "chk4.count"
        with Store(ws4["state_dir"]) as st4:
            def crash_after_handoff(ev: str, _entry: dict) -> None:
                if ev == "after_handoff_before_status":
                    raise _InjectedCrash("after_handoff")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st4, repository=repo4, base_commit=base4, config=_config(),
                    task=_task(check_marker=marker4),
                    run_id=run4, operation_key=op4, max_repairs=0, stage_executor=_make_executor(calls4),
                    sensei_dir=self.ws_root, workspace_run_namespace=ws4["run_namespace"],
                    _checkpoint_hook=crash_after_handoff,
                )
            self.assertEqual(len(calls4), 3)
            self.assertEqual(int(marker4.read_text()), 1)
            orig_journal = st4.setting(_ckpt_key(run4))
            orig_cand = orig_journal["stages"]["candidate-freeze:0"]["candidate_commit"]
            orig_handoff = orig_journal["stages"]["handoff"]["handoff_digest"]

            res4 = reconcile_staged_workflow(
                st4, run_id=run4, repository=repo4, base_commit=base4, config=_config(),
                task=_task(check_marker=marker4),
                operation_key=op4, max_repairs=0, stage_executor=_make_executor(calls4),
                sensei_dir=self.ws_root, workspace_run_namespace=ws4["run_namespace"],
            )
            self.assertTrue(res4["verified_pass"])
            self.assertEqual(res4["new_model_calls"], 0)
            self.assertEqual(res4["new_checks"], 0)
            self.assertEqual(res4["new_candidate_commits"], 0)
            self.assertEqual(res4["new_builds"], 0)
            self.assertEqual(res4["new_handoffs"], 0)
            self.assertEqual(len(calls4), 3)
            self.assertEqual(int(marker4.read_text()), 1)
            self.assertEqual(res4["subject"]["candidate_commit"], orig_cand)
            self.assertEqual(res4["handoff"]["digest"], orig_handoff)

            # Double replay confirms zero additional effects.
            for _ in range(2):
                rep = replay_staged_workflow(st4, run_id=run4)
                self.assertEqual(rep["new_model_calls"], 0)
                self.assertEqual(rep["handoff"]["digest"], orig_handoff)
            self.assertEqual(len(calls4), 3)
            self.assertEqual(int(marker4.read_text()), 1)

    def test_changed_subject_authority_and_corrupt_blob_hold(self) -> None:
        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())
        op_key = "op-neg-controls"
        ws = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/app", native_run_id=run_id, subject_ref=self.subject_ref)
        calls: list[dict] = []
        with Store(ws["state_dir"]) as st:
            def crash_after_plan(ev: str, _entry: dict) -> None:
                if ev == "after_result_before_receipt:ImplementationPlanner":
                    raise _InjectedCrash("after_plan")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st, repository=repo, base_commit=base, config=_config(), task=_task(),
                    run_id=run_id, operation_key=op_key, max_repairs=0, stage_executor=_make_executor(calls),
                    authority_digest="a" * 64,
                    _checkpoint_hook=crash_after_plan,
                )
            # Changed authority -> held with 0 calls.
            held_auth = reconcile_staged_workflow(
                st, run_id=run_id, repository=repo, base_commit=base, config=_config(), task=_task(),
                operation_key=op_key, max_repairs=0, stage_executor=_make_executor(calls),
                authority_digest="b" * 64,
            )
            self.assertEqual(held_auth["state"], "held")
            self.assertEqual(held_auth["reason"], "subject_or_authority_changed")
            self.assertEqual(len(calls), 1)

            # Corrupt persisted wire blob -> held with 0 calls.
            journal = st.setting(_ckpt_key(run_id))
            blob_sha = journal["stages"]["plan"]["wire_blob_sha"]
            blob_path = st.blob_root / blob_sha
            blob_path.chmod(0o600)
            blob_path.write_bytes(b"corrupted-bytes")
            held_corrupt = reconcile_staged_workflow(
                st, run_id=run_id, repository=repo, base_commit=base, config=_config(), task=_task(),
                operation_key=op_key, max_repairs=0, stage_executor=_make_executor(calls),
                authority_digest="a" * 64,
            )
            self.assertEqual(held_corrupt["state"], "held")
            self.assertEqual(held_corrupt["next_safe_action"], "hold")
            self.assertEqual(held_corrupt["reason"], "blob_integrity")
            self.assertEqual(len(calls), 1)

    def test_backup_readonly_replica_vs_secondary_runner_writer_and_rebuild(self) -> None:
        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())
        op_key = "op-backup-recovery"
        ws = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/app", native_run_id=run_id, subject_ref=self.subject_ref)
        calls: list[dict] = []
        with Store(ws["state_dir"]) as st:
            orig_uuid_sha = hashlib.sha256(st.store_uuid.encode()).hexdigest()
            res = run_staged_workflow(
                st, repository=repo, base_commit=base, config=_config(), task=_task(),
                run_id=run_id, operation_key=op_key, max_repairs=0, stage_executor=_make_executor(calls),
                sensei_dir=self.ws_root, workspace_run_namespace=ws["run_namespace"],
            )
            self.assertTrue(res["verified_pass"])

        # Record immutable redacted snapshot (design).
        snap = wsc.record_snapshot(
            ws["run_dir"],
            kind="design",
            record_id="DES-1",
            revision=1,
            payload={"summary": "Update greet return value"},
            provenance="operator_supplied",
            title="Design v1",
        )
        self.assertFalse(snap["snapshot"]["mutates_native_authority"])

        # Delete derived status/ and rebuild deterministically; missing peers are absent (not failed).
        status_dir = Path(ws["run_dir"]) / "status"
        shutil.rmtree(status_dir)
        rebuilt1 = wsc.rebuild_code_derived_status(self.ws_root, write_to_run_dir=ws["run_dir"])
        rebuilt2 = wsc.rebuild_code_derived_status(self.ws_root, write_to_run_dir=ws["run_dir"])
        self.assertEqual(rebuilt1, rebuilt2)
        self.assertFalse(rebuilt1["authoritative"])
        self.assertTrue(rebuilt1["disposable"])
        self.assertFalse(rebuilt1["dispatch_authority"])
        for peer in ("manager-sensei", "review-sensei", "qa-sensei"):
            self.assertEqual(rebuilt1["products"][peer]["presence"], "absent")
            self.assertFalse(rebuilt1["products"][peer]["failed_gate"])

        # Secret leak in snapshot fails closed.
        with self.assertRaises(CodeSenseiError) as ctx_sec:
            wsc.record_snapshot(
                ws["run_dir"],
                kind="story",
                record_id="S-leak",
                revision=1,
                payload={"note": "leaked sk-1234567890abcdefghijklmnop"},
                provenance="test",
            )
        self.assertEqual(ctx_sec.exception.code, "secret_leak_detected")

        # Quiescent backup -> read-only replica (inspect OK, writer refused!).
        backup_dir = self.root / "backup-1"
        bmeta = wsc.backup_code_workspace_run(self.ws_root, run_namespace=ws["run_namespace"], destination=backup_dir)
        self.assertEqual(bmeta["sidecars_present"], [])

        replica_root = self.root / "replica-ws"
        rep = wsc.import_readonly_code_replica(backup_dir, replica_root, expected_backup_digest=bmeta["native_backup_digest"])
        self.assertEqual(rep["authority_mode"], "read_only_replica")
        self.assertEqual(rep["writer_eligibility"], "inspect_only")
        insp = wsc.inspect_code_workspace_run(replica_root, run_namespace=ws["run_namespace"])
        self.assertFalse(insp["claims_are_evidence"])
        self.assertFalse(insp["delivery_authorized"])
        with self.assertRaises(CodeSenseiError) as ctx_ro:
            wsc.require_writer_eligible(replica_root, run_namespace=ws["run_namespace"])
        self.assertEqual(ctx_ro.exception.code, "readonly_copy_cannot_write")
        with self.assertRaises(CodeSenseiError) as ctx_ro2:
            wsc.attach_secondary_runner_writer(
                replica_root,
                run_namespace=ws["run_namespace"],
                storage_backend={"kind": "hosted_durable_private", "durable_across_job_loss": True, "single_writer_fenced": True, "authoritative_eligible": True},
                expected_store_uuid_sha256=orig_uuid_sha,
                expected_subject_ref=self.subject_ref,
                writer_authorized=True,
            )
        self.assertEqual(ctx_ro2.exception.code, "readonly_copy_cannot_write")

        # Hosted secondary-runner backend controls:
        # 1. actions_cache forbidden
        with self.assertRaises(CodeSenseiError) as ctx_cache:
            wsc.attach_secondary_runner_writer(
                self.ws_root,
                run_namespace=ws["run_namespace"],
                storage_backend={"kind": "actions_cache", "durable_across_job_loss": False, "single_writer_fenced": False, "authoritative_eligible": True},
                expected_store_uuid_sha256=orig_uuid_sha,
                expected_subject_ref=self.subject_ref,
                writer_authorized=True,
            )
        self.assertEqual(ctx_cache.exception.code, "unsupported_storage_backend")
        # 2. unavailable durable backend -> held
        unavail = wsc.attach_secondary_runner_writer(
            self.ws_root,
            run_namespace=ws["run_namespace"],
            storage_backend={"kind": "unavailable", "durable_across_job_loss": False, "single_writer_fenced": False, "authoritative_eligible": False},
            expected_store_uuid_sha256=orig_uuid_sha,
            expected_subject_ref=self.subject_ref,
            writer_authorized=True,
        )
        self.assertFalse(unavail["eligible"])
        self.assertEqual(unavail["state"], "held")
        self.assertEqual(unavail["reason"], "durable_backend_unavailable")
        # 3. upgrading a local_private_fs manifest to hosted_durable_private is refused
        with self.assertRaises(CodeSenseiError) as ctx_upg:
            wsc.attach_secondary_runner_writer(
                self.ws_root,
                run_namespace=ws["run_namespace"],
                storage_backend={"kind": "hosted_durable_private", "durable_across_job_loss": True, "single_writer_fenced": True, "authoritative_eligible": True, "backend_ref": "private-bucket:cs-139"},
                expected_store_uuid_sha256=orig_uuid_sha,
                expected_subject_ref=self.subject_ref,
                writer_authorized=True,
            )
        self.assertEqual(ctx_upg.exception.code, "unsupported_storage_backend")
        # 4. qualified hosted_durable_private run with matching manifest & original identity -> eligible
        hosted_backend = {"kind": "hosted_durable_private", "durable_across_job_loss": True, "single_writer_fenced": True, "authoritative_eligible": True, "backend_ref": "private-bucket:cs-139"}
        run_h = str(uuid.uuid4())
        ws_h = wsc.init_code_run_workspace(
            self.ws_root,
            repository_id="github:demo/app-hosted",
            native_run_id=run_h,
            subject_ref=self.subject_ref,
            storage_backend=hosted_backend,
        )
        with Store(ws_h["state_dir"]) as st_h:
            hosted_uuid_sha = hashlib.sha256(st_h.store_uuid.encode()).hexdigest()
        ok_sec = wsc.attach_secondary_runner_writer(
            self.ws_root,
            run_namespace=ws_h["run_namespace"],
            storage_backend=hosted_backend,
            expected_store_uuid_sha256=hosted_uuid_sha,
            expected_subject_ref=self.subject_ref,
            writer_authorized=True,
        )
        self.assertTrue(ok_sec["eligible"])
        self.assertEqual(ok_sec["state"], "writer_eligible")
        self.assertEqual(ok_sec["store_uuid_sha256"], hosted_uuid_sha)
        self.assertEqual(ok_sec["fence_generation"], 1)
        tok1 = ok_sec["fence_token"]
        self.assertTrue(tok1)
        # Second un-tokenized attach is held by active fence; matching token succeeds; release clears it.
        held_fence = wsc.attach_secondary_runner_writer(
            self.ws_root,
            run_namespace=ws_h["run_namespace"],
            storage_backend=hosted_backend,
            expected_store_uuid_sha256=hosted_uuid_sha,
            expected_subject_ref=self.subject_ref,
            writer_authorized=True,
        )
        self.assertFalse(held_fence["eligible"])
        self.assertEqual(held_fence["reason"], "concurrent_writer_active")
        renewed = wsc.attach_secondary_runner_writer(
            self.ws_root,
            run_namespace=ws_h["run_namespace"],
            storage_backend=hosted_backend,
            expected_store_uuid_sha256=hosted_uuid_sha,
            expected_subject_ref=self.subject_ref,
            writer_authorized=True,
            expected_fence_token=tok1,
        )
        self.assertTrue(renewed["eligible"])
        self.assertEqual(renewed["fence_generation"], 2)
        with self.assertRaises(CodeSenseiError) as ctx_tok:
            wsc.release_secondary_runner_fence(self.ws_root, run_namespace=ws_h["run_namespace"], fence_token="wrong-token")
        self.assertEqual(ctx_tok.exception.code, "fence_token_mismatch")
        rel = wsc.release_secondary_runner_fence(self.ws_root, run_namespace=ws_h["run_namespace"], fence_token=renewed["fence_token"])
        self.assertTrue(rel["released"])
        re_acq = wsc.attach_secondary_runner_writer(
            self.ws_root,
            run_namespace=ws_h["run_namespace"],
            storage_backend=hosted_backend,
            expected_store_uuid_sha256=hosted_uuid_sha,
            expected_subject_ref=self.subject_ref,
            writer_authorized=True,
        )
        self.assertTrue(re_acq["eligible"])
        self.assertEqual(re_acq["fence_generation"], 3)

        # Exporting into a read_only_replica fails closed.
        with self.assertRaises(CodeSenseiError) as ctx_ro_exp:
            wsc.export_code_run_to_workspace(replica_root, run_namespace=ws["run_namespace"])
        self.assertEqual(ctx_ro_exp.exception.code, "readonly_copy_cannot_write")

        # 5. unavailable manifest backend -> held_requires_reconcile & require_writer_eligible refuses
        run_u = str(uuid.uuid4())
        ws_u = wsc.init_code_run_workspace(
            self.ws_root,
            repository_id="github:demo/app-unavail",
            native_run_id=run_u,
            subject_ref=self.subject_ref,
            storage_backend={"kind": "unavailable", "durable_across_job_loss": False, "single_writer_fenced": False, "authoritative_eligible": False},
        )
        self.assertEqual(ws_u["manifest"]["writer_eligibility"], "held_requires_reconcile")
        with self.assertRaises(CodeSenseiError) as ctx_unavail_wr:
            wsc.require_writer_eligible(self.ws_root, run_namespace=ws_u["run_namespace"])
        self.assertEqual(ctx_unavail_wr.exception.code, "unsupported_storage_backend")

        # 6. adopted_native on local_private_fs is writer-eligible when not held/read-only
        legacy_dir = self.root / "legacy-eligible"
        with Store(legacy_dir):
            pass
        ws_ad = wsc.init_code_run_workspace(
            self.ws_root,
            repository_id="github:demo/app-adopted",
            native_run_id=str(uuid.uuid4()),
            subject_ref=self.subject_ref,
            adopt_state_dir=legacy_dir,
        )
        self.assertEqual(ws_ad["manifest"]["authority_mode"], "adopted_native")
        self.assertEqual(wsc.require_writer_eligible(self.ws_root, run_namespace=ws_ad["run_namespace"])["authority_mode"], "adopted_native")

        # 7. writer_eligibility == held_requires_reconcile on local_private_fs refuses writer_not_eligible
        mpath = Path(ws_ad["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        mdoc = json.loads(mpath.read_text(encoding="utf-8"))
        mdoc["writer_eligibility"] = "held_requires_reconcile"
        mpath.write_text(json.dumps(mdoc), encoding="utf-8")
        with self.assertRaises(CodeSenseiError) as ctx_held_wr:
            wsc.require_writer_eligible(self.ws_root, run_namespace=ws_ad["run_namespace"])
        self.assertEqual(ctx_held_wr.exception.code, "writer_not_eligible")

    def test_cli_workspace_end_to_end(self) -> None:
        rc_cap, out_cap = _run_cli("--json", "workspace", "capabilities")
        self.assertEqual(rc_cap, 0)
        self.assertEqual(out_cap["data"]["product"], "code-sensei")
        self.assertTrue(out_cap["data"]["supports_standalone_without_peers"])

        run_id = str(uuid.uuid4())
        rc_init, out_init = _run_cli(
            "--sensei-dir", str(self.ws_root),
            "--json",
            "workspace", "init",
            "--repository-id", "github:demo/cli",
            "--run-id", run_id,
            "--subject-ref", self.subject_ref,
        )
        self.assertEqual(rc_init, 0)
        ns = out_init["data"]["run_namespace"]

        rc_exp, out_exp = _run_cli(
            "--sensei-dir", str(self.ws_root),
            "--json",
            "workspace", "export",
            "--run-namespace", ns,
        )
        self.assertEqual(rc_exp, 0)
        self.assertGreaterEqual(out_exp["data"]["checkpoints_written"], 1)

        rc_ins, out_ins = _run_cli(
            "--sensei-dir", str(self.ws_root),
            "--json",
            "workspace", "inspect",
            "--run-namespace", ns,
        )
        self.assertEqual(rc_ins, 0)
        self.assertEqual(out_ins["data"]["run_namespace"], ns)
        self.assertFalse(out_ins["data"]["claims_are_evidence"])

    def test_required_build_interruption_reconciles_without_duplicate_build(self) -> None:
        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())
        op_key = "op-build-int"
        build_marker = self.root / "build.count"
        ws = wsc.init_code_run_workspace(
            self.ws_root, repository_id="github:demo/build", native_run_id=run_id, subject_ref=self.subject_ref
        )
        task_def = _task(check_marker=build_marker, build_mode="required")
        # Separate check marker so build counter counts ONLY builds.
        check_marker = self.root / "chk-build.count"
        task_def["checks"][0]["command"] = [
            sys.executable,
            "-c",
            f"import pathlib, app; p=pathlib.Path({str(check_marker)!r}); "
            "p.write_text(str(int(p.read_text())+1) if p.exists() else '1'); "
            "assert app.greet() == 'new'",
        ]
        calls: list[dict] = []
        with Store(ws["state_dir"]) as st:
            def crash_after_build(ev: str, _entry: dict) -> None:
                if ev == "after_build_before_ack":
                    raise _InjectedCrash("after_build")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st, repository=repo, base_commit=base, config=_config(), task=task_def,
                    run_id=run_id, operation_key=op_key, max_repairs=0, stage_executor=_make_executor(calls),
                    sensei_dir=self.ws_root, workspace_run_namespace=ws["run_namespace"],
                    _checkpoint_hook=crash_after_build,
                )
            self.assertEqual(int(build_marker.read_text()), 1)
            self.assertEqual(int(check_marker.read_text()), 1)
            orig_br = st.setting(_ckpt_key(run_id))["stages"]["build-receipt"]["build_receipt_id"]
            self.assertTrue(orig_br.startswith("br-"))

            res = reconcile_staged_workflow(
                st, run_id=run_id, repository=repo, base_commit=base, config=_config(), task=task_def,
                operation_key=op_key, max_repairs=0, stage_executor=_make_executor(calls),
                sensei_dir=self.ws_root, workspace_run_namespace=ws["run_namespace"],
            )
            self.assertTrue(res["verified_pass"])
            self.assertEqual(res["build_receipt"]["receipt_id"], orig_br)
            self.assertEqual(res["new_builds"], 0)
            self.assertEqual(res["new_checks"], 0)
            self.assertEqual(res["new_model_calls"], 0)
            self.assertEqual(int(build_marker.read_text()), 1)
            self.assertEqual(int(check_marker.read_text()), 1)
            self.assertEqual(len(calls), 3)

            # Double replay keeps exact receipt and zero new builds/checks/calls.
            for _ in range(2):
                rep = replay_staged_workflow(st, run_id=run_id)
                self.assertEqual(rep["build_receipt"]["receipt_id"], orig_br)
                self.assertEqual(rep["new_model_calls"], 0)
            self.assertEqual(int(build_marker.read_text()), 1)
            self.assertEqual(int(check_marker.read_text()), 1)

    def test_original_status_probe_not_sent_and_completed(self) -> None:
        # Case A: probe proves not_sent -> single original launch completes.
        repo_a, base_a = _init_repo(self.root)
        run_a = str(uuid.uuid4())
        ws_a = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/probe-a", native_run_id=run_a, subject_ref=self.subject_ref)
        calls_a: list[dict] = []
        with Store(ws_a["state_dir"]) as st_a:
            def crash_launch(ev: str, _entry: dict) -> None:
                if ev == "after_launch_intent:ImplementationPlanner":
                    raise _InjectedCrash("launch")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_a, repository=repo_a, base_commit=base_a, config=_config(), task=_task(),
                    run_id=run_a, operation_key="op-probe-a", max_repairs=0, stage_executor=_make_executor(calls_a),
                    _checkpoint_hook=crash_launch,
                )
            self.assertEqual(len(calls_a), 0)
            res_a = reconcile_staged_workflow(
                st_a, run_id=run_a, repository=repo_a, base_commit=base_a, config=_config(), task=_task(),
                operation_key="op-probe-a", max_repairs=0, stage_executor=_make_executor(calls_a),
                original_status_probe=lambda stage, _entry: {"status": "not_sent"} if stage == "plan" else {"status": "unknown"},
            )
            self.assertTrue(res_a["verified_pass"])
            self.assertEqual(len(calls_a), 3)

        # Case B: probe returns completed original output -> 0 new planner calls!
        repo_b, base_b = _init_repo(self.root)
        run_b = str(uuid.uuid4())
        ws_b = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/probe-b", native_run_id=run_b, subject_ref=self.subject_ref)
        calls_b: list[dict] = []
        with Store(ws_b["state_dir"]) as st_b:
            def crash_launch_b(ev: str, _entry: dict) -> None:
                if ev == "after_launch_intent:ImplementationPlanner":
                    raise _InjectedCrash("launch")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_b, repository=repo_b, base_commit=base_b, config=_config(), task=_task(),
                    run_id=run_b, operation_key="op-probe-b", max_repairs=0, stage_executor=_make_executor(calls_b),
                    _checkpoint_hook=crash_launch_b,
                )
            resolved_plan = {
                "status": "completed",
                "output": {
                    "summary": "Recovered original planner result.",
                    "steps": [{"step_id": "step-1", "order": 1, "description": "Update greet", "target_paths": ["app.py"], "verification_checks": ["chk-greet"]}],
                    "scope_summary": ["app.py"],
                    "risks": [],
                },
                "observed_route": {"provider": "claude-code", "model": "sonnet"},
                "usage_cost": {"provider": "claude-code", "usage": {"input_tokens": 10, "output_tokens": 5}},
                "finish_reason": "structured_output.tool_use",
                "calls": 1,
            }
            res_b = reconcile_staged_workflow(
                st_b, run_id=run_b, repository=repo_b, base_commit=base_b, config=_config(), task=_task(),
                operation_key="op-probe-b", max_repairs=0, stage_executor=_make_executor(calls_b),
                original_status_probe=lambda stage, _entry: {**resolved_plan, "native_operation_id": _entry["native_operation_id"]} if stage == "plan" else {"status": "unknown"},
            )
            self.assertTrue(res_b["verified_pass"])
            self.assertEqual([c["stage"] for c in calls_b], ["Coder", "SelfReviewer"])
            self.assertEqual(res_b["new_model_calls"], 2)

            # Bare tool_use must still be rejected by reconciliation probe validation.
            repo_c, base_c = _init_repo(self.root)
            run_c = str(uuid.uuid4())
            ws_c = wsc.init_code_run_workspace(
                self.ws_root, repository_id="github:demo/probe-c", native_run_id=run_c,
                subject_ref=self.subject_ref,
            )
            with Store(ws_c["state_dir"]) as st_c:
                def crash_launch_c(ev: str, _entry: dict) -> None:
                    if ev == "after_launch_intent:ImplementationPlanner":
                        raise _InjectedCrash("launch")
                with self.assertRaises(_InjectedCrash):
                    run_staged_workflow(
                        st_c, repository=repo_c, base_commit=base_c, config=_config(), task=_task(),
                        run_id=run_c, operation_key="op-probe-c", max_repairs=0, stage_executor=_make_executor([]),
                        _checkpoint_hook=crash_launch_c,
                    )
                held_c = reconcile_staged_workflow(
                    st_c, run_id=run_c, repository=repo_c, base_commit=base_c, config=_config(), task=_task(),
                    operation_key="op-probe-c", max_repairs=0, stage_executor=_make_executor([]),
                    original_status_probe=lambda stage, _entry: {
                        **resolved_plan, "finish_reason": "tool_use", "native_operation_id": _entry["native_operation_id"],
                    } if stage == "plan" else {"status": "unknown"},
                )
                self.assertEqual(held_c["state"], "held")
                self.assertEqual(held_c["reason"], "probe_output_invalid")

    def test_concurrent_writer_and_provider_run_hold_controls(self) -> None:
        hosted_backend = {"kind": "hosted_durable_private", "durable_across_job_loss": True, "single_writer_fenced": True, "authoritative_eligible": True, "backend_ref": "private-bucket:cs-139"}
        run_id = str(uuid.uuid4())
        ws = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/lock", native_run_id=run_id, subject_ref=self.subject_ref, storage_backend=hosted_backend)
        with Store(ws["state_dir"]) as st:
            uuid_sha = hashlib.sha256(st.store_uuid.encode()).hexdigest()
            # Simulate active dispatch guard held by another writer.
            with st.guard(run_id, "dispatch"):
                held = wsc.attach_secondary_runner_writer(
                    self.ws_root,
                    run_namespace=ws["run_namespace"],
                    storage_backend=hosted_backend,
                    expected_store_uuid_sha256=uuid_sha,
                    expected_subject_ref=self.subject_ref,
                    writer_authorized=True,
                )
            self.assertFalse(held["eligible"])
            self.assertEqual(held["state"], "held")
            self.assertEqual(held["reason"], "concurrent_writer_active")

            # Unresolved provider-run:<id> exports as hold / unknown.
            st.set_setting(
                "provider-run:" + run_id,
                {"format": "configured-provider-run/1", "state": "blocked", "revision": 2, "at": "2026-12-26T00:00:00Z"},
            )
            wsc.export_code_run_to_workspace(self.ws_root, run_namespace=ws["run_namespace"], store=st)
        insp = wsc.inspect_code_workspace_run(self.ws_root, run_namespace=ws["run_namespace"])
        self.assertEqual(insp["checkpoints"][0]["stage_id"], "code:attempt")
        self.assertEqual(insp["checkpoints"][0]["acknowledgment_state"], "unknown")
        self.assertEqual(insp["checkpoints"][0]["next_safe_action"], "hold")

        # Retired core workflow export is inspect_only.
        run_ret = str(uuid.uuid4())
        ws_ret = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/ret", native_run_id=run_ret, subject_ref=self.subject_ref, storage_backend=hosted_backend)
        with Store(ws_ret["state_dir"]) as st_ret:
            uuid_ret = hashlib.sha256(st_ret.store_uuid.encode()).hexdigest()
            fake_run = {
                "kind": "task_run",
                "run_id": run_ret,
                "state": "accepted",
                "revision": 3,
                "lease_generation": 2,
                "active_attempt_id": None,
                "attempts": [{"attempt_id": "att-1"}],
                "pending_effect_ids": [],
                "candidate": {"commit": "a" * 40, "tree": "b" * 40},
                "publication": None,
                "updated_at": "2026-12-26T00:00:00Z",
                "extensions": {"code-sensei:workspace_retirement": {"workspace_id": "w1", "generation": 2, "preserved": True}},
            }
            with mock.patch.object(Store, "run", return_value=fake_run), mock.patch.object(Store, "events", return_value=[]):
                wsc.export_code_run_to_workspace(self.ws_root, run_namespace=ws_ret["run_namespace"], store=st_ret)
                sec_ret = wsc.attach_secondary_runner_writer(
                    self.ws_root,
                    run_namespace=ws_ret["run_namespace"],
                    storage_backend=hosted_backend,
                    expected_store_uuid_sha256=uuid_ret,
                    expected_subject_ref=self.subject_ref,
                    writer_authorized=True,
                )
        self.assertFalse(sec_ret["eligible"])
        self.assertEqual(sec_ret["state"], "inspect_only")
        self.assertEqual(sec_ret["reason"], "retired_worktree")
        insp_ret = wsc.inspect_code_workspace_run(self.ws_root, run_namespace=ws_ret["run_namespace"])
        self.assertEqual(insp_ret["checkpoints"][0]["writer_eligibility"], "inspect_only")
        self.assertEqual(insp_ret["checkpoints"][0]["next_safe_action"], "inspect")

    def test_review_regressions_reconcile_and_workspace(self) -> None:
        # 1. Invalid original_status_probe output or omitted calls holds cleanly as probe_output_invalid.
        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())
        ws = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/reg-probe", native_run_id=run_id, subject_ref=self.subject_ref)
        calls: list[dict] = []
        with Store(ws["state_dir"]) as st:
            def crash_launch(ev: str, _entry: dict) -> None:
                if ev == "after_launch_intent:ImplementationPlanner":
                    raise _InjectedCrash("launch")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st, repository=repo, base_commit=base, config=_config(), task=_task(),
                    run_id=run_id, operation_key="op-reg-probe", max_repairs=0, stage_executor=_make_executor(calls),
                    _checkpoint_hook=crash_launch,
                )
            held_bad = reconcile_staged_workflow(
                st, run_id=run_id, repository=repo, base_commit=base, config=_config(), task=_task(),
                operation_key="op-reg-probe", max_repairs=0, stage_executor=_make_executor(calls),
                original_status_probe=lambda stage, _entry: {"status": "completed", "output": {"invalid": True}, "calls": 1} if stage == "plan" else {"status": "unknown"},
            )
            self.assertEqual(held_bad["state"], "held")
            self.assertEqual(held_bad["reason"], "probe_output_invalid")
            self.assertEqual(len(calls), 0)

            held_no_calls = reconcile_staged_workflow(
                st, run_id=run_id, repository=repo, base_commit=base, config=_config(), task=_task(),
                operation_key="op-reg-probe", max_repairs=0, stage_executor=_make_executor(calls),
                original_status_probe=lambda stage, _entry: {
                    "status": "completed",
                    "output": {
                        "summary": "s",
                        "steps": [{"step_id": "step-1", "order": 1, "description": "d", "target_paths": ["app.py"], "verification_checks": ["chk-greet"]}],
                        "scope_summary": ["app.py"],
                        "risks": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "sonnet"},
                    "usage_cost": {"provider": "claude-code", "usage": {"input_tokens": 1, "output_tokens": 1}},
                } if stage == "plan" else {"status": "unknown"},
            )
            self.assertEqual(held_no_calls["state"], "held")
            self.assertEqual(held_no_calls["reason"], "probe_output_invalid")
            self.assertEqual(len(calls), 0)

        # 2. Corrupt checks_blob_sha JSON shape holds with staged_checks_corrupt.
        repo_c, base_c = _init_repo(self.root)
        run_c = str(uuid.uuid4())
        ws_c = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/reg-checks", native_run_id=run_c, subject_ref=self.subject_ref)
        calls_c: list[dict] = []
        with Store(ws_c["state_dir"]) as st_c:
            def crash_after_checks(ev: str, _entry: dict) -> None:
                if ev == "after_checks":
                    raise _InjectedCrash("after_checks")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_c, repository=repo_c, base_commit=base_c, config=_config(), task=_task(),
                    run_id=run_c, operation_key="op-reg-checks", max_repairs=0, stage_executor=_make_executor(calls_c),
                    _checkpoint_hook=crash_after_checks,
                )
            bad_sha = st_c.put_blob(b'{"candidate_checks": []}', media_type="application/json")["sha256"]
            j = st_c.setting(_ckpt_key(run_c))
            j["stages"]["checks:0"]["checks_blob_sha"] = bad_sha
            st_c.set_setting(_ckpt_key(run_c), j)
            held_c = reconcile_staged_workflow(
                st_c, run_id=run_c, repository=repo_c, base_commit=base_c, config=_config(), task=_task(),
                operation_key="op-reg-checks", max_repairs=0, stage_executor=_make_executor(calls_c),
            )
            self.assertEqual(held_c["state"], "held")
            self.assertEqual(held_c["reason"], "staged_checks_corrupt")

        # 3. Candidate-freeze tree/diff mismatch fails closed.
        repo_t, base_t = _init_repo(self.root)
        run_t = str(uuid.uuid4())
        ws_t = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/reg-tree", native_run_id=run_t, subject_ref=self.subject_ref)
        calls_t: list[dict] = []
        with Store(ws_t["state_dir"]) as st_t:
            def crash_after_cand(ev: str, _entry: dict) -> None:
                if ev == "after_candidate_freeze":
                    raise _InjectedCrash("after_cand")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_t, repository=repo_t, base_commit=base_t, config=_config(), task=_task(),
                    run_id=run_t, operation_key="op-reg-tree", max_repairs=0, stage_executor=_make_executor(calls_t),
                    _checkpoint_hook=crash_after_cand,
                )
            jt = st_t.setting(_ckpt_key(run_t))
            jt["stages"]["candidate-freeze:0"]["candidate_tree"] = "0" * 40
            st_t.set_setting(_ckpt_key(run_t), jt)
            with self.assertRaises(CodeSenseiError) as ctx_tree:
                reconcile_staged_workflow(
                    st_t, run_id=run_t, repository=repo_t, base_commit=base_t, config=_config(), task=_task(),
                    operation_key="op-reg-tree", max_repairs=0, stage_executor=_make_executor(calls_t),
                )
            self.assertEqual(ctx_tree.exception.code, "staged_workflow_corrupt")

        # 4. Authority mismatch in _check_replay / _ckpt_init raises stage_replay_conflict.
        repo_a, base_a = _init_repo(self.root)
        run_a = str(uuid.uuid4())
        ws_a = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/reg-auth", native_run_id=run_a, subject_ref=self.subject_ref)
        calls_a: list[dict] = []
        with Store(ws_a["state_dir"]) as st_a:
            run_staged_workflow(
                st_a, repository=repo_a, base_commit=base_a, config=_config(), task=_task(),
                run_id=run_a, operation_key="op-reg-auth", max_repairs=0, stage_executor=_make_executor(calls_a),
                authority_digest="a" * 64,
            )
            with self.assertRaises(CodeSenseiError) as ctx_auth:
                run_staged_workflow(
                    st_a, repository=repo_a, base_commit=base_a, config=_config(), task=_task(),
                    run_id=run_a, operation_key="op-reg-auth", max_repairs=0, stage_executor=_make_executor(calls_a),
                    authority_digest="b" * 64,
                )
            self.assertEqual(ctx_auth.exception.code, "stage_replay_conflict")

        # 5. CLI root vs subcommand --sensei-dir and conflicting --workspace-config.
        run_cli_1 = str(uuid.uuid4())
        rc1, out1 = _run_cli(
            "--sensei-dir", str(self.ws_root), "--json",
            "workspace", "init", "--repository-id", "github:demo/cli-root", "--run-id", run_cli_1, "--subject-ref", self.subject_ref,
        )
        self.assertEqual(rc1, 0)
        self.assertEqual(out1["data"]["workspace_root"], str(self.ws_root.resolve()))
        run_cli_2 = str(uuid.uuid4())
        rc2, out2 = _run_cli(
            "--json",
            "workspace", "init", "--sensei-dir", str(self.ws_root), "--repository-id", "github:demo/cli-sub", "--run-id", run_cli_2, "--subject-ref", self.subject_ref,
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(out2["data"]["workspace_root"], str(self.ws_root.resolve()))
        rc_conf, out_conf = _run_cli(
            "--workspace-config", str(self.root / "a.json"), "--json",
            "workspace", "resolve-root", "--workspace-config", str(self.root / "b.json"),
        )
        self.assertEqual(rc_conf, 2)
        self.assertEqual(out_conf["errors"][0]["code"], "conflicting_workspace_root")

        # 6. rollback_code_adoption refuses symlink run directory.
        sym_ws = self.root / "sym-rb-ws"
        runs_dir = sym_ws / "code-sensei" / "v1" / "runs"
        runs_dir.mkdir(parents=True)
        outside = self.root / "outside-target"
        outside.mkdir()
        fake_ns = "11111111-1111-4111-8111-111111111111--abcdef012345"
        (runs_dir / fake_ns).symlink_to(outside)
        with self.assertRaises(CodeSenseiError) as ctx_rb:
            wsc.rollback_code_adoption(sym_ws, run_namespace=fake_ns)
        self.assertEqual(ctx_rb.exception.code, "unsafe_workspace_path")
        self.assertTrue(outside.is_dir())

        # 7. record_snapshot rejects secrets in title and external_ref.
        ws_sec = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/reg-sec", native_run_id=str(uuid.uuid4()), subject_ref=self.subject_ref)
        with self.assertRaises(CodeSenseiError) as ctx_title:
            wsc.record_snapshot(
                ws_sec["run_dir"], kind="design", record_id="D-1", revision=1,
                payload={"ok": True}, provenance="test", title="leaked sk-1234567890abcdefghijklmnop",
            )
        self.assertEqual(ctx_title.exception.code, "secret_leak_detected")
        with self.assertRaises(CodeSenseiError) as ctx_ext:
            wsc.record_snapshot(
                ws_sec["run_dir"], kind="design", record_id="D-2", revision=1,
                payload={"ok": True}, provenance="test", external_ref="https://example.com?token=ghp_123456789012345678901234567890123456",
            )
        self.assertEqual(ctx_ext.exception.code, "secret_leak_detected")

        # 8. _read_jsonl_events rejects stray .json files.
        stray_dir = self.root / "stray-events"
        stray_dir.mkdir()
        (stray_dir / "stray.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(CodeSenseiError) as ctx_ev:
            wsc._read_jsonl_events(stray_dir)
        self.assertEqual(ctx_ev.exception.code, "corrupt_event_log")

        # 9. Repeated exports preserve checkpoint file contents (byte-identical idempotency).
        with Store(ws_a["state_dir"]) as st_id:
            wsc.export_code_run_to_workspace(self.ws_root, run_namespace=ws_a["run_namespace"], store=st_id)
            cp_dir = Path(ws_a["run_dir"]) / "checkpoints"
            snap1 = {p.name: p.read_bytes() for p in sorted(cp_dir.glob("*.checkpoint.json"))}
            wsc.export_code_run_to_workspace(self.ws_root, run_namespace=ws_a["run_namespace"], store=st_id)
            snap2 = {p.name: p.read_bytes() for p in sorted(cp_dir.glob("*.checkpoint.json"))}
            self.assertEqual(snap1, snap2)

        # 10. Build-receipt saved blob bound to different candidate_commit is not silently reused.
        repo_b, base_b = _init_repo(self.root)
        run_b = str(uuid.uuid4())
        build_marker = self.root / "reg-build.count"
        ws_b = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/reg-build", native_run_id=run_b, subject_ref=self.subject_ref)
        task_b = _task(check_marker=build_marker, build_mode="required")
        task_b["checks"][0]["command"] = [sys.executable, "-c", "import app; assert app.greet() == 'new'"]
        calls_b: list[dict] = []
        with Store(ws_b["state_dir"]) as st_b:
            def crash_after_build_b(ev: str, _entry: dict) -> None:
                if ev == "after_build_before_ack":
                    raise _InjectedCrash("after_build")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_b, repository=repo_b, base_commit=base_b, config=_config(), task=task_b,
                    run_id=run_b, operation_key="op-reg-build", max_repairs=0, stage_executor=_make_executor(calls_b),
                    _checkpoint_hook=crash_after_build_b,
                )
            self.assertEqual(int(build_marker.read_text()), 1)
            jb = st_b.setting(_ckpt_key(run_b))
            br_sha = jb["stages"]["build-receipt"]["build_receipt_blob_sha"]
            br_doc = json.loads(st_b.get_blob(br_sha))
            br_doc["candidate_commit"] = "f" * 40
            new_br_sha = st_b.put_blob(json.dumps(br_doc, sort_keys=True).encode("utf-8"), media_type="application/json")["sha256"]
            jb["stages"]["build-receipt"]["build_receipt_blob_sha"] = new_br_sha
            st_b.set_setting(_ckpt_key(run_b), jb)
            with self.assertRaises(CodeSenseiError) as ctx_build_mismatch:
                reconcile_staged_workflow(
                    st_b, run_id=run_b, repository=repo_b, base_commit=base_b, config=_config(), task=task_b,
                    operation_key="op-reg-build", max_repairs=0, stage_executor=_make_executor(calls_b),
                )
            self.assertEqual(ctx_build_mismatch.exception.code, "staged_build_corrupt")
            # Stale candidate_commit blob was refused fail-closed with zero duplicate builds.
            self.assertEqual(int(build_marker.read_text()), 1)

    def test_round2_review_regressions(self) -> None:
        # 1. verify_manager_124_fixtures refuses tampered/unpinned MANIFEST.json.
        bad_fix = self.root / "bad-fixtures"
        bad_fix.mkdir()
        (bad_fix / "MANIFEST.json").write_text(json.dumps({"contract_version": "1.0.0", "layout_version": 1, "entries": []}), encoding="utf-8")
        with self.assertRaises(CodeSenseiError) as ctx_pin:
            wsc.verify_manager_124_fixtures(bad_fix)
        self.assertEqual(ctx_pin.exception.code, "fixture_integrity")

        # 2. Terminal frozen-run replay in reconcile rejects changed authority_digest.
        repo_f, base_f = _init_repo(self.root)
        run_f = str(uuid.uuid4())
        ws_f = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r2-auth", native_run_id=run_f, subject_ref=self.subject_ref)
        calls_f: list[dict] = []
        with Store(ws_f["state_dir"]) as st_f:
            run_staged_workflow(
                st_f, repository=repo_f, base_commit=base_f, config=_config(), task=_task(),
                run_id=run_f, operation_key="op-r2-auth", max_repairs=0, stage_executor=_make_executor(calls_f),
                authority_digest="a" * 64,
            )
            with self.assertRaises(CodeSenseiError) as ctx_r2_auth:
                reconcile_staged_workflow(
                    st_f, run_id=run_f, repository=repo_f, base_commit=base_f, config=_config(), task=_task(),
                    operation_key="op-r2-auth", max_repairs=0, stage_executor=_make_executor(calls_f),
                    authority_digest="b" * 64,
                )
            self.assertEqual(ctx_r2_auth.exception.code, "stage_replay_conflict")

        # 3. Concurrent reconcile lock returns held without mutating journal.
        repo_l, base_l = _init_repo(self.root)
        run_l = str(uuid.uuid4())
        ws_l = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r2-lock", native_run_id=run_l, subject_ref=self.subject_ref)
        calls_l: list[dict] = []
        with Store(ws_l["state_dir"]) as st_l:
            def crash_plan(ev: str, _entry: dict) -> None:
                if ev == "after_launch_intent:ImplementationPlanner":
                    raise _InjectedCrash("plan_launch")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_l, repository=repo_l, base_commit=base_l, config=_config(), task=_task(),
                    run_id=run_l, operation_key="op-r2-lock", max_repairs=0, stage_executor=_make_executor(calls_l),
                    _checkpoint_hook=crash_plan,
                )
            st_l.set_setting(f"staged-workflow-reconcile-lock:{run_l}", {"run_id": run_l})
            held_lock = reconcile_staged_workflow(
                st_l, run_id=run_l, repository=repo_l, base_commit=base_l, config=_config(), task=_task(),
                operation_key="op-r2-lock", max_repairs=0, stage_executor=_make_executor(calls_l),
            )
            self.assertEqual(held_lock["state"], "held")
            self.assertEqual(held_lock["reason"], "concurrent_reconcile_active")
            # Remove lock and verify unknown stage key on not_sent holds cleanly as probe_output_invalid.
            with st_l.transaction() as db:
                db.execute("DELETE FROM settings WHERE name=?", (f"staged-workflow-reconcile-lock:{run_l}",))
            jl = st_l.setting(_ckpt_key(run_l))
            jl["stages"]["bogus-stage"] = {
                "workspace_stage_id": "code:plan",
                "sequence": 99,
                "acknowledgment_state": "dispatched_unacknowledged",
                "execution_state": "running",
                "effect_certainty": "pending",
                "next_safe_action": "reconcile",
                "dispatched": True,
                "at": "2026-12-26T00:00:00Z",
            }
            st_l.set_setting(_ckpt_key(run_l), jl)
            held_ns = reconcile_staged_workflow(
                st_l, run_id=run_l, repository=repo_l, base_commit=base_l, config=_config(), task=_task(),
                operation_key="op-r2-lock", max_repairs=0, stage_executor=_make_executor(calls_l),
                original_status_probe=lambda _stage, _entry: {"status": "not_sent"},
            )
            self.assertEqual(held_ns["state"], "held")
            self.assertEqual(held_ns["reason"], "probe_output_invalid")

            # Valid not_sent probe clears stale wire_blob_sha/observed_route/usage_cost/calls.
            jl2 = st_l.setting(_ckpt_key(run_l))
            jl2["stages"].pop("bogus-stage", None)
            jl2["stages"]["plan"]["wire_blob_sha"] = "0" * 64
            jl2["stages"]["plan"]["observed_route"] = {"provider": "claude-code", "model": "sonnet"}
            jl2["stages"]["plan"]["usage_cost"] = {"provider": "claude-code", "usage": {"input_tokens": 1, "output_tokens": 1}}
            jl2["stages"]["plan"]["calls"] = 1
            jl2["stages"]["plan"]["acknowledgment_state"] = "dispatched_unacknowledged"
            jl2["stages"]["plan"]["dispatched"] = True
            st_l.set_setting(_ckpt_key(run_l), jl2)
            # Corrupt sha won't pass preflight; use a real blob sha instead.
            real_blob = st_l.put_blob(b"{}", media_type="application/json")["sha256"]
            jl2["stages"]["plan"]["wire_blob_sha"] = real_blob
            st_l.set_setting(_ckpt_key(run_l), jl2)
            res_ns = reconcile_staged_workflow(
                st_l, run_id=run_l, repository=repo_l, base_commit=base_l, config=_config(), task=_task(),
                operation_key="op-r2-lock", max_repairs=0, stage_executor=_make_executor(calls_l),
                original_status_probe=lambda stage, _entry: {"status": "not_sent"} if stage == "plan" else {"status": "unknown"},
            )
            self.assertTrue(res_ns["verified_pass"])
            self.assertEqual(len(calls_l), 3)

        # 4. Saved verified build blob with mismatched output_sha256 fails closed as staged_build_corrupt.
        repo_b, base_b = _init_repo(self.root)
        run_b = str(uuid.uuid4())
        bmark = self.root / "r2-build.count"
        ws_b = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r2-build", native_run_id=run_b, subject_ref=self.subject_ref)
        tb = _task(check_marker=bmark, build_mode="required")
        tb["checks"][0]["command"] = [sys.executable, "-c", "import app; assert app.greet() == 'new'"]
        calls_b: list[dict] = []
        with Store(ws_b["state_dir"]) as st_b:
            def crash_build(ev: str, _entry: dict) -> None:
                if ev == "after_build_before_ack":
                    raise _InjectedCrash("after_build")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_b, repository=repo_b, base_commit=base_b, config=_config(), task=tb,
                    run_id=run_b, operation_key="op-r2-build", max_repairs=0, stage_executor=_make_executor(calls_b),
                    _checkpoint_hook=crash_build,
                )
            jb = st_b.setting(_ckpt_key(run_b))
            br_doc = json.loads(st_b.get_blob(jb["stages"]["build-receipt"]["build_receipt_blob_sha"]))
            br_doc["expected_build_sha"] = "e" * 64
            new_sha = st_b.put_blob(json.dumps(br_doc, sort_keys=True).encode("utf-8"), media_type="application/json")["sha256"]
            jb["stages"]["build-receipt"]["build_receipt_blob_sha"] = new_sha
            st_b.set_setting(_ckpt_key(run_b), jb)
            with self.assertRaises(CodeSenseiError) as ctx_b:
                reconcile_staged_workflow(
                    st_b, run_id=run_b, repository=repo_b, base_commit=base_b, config=_config(), task=tb,
                    operation_key="op-r2-build", max_repairs=0, stage_executor=_make_executor(calls_b),
                )
            self.assertEqual(ctx_b.exception.code, "staged_build_corrupt")
            self.assertEqual(int(bmark.read_text()), 1)

        # 5. Saved handoff blob with mismatched plan_digest fails closed as staged_handoff_corrupt.
        repo_h, base_h = _init_repo(self.root)
        run_h = str(uuid.uuid4())
        ws_h = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r2-handoff", native_run_id=run_h, subject_ref=self.subject_ref)
        calls_h: list[dict] = []
        with Store(ws_h["state_dir"]) as st_h:
            def crash_ho(ev: str, _entry: dict) -> None:
                if ev == "after_handoff_before_status":
                    raise _InjectedCrash("after_handoff")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_h, repository=repo_h, base_commit=base_h, config=_config(), task=_task(),
                    run_id=run_h, operation_key="op-r2-ho", max_repairs=0, stage_executor=_make_executor(calls_h),
                    _checkpoint_hook=crash_ho,
                )
            jh = st_h.setting(_ckpt_key(run_h))
            jh["stages"]["handoff"]["plan_digest"] = "0" * 64
            st_h.set_setting(_ckpt_key(run_h), jh)
            with self.assertRaises(CodeSenseiError) as ctx_ho:
                reconcile_staged_workflow(
                    st_h, run_id=run_h, repository=repo_h, base_commit=base_h, config=_config(), task=_task(),
                    operation_key="op-r2-ho", max_repairs=0, stage_executor=_make_executor(calls_h),
                )
            self.assertEqual(ctx_ho.exception.code, "staged_handoff_corrupt")

        # 6. _map_core_workflow_export derives per-event next_safe_action from ev_ack.
        run_ev = str(uuid.uuid4())
        ws_ev = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r2-ev", native_run_id=run_ev, subject_ref=self.subject_ref)
        fake_run = {
            "kind": "task_run",
            "run_id": run_ev,
            "state": "running",
            "revision": 2,
            "lease_generation": 1,
            "active_attempt_id": "att-1",
            "attempts": [{"attempt_id": "att-1"}],
            "pending_effect_ids": [],
            "candidate": None,
            "publication": None,
            "updated_at": "2026-12-26T00:00:00Z",
            "extensions": {},
        }
        fake_events = [
            {"event_id": "e1", "seq": 1, "type": "attempt.started", "at": "2026-12-26T00:00:00Z"},
            {"event_id": "e2", "seq": 2, "type": "effect.unknown", "at": "2026-12-26T00:00:01Z"},
        ]
        with Store(ws_ev["state_dir"]) as st_ev:
            with mock.patch.object(Store, "run", return_value=fake_run), mock.patch.object(Store, "events", return_value=fake_events):
                _, exported_evs = wsc._map_core_workflow_export(
                    st_ev, ws_ev["manifest"], Path(ws_ev["run_dir"]), run_id=run_ev, correlation_id="CORR-1",
                )
        by_id = {e["event_id"]: e for e in exported_evs}
        self.assertEqual(by_id["e1"]["acknowledgment_state"], "dispatched_unacknowledged")
        self.assertEqual(by_id["e1"]["next_safe_action"], "reconcile")
        self.assertEqual(by_id["e2"]["acknowledgment_state"], "unknown")
        self.assertEqual(by_id["e2"]["next_safe_action"], "hold")

        # 7. CLI missing manifest for --workspace-namespace fails with structured CodeSenseiError (not traceback).
        rc_miss, out_miss = _run_cli(
            "--sensei-dir", str(self.ws_root), "--json",
            "staged-workflow", "replay", "--run-id", str(uuid.uuid4()),
            "--workspace-namespace", "11111111-1111-4111-8111-111111111111--abcdef012345",
        )
        self.assertNotEqual(rc_miss, 0)
        self.assertEqual(out_miss["errors"][0]["code"], "invalid_workspace_root")

    def test_round3_security_and_lineage_hardening(self) -> None:
        # 1. backup_code_workspace_run refuses symlinks under events/.
        run_sym = str(uuid.uuid4())
        ws_sym = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r3-sym", native_run_id=run_sym, subject_ref=self.subject_ref)
        outside_file = self.root / "secret.txt"
        outside_file.write_text("secret", encoding="utf-8")
        (Path(ws_sym["run_dir"]) / "events" / "evil.jsonl").symlink_to(outside_file)
        with self.assertRaises(CodeSenseiError) as ctx_bksym:
            wsc.backup_code_workspace_run(self.ws_root, run_namespace=ws_sym["run_namespace"], destination=self.root / "bk-sym")
        self.assertEqual(ctx_bksym.exception.code, "unsafe_workspace_path")

        # 2. import_readonly_code_replica rejects invalid manifest BEFORE creating target run dir.
        run_ok = str(uuid.uuid4())
        ws_ok = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r3-imp", native_run_id=run_ok, subject_ref=self.subject_ref)
        bk_ok = self.root / "bk-ok"
        wsc.backup_code_workspace_run(self.ws_root, run_namespace=ws_ok["run_namespace"], destination=bk_ok)
        (bk_ok / "exports" / wsc.RUN_MANIFEST_FILENAME).write_text("{}", encoding="utf-8")
        bad_replica_root = self.root / "rep-bad"
        with self.assertRaises(CodeSenseiError) as ctx_imp:
            wsc.import_readonly_code_replica(bk_ok, bad_replica_root)
        self.assertEqual(ctx_imp.exception.code, "unsupported_schema_version")
        self.assertFalse(wsc.run_directory(bad_replica_root, wsc.PRODUCT, ws_ok["run_namespace"]).exists())

        # 3. import_readonly_code_replica refuses symlink inside exports/events/.
        bk_sym = self.root / "bk-imp-sym"
        wsc.backup_code_workspace_run(self.ws_root, run_namespace=ws_ok["run_namespace"], destination=bk_sym)
        (bk_sym / "exports" / "events" / "link.jsonl").symlink_to(outside_file)
        with self.assertRaises(CodeSenseiError) as ctx_impsym:
            wsc.import_readonly_code_replica(bk_sym, self.root / "rep-sym")
        self.assertEqual(ctx_impsym.exception.code, "unsafe_workspace_path")

        # 4. original_status_probe completed result with wrong native_operation_id holds.
        repo_p, base_p = _init_repo(self.root)
        run_p = str(uuid.uuid4())
        ws_p = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r3-opid", native_run_id=run_p, subject_ref=self.subject_ref)
        calls_p: list[dict] = []
        with Store(ws_p["state_dir"]) as st_p:
            def crash_p(ev: str, _entry: dict) -> None:
                if ev == "after_launch_intent:ImplementationPlanner":
                    raise _InjectedCrash("launch")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_p, repository=repo_p, base_commit=base_p, config=_config(), task=_task(),
                    run_id=run_p, operation_key="op-r3-opid", max_repairs=0, stage_executor=_make_executor(calls_p),
                    _checkpoint_hook=crash_p,
                )
            held_p = reconcile_staged_workflow(
                st_p, run_id=run_p, repository=repo_p, base_commit=base_p, config=_config(), task=_task(),
                operation_key="op-r3-opid", max_repairs=0, stage_executor=_make_executor(calls_p),
                original_status_probe=lambda stage, _entry: {
                    "status": "completed",
                    "native_operation_id": "wrong-op-id",
                    "output": {
                        "summary": "s",
                        "steps": [{"step_id": "step-1", "order": 1, "description": "d", "target_paths": ["app.py"], "verification_checks": ["chk-greet"]}],
                        "scope_summary": ["app.py"],
                        "risks": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "sonnet"},
                    "usage_cost": {"provider": "claude-code", "usage": {"input_tokens": 1, "output_tokens": 1}},
                    "calls": 1,
                } if stage == "plan" else {"status": "unknown"},
            )
            self.assertEqual(held_p["state"], "held")
            self.assertEqual(held_p["reason"], "probe_output_invalid")

        # 5. Candidate-freeze missing diff_sha256 refuses staged_workflow_corrupt.
        repo_c, base_c = _init_repo(self.root)
        run_c = str(uuid.uuid4())
        ws_c = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r3-cand", native_run_id=run_c, subject_ref=self.subject_ref)
        calls_c: list[dict] = []
        with Store(ws_c["state_dir"]) as st_c:
            def crash_c(ev: str, _entry: dict) -> None:
                if ev == "after_candidate_freeze":
                    raise _InjectedCrash("cand")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_c, repository=repo_c, base_commit=base_c, config=_config(), task=_task(),
                    run_id=run_c, operation_key="op-r3-cand", max_repairs=0, stage_executor=_make_executor(calls_c),
                    _checkpoint_hook=crash_c,
                )
            jc = st_c.setting(_ckpt_key(run_c))
            jc["stages"]["candidate-freeze:0"].pop("diff_sha256", None)
            st_c.set_setting(_ckpt_key(run_c), jc)
            with self.assertRaises(CodeSenseiError) as ctx_c:
                reconcile_staged_workflow(
                    st_c, run_id=run_c, repository=repo_c, base_commit=base_c, config=_config(), task=_task(),
                    operation_key="op-r3-cand", max_repairs=0, stage_executor=_make_executor(calls_c),
                )
            self.assertEqual(ctx_c.exception.code, "staged_workflow_corrupt")

        # 6. Checks reuse with mismatched checks_spec_digest refuses staged_checks_corrupt.
        repo_k, base_k = _init_repo(self.root)
        run_k = str(uuid.uuid4())
        ws_k = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r3-chk", native_run_id=run_k, subject_ref=self.subject_ref)
        calls_k: list[dict] = []
        with Store(ws_k["state_dir"]) as st_k:
            def crash_k(ev: str, _entry: dict) -> None:
                if ev == "after_checks":
                    raise _InjectedCrash("chk")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_k, repository=repo_k, base_commit=base_k, config=_config(), task=_task(),
                    run_id=run_k, operation_key="op-r3-chk", max_repairs=0, stage_executor=_make_executor(calls_k),
                    _checkpoint_hook=crash_k,
                )
            jk = st_k.setting(_ckpt_key(run_k))
            jk["stages"]["checks:0"]["checks_spec_digest"] = "f" * 64
            st_k.set_setting(_ckpt_key(run_k), jk)
            with self.assertRaises(CodeSenseiError) as ctx_k:
                reconcile_staged_workflow(
                    st_k, run_id=run_k, repository=repo_k, base_commit=base_k, config=_config(), task=_task(),
                    operation_key="op-r3-chk", max_repairs=0, stage_executor=_make_executor(calls_k),
                )
            self.assertEqual(ctx_k.exception.code, "staged_checks_corrupt")

        # 7. Saved build-receipt with mismatched build_spec_digest refuses staged_build_corrupt.
        repo_b, base_b = _init_repo(self.root)
        run_b = str(uuid.uuid4())
        bm = self.root / "r3-build.count"
        ws_b = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r3-bld", native_run_id=run_b, subject_ref=self.subject_ref)
        tb = _task(check_marker=bm, build_mode="required")
        tb["checks"][0]["command"] = [sys.executable, "-c", "import app; assert app.greet() == 'new'"]
        calls_b: list[dict] = []
        with Store(ws_b["state_dir"]) as st_b:
            def crash_b(ev: str, _entry: dict) -> None:
                if ev == "after_build_before_ack":
                    raise _InjectedCrash("bld")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_b, repository=repo_b, base_commit=base_b, config=_config(), task=tb,
                    run_id=run_b, operation_key="op-r3-bld", max_repairs=0, stage_executor=_make_executor(calls_b),
                    _checkpoint_hook=crash_b,
                )
            jb = st_b.setting(_ckpt_key(run_b))
            br_doc = json.loads(st_b.get_blob(jb["stages"]["build-receipt"]["build_receipt_blob_sha"]))
            br_doc["build_spec_digest"] = "0" * 64
            jb["stages"]["build-receipt"]["build_receipt_blob_sha"] = st_b.put_blob(
                json.dumps(br_doc, sort_keys=True).encode("utf-8"), media_type="application/json"
            )["sha256"]
            st_b.set_setting(_ckpt_key(run_b), jb)
            with self.assertRaises(CodeSenseiError) as ctx_b:
                reconcile_staged_workflow(
                    st_b, run_id=run_b, repository=repo_b, base_commit=base_b, config=_config(), task=tb,
                    operation_key="op-r3-bld", max_repairs=0, stage_executor=_make_executor(calls_b),
                )
            self.assertEqual(ctx_b.exception.code, "staged_build_corrupt")
            self.assertEqual(int(bm.read_text()), 1)

        # 8. Tampered integrity receipt body fails verify_delivery_integrity_receipt -> staged_handoff_corrupt.
        repo_h, base_h = _init_repo(self.root)
        run_h = str(uuid.uuid4())
        ws_h = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r3-ho", native_run_id=run_h, subject_ref=self.subject_ref)
        calls_h: list[dict] = []
        with Store(ws_h["state_dir"]) as st_h:
            def crash_h(ev: str, _entry: dict) -> None:
                if ev == "after_handoff_before_status":
                    raise _InjectedCrash("ho")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_h, repository=repo_h, base_commit=base_h, config=_config(), task=_task(),
                    run_id=run_h, operation_key="op-r3-ho", max_repairs=0, stage_executor=_make_executor(calls_h),
                    _checkpoint_hook=crash_h,
                )
            jh = st_h.setting(_ckpt_key(run_h))
            ir_doc = json.loads(st_h.get_blob(jh["stages"]["handoff"]["integrity_receipt_blob_sha"]))
            ir_doc["unresolved_criteria"] = ["TAMPERED"]
            jh["stages"]["handoff"]["integrity_receipt_blob_sha"] = st_h.put_blob(
                json.dumps(ir_doc, sort_keys=True).encode("utf-8"), media_type="application/json"
            )["sha256"]
            st_h.set_setting(_ckpt_key(run_h), jh)
            with self.assertRaises(CodeSenseiError) as ctx_h:
                reconcile_staged_workflow(
                    st_h, run_id=run_h, repository=repo_h, base_commit=base_h, config=_config(), task=_task(),
                    operation_key="op-r3-ho", max_repairs=0, stage_executor=_make_executor(calls_h),
                )
            self.assertEqual(ctx_h.exception.code, "staged_handoff_corrupt")

        # 9. validate_run_manifest rejects adopted_from on native_authoritative manifest.
        bad_manifest = dict(ws_ok["manifest"])
        bad_manifest["native_store"] = dict(ws_ok["manifest"]["native_store"], adopted_from=str(self.root / "evil"))
        with self.assertRaises(CodeSenseiError) as ctx_af:
            wsc.validate_run_manifest(bad_manifest)
        self.assertEqual(ctx_af.exception.code, "invalid_workspace_contract")

        # 10. release_secondary_runner_fence rejects mismatched expected_fence_generation.
        hosted = {"kind": "hosted_durable_private", "durable_across_job_loss": True, "single_writer_fenced": True, "authoritative_eligible": True, "backend_ref": "b:1"}
        ws_f = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r3-fence", native_run_id=str(uuid.uuid4()), subject_ref=self.subject_ref, storage_backend=hosted)
        with Store(ws_f["state_dir"]) as st_f:
            u_sha = hashlib.sha256(st_f.store_uuid.encode()).hexdigest()
        acq = wsc.attach_secondary_runner_writer(
            self.ws_root, run_namespace=ws_f["run_namespace"], storage_backend=hosted,
            expected_store_uuid_sha256=u_sha, expected_subject_ref=self.subject_ref, writer_authorized=True,
        )
        with self.assertRaises(CodeSenseiError) as ctx_gen:
            wsc.release_secondary_runner_fence(
                self.ws_root, run_namespace=ws_f["run_namespace"], fence_token=acq["fence_token"], expected_fence_generation=999,
            )
        self.assertEqual(ctx_gen.exception.code, "fence_token_mismatch")

        # 11. Expired reconcile lock is atomically reclaimed without permanent wedge.
        repo_e, base_e = _init_repo(self.root)
        run_e = str(uuid.uuid4())
        ws_e = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/r4-lock", native_run_id=run_e, subject_ref=self.subject_ref)
        calls_e: list[dict] = []
        with Store(ws_e["state_dir"]) as st_e:
            def crash_e(ev: str, _entry: dict) -> None:
                if ev == "before_launch:ImplementationPlanner":
                    raise _InjectedCrash("before_plan")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st_e, repository=repo_e, base_commit=base_e, config=_config(), task=_task(),
                    run_id=run_e, operation_key="op-r4-lock", max_repairs=0, stage_executor=_make_executor(calls_e),
                    _checkpoint_hook=crash_e,
                )
            st_e.set_setting(
                f"staged-workflow-reconcile-lock:{run_e}",
                {"run_id": run_e, "operation_key": "op-r4-lock", "lock_token": "stale", "expires_at_epoch": 1},
            )
            res_e = reconcile_staged_workflow(
                st_e, run_id=run_e, repository=repo_e, base_commit=base_e, config=_config(), task=_task(),
                operation_key="op-r4-lock", max_repairs=0, stage_executor=_make_executor(calls_e),
            )
            self.assertTrue(res_e["verified_pass"])
            self.assertIsNone(st_e.setting(f"staged-workflow-reconcile-lock:{run_e}"))


class HeldOperationReconciliationTests(unittest.TestCase):
    """Tests for #139 evidence-verified reconciliation of held operations without redispatch."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="cs139-hold-")
        self.root = Path(self._tmp.name).resolve()
        self.addCleanup(self._tmp.cleanup)
        git_env = mock.patch.dict(os.environ, {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        git_env.start()
        self.addCleanup(git_env.stop)
        self.ws_root = self.root / "sensei-ws"
        self.repo, self.base_commit = _init_repo(self.root)

    def _create_held_core_run(
        self,
        *,
        state_dir: Path | None = None,
        with_live_process: bool = False,
        with_dead_process: bool = False,
        extra_effect: str | None = None,
        quarantine_lease: bool = True,
        wrap_workspace: bool = False,
        manifest_subject_ref: str | None = None,
        hold_manifest: bool = False,
    ) -> dict:
        from code_sensei.validation import seal
        from code_sensei.workflow import Workflow

        repo, base_commit = _init_repo(self.root)
        sdir = state_dir or (self.root / f"state-{uuid.uuid4().hex[:8]}")
        ws_info = None
        if wrap_workspace:
            # First initialize store inside workspace or adopt after creating run.
            pass
        with Store(sdir) as store:
            wf = Workflow(store)
            reg = wf.register_repository(repo, workspace_root=self.root / f"wt-{uuid.uuid4().hex[:8]}")
            from test_contracts import example_profile, example_spec
            profile = wf.register_profile(example_profile(sys.executable))
            spec = example_spec()
            spec["task_id"] = f"task-{uuid.uuid4().hex[:8]}"
            spec["goal"] = "Reconcile held op without redispatch"
            spec["repository"] = {"registration_id": reg["registration_id"], "base_commit": base_commit, "base_ref": "main"}
            spec["scope"] = {"files": ["app.py"], "operations": ["modify"]}
            spec["criteria"] = [{"id": "c1", "description": "Hold resolves cleanly", "check_ids": ["chk1"]}]
            spec["checks"] = [{"id": "chk1", "argv": [sys.executable, "-c", "pass"], "cwd": ".", "timeout_seconds": 10, "expected_exit_code": 0, "criterion_ids": ["c1"], "required": True}]
            spec["execution"] = {"adapter": "codex-cli", "profile_id": profile["profile_id"], "profile_digest": profile["digest"]}
            spec["permissions"]["inference_destination_id"] = profile["inference_destination_id"]
            spec["review"]["config_digest"] = "c" * 64
            spec = seal("task-spec", spec)
            run = wf.submit(spec, operation_key="op-submit")
            run_id = run["run_id"]
            attempt_id = str(uuid.uuid4())
            start_op_key = "op-start-1"
            effect_id = str(uuid.uuid4())
            proc_receipt = None
            if with_live_process:
                proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    start_new_session=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                def _cleanup_proc(p=proc):
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=5)
                self.addCleanup(_cleanup_proc)
                proc_receipt = {
                    "invocation_id": str(uuid.uuid4()),
                    "pid": proc.pid,
                    "pgid": proc.pid,
                    "supervisor_pid": os.getpid(),
                    "started_unix_ms": 1700000000000,
                    "executable_sha256": hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),
                }
            elif with_dead_process:
                dead = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
                dead.wait(timeout=5)
                proc_receipt = {
                    "invocation_id": str(uuid.uuid4()),
                    "pid": dead.pid,
                    "pgid": dead.pid,
                    "supervisor_pid": os.getpid(),
                    "started_unix_ms": 1700000000000,
                    "executable_sha256": hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),
                }

            workspace_intent = {
                "workspace_id": str(uuid.uuid4()),
                "run_id": run_id,
                "store_uuid": store.store_uuid,
                "generation": 1,
                "lease_generation": 1,
                "path": str(Path(reg["workspace_root"]) / run_id),
                "base_commit": base_commit,
                "state": "owned",
            }
            attempt_doc = {
                "attempt_id": attempt_id,
                "run_id": run_id,
                "ordinal": 1,
                "mode": "start",
                "lease_generation": 1,
                "status": "running" if extra_effect is None else "failed",
                "spawn_phase": "spawned",
                "process_receipt": proc_receipt,
                "created_at": "2026-12-26T00:00:00Z",
                "deadline": "2026-12-26T01:00:00Z",
                "thread_id": None,
                "termination_confirmed": extra_effect is not None,
                "packet": None,
                "workspace": workspace_intent,
                "profile_digest": profile["digest"],
            }
            eff_kind = "executor.start" if extra_effect is None else extra_effect
            eff_op_key = attempt_id if extra_effect is None else "op-extra-effect"
            eff_doc = {
                "effect_id": effect_id,
                "run_id": run_id,
                "kind": eff_kind,
                "operation_key": eff_op_key,
                "request_digest": digest({"kind": eff_kind}),
                "request": {"kind": eff_kind},
                "phase": "unknown",
                "response": None,
            }
            blocker_code = "start_unreconciled" if extra_effect is None else "effect_unreconciled"

            def seed_hold(current, db):
                store.acquire_lease(db, current, workspace_intent)
                if quarantine_lease:
                    lease = store.lease(current)
                    lease["state"] = "quarantined"
                    db.execute(
                        "UPDATE leases SET state='quarantined', document=? WHERE repository_id=?",
                        (json.dumps(lease, sort_keys=True), current["repository_registration_id"]),
                    )
                current["attempts"].append({"attempt_id": attempt_id, "ordinal": 1, "mode": "start", "status": attempt_doc["status"]})
                current["active_attempt_id"] = attempt_id if extra_effect is None else None
                current["budget_consumed"]["attempts"] = 1
                current["pending_effect_ids"] = [effect_id]
                current["state"] = "blocked"
                current["blocked_from"] = "running" if extra_effect is None else "verifying"
                current["blockers"] = [{
                    "code": blocker_code,
                    "effect_outcome": "uncertain",
                    "message": "Requires explicit evidence-verified reconciliation.",
                    "recovery": [{"action": "operator_process_reconciliation"}],
                }]
                db.execute("INSERT INTO attempts VALUES (?,?,?,?,?)", (attempt_id, run_id, 1, 1 if extra_effect is None else 0, json.dumps(attempt_doc, sort_keys=True)))
                db.execute("INSERT INTO effects VALUES (?,?,?,?,?,?,?)", (effect_id, run_id, eff_op_key, eff_kind, eff_doc["request_digest"], "unknown", json.dumps(eff_doc, sort_keys=True)))

            held_run = store.mutate(
                run_id,
                "start",
                start_op_key,
                run["revision"],
                {"seed": True},
                seed_hold,
                events=[("effect.unknown", {"code": blocker_code})],
            )
            store_uuid_sha = hashlib.sha256(store.store_uuid.encode("utf-8")).hexdigest()

        if wrap_workspace:
            ws_info = wsc.init_code_run_workspace(
                self.ws_root,
                repository_id="github:demo/hold-139",
                native_run_id=run_id,
                subject_ref=manifest_subject_ref or spec["digest"],
                adopt_state_dir=sdir,
            )
            if hold_manifest:
                mpath = Path(ws_info["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
                mdoc = json.loads(mpath.read_text(encoding="utf-8"))
                mdoc["writer_eligibility"] = "held_requires_reconcile"
                mpath.write_text(json.dumps(mdoc, sort_keys=True), encoding="utf-8")
                ws_info["manifest"] = mdoc

        return {
            "state_dir": sdir,
            "run": held_run,
            "run_id": run_id,
            "spec_digest": spec["digest"],
            "attempt_id": attempt_id,
            "start_op_key": start_op_key,
            "effect_id": effect_id,
            "effect_op_key": eff_op_key,
            "store_uuid_sha256": store_uuid_sha,
            "process_receipt": proc_receipt,
            "ws": ws_info,
        }

    def _raw_sign(self, state_dir: Path, body: dict) -> dict:
        import hmac as _hmac
        from code_sensei.validation import canonical_bytes as _cb
        from code_sensei.workflow import RECONCILE_ENVELOPE_SCHEMA, _RECONCILE_HMAC_DOMAIN, _load_or_create_reconcile_key
        key = _load_or_create_reconcile_key(state_dir)
        mac = _hmac.new(key, _RECONCILE_HMAC_DOMAIN + _cb(body), hashlib.sha256).hexdigest()
        return {"schema": RECONCILE_ENVELOPE_SCHEMA, "body": body, "mac": mac}

    def _evidence_body_for(self, fixture: dict, **overrides) -> dict:
        outcome = overrides.get("outcome", "cancelled")
        ev = {
            "schema": "sensei.reconcile.evidence/1.0",
            "run_id": fixture["run_id"],
            "attempt_id": fixture["attempt_id"],
            "operation_key": fixture["start_op_key"],
            "subject_ref": fixture["spec_digest"],
            "store_uuid_sha256": fixture["store_uuid_sha256"],
            "lease_generation": 1,
            "termination_confirmed": True,
            "outcome": "cancelled",
        }
        if (
            "effect_receipt" not in overrides
            and "effect_receipts" not in overrides
            and fixture.get("effect_id")
            and fixture.get("effect_op_key")
            and outcome in {"failed", "cancelled", "not_sent", "observed"}
        ):
            ev["effect_receipt"] = {
                "effect_id": fixture["effect_id"],
                "operation_key": fixture["effect_op_key"],
                "outcome": outcome,
                "termination_confirmed": True,
            }
        ev.update(overrides)
        return ev

    def _evidence_for(self, fixture: dict, **overrides) -> dict:
        return self._raw_sign(fixture["state_dir"], self._evidence_body_for(fixture, **overrides))

    def test_start_unreconciled_resolves_without_redispatch_and_updates_workspace(self) -> None:
        fx = self._create_held_core_run(with_dead_process=True, wrap_workspace=True, hold_manifest=False)
        ws_ns = fx["ws"]["run_namespace"]

        # Pre-reconcile workspace export must report hold / unknown / held_requires_reconcile.
        wsc.export_code_run_to_workspace(self.ws_root, run_namespace=ws_ns)
        before_insp = wsc.inspect_code_workspace_run(self.ws_root, run_namespace=ws_ns)
        self.assertEqual(before_insp["checkpoints"][0]["acknowledgment_state"], "unknown")
        self.assertEqual(before_insp["checkpoints"][0]["effect_certainty"], "unknown")
        self.assertEqual(before_insp["checkpoints"][0]["next_safe_action"], "hold")
        self.assertEqual(before_insp["checkpoints"][0]["writer_eligibility"], "held_requires_reconcile")

        # Mark manifest held to verify workspace reconcile restores writer_eligibility.
        mpath = Path(fx["ws"]["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        mdoc = json.loads(mpath.read_text(encoding="utf-8"))
        mdoc["writer_eligibility"] = "held_requires_reconcile"
        mpath.write_text(json.dumps(mdoc, sort_keys=True), encoding="utf-8")

        ev = self._evidence_for(fx, process_receipt=fx["process_receipt"], outcome="cancelled")
        with mock.patch("code_sensei.workflow.Workflow._launch_supervisor", side_effect=AssertionError("must not redispatch")):
            res = wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=ws_ns,
                operation_key="rec-139-1",
                evidence=ev,
                expected_revision=fx["run"]["revision"],
            )
        self.assertTrue(res["reconciled"])
        self.assertFalse(res["redispatched"])
        self.assertEqual(res["new_attempts"], 0)
        self.assertEqual(res["writer_eligibility"], "eligible_native_owner")
        self.assertEqual(res["acknowledgment_state"], "acknowledged")
        self.assertEqual(res["effect_certainty"], "confirmed")
        self.assertEqual(res["next_safe_action"], "inspect")

        # Verify native store settled cleanly with zero extra attempts and un-quarantined lease.
        with Store(fx["state_dir"], _lookup_only=True) as st:
            settled = st.run(fx["run_id"])
            self.assertEqual(settled["state"], "cancelled")
            self.assertIsNone(settled["active_attempt_id"])
            self.assertEqual(settled["pending_effect_ids"], [])
            self.assertEqual(len(settled["attempts"]), 1)
            self.assertEqual(settled["budget_consumed"]["attempts"], 1)
            attempt_doc = st.detail("attempts", fx["attempt_id"])
            self.assertIs(attempt_doc["termination_confirmed"], True)
            self.assertEqual(attempt_doc["status"], "cancelled")
            self.assertEqual(st.lease(settled)["state"], "held")
            self.assertEqual(st.detail("effects", fx["effect_id"])["phase"], "observed")
            event_count_after = len(st.events(fx["run_id"]))

        # Verify workspace inspect reflects reconciled state accurately.
        after_insp = wsc.inspect_code_workspace_run(self.ws_root, run_namespace=ws_ns)
        self.assertEqual(after_insp["manifest"]["writer_eligibility"], "eligible_native_owner")
        ckpt = after_insp["checkpoints"][0]
        self.assertEqual(ckpt["acknowledgment_state"], "acknowledged")
        self.assertEqual(ckpt["effect_certainty"], "confirmed")
        self.assertEqual(ckpt["execution_state"], "cancelled")
        self.assertEqual(ckpt["next_safe_action"], "inspect")
        self.assertEqual(ckpt["writer_eligibility"], "eligible_native_owner")

        # Duplicate reconcile with same operation_key is idempotent (zero new events/attempts).
        dup = wsc.reconcile_held_workspace_run(
            self.ws_root,
            run_namespace=ws_ns,
            operation_key="rec-139-1",
            evidence=ev,
            expected_revision=fx["run"]["revision"],
        )
        self.assertEqual(dup, res)
        with Store(fx["state_dir"], _lookup_only=True) as st:
            self.assertEqual(len(st.events(fx["run_id"])), event_count_after)
            self.assertEqual(len(st.run(fx["run_id"])["attempts"]), 1)

        # Same operation_key with different evidence refuses operation_key_conflict.
        with self.assertRaises(CodeSenseiError) as ctx_conflict:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=ws_ns,
                operation_key="rec-139-1",
                evidence=self._evidence_for(fx, outcome="failed"),
                expected_revision=fx["run"]["revision"],
            )
        self.assertEqual(ctx_conflict.exception.code, "operation_key_conflict")

        # Different operation_key on already-terminal run refuses terminal_run.
        with self.assertRaises(CodeSenseiError) as ctx_term:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=ws_ns,
                operation_key="rec-139-2",
                evidence=ev,
                expected_revision=fx["run"]["revision"] + 1,
            )
        self.assertEqual(ctx_term.exception.code, "terminal_run")

    def test_effect_unreconciled_requires_effect_receipt_and_settles_without_redispatch(self) -> None:
        fx = self._create_held_core_run(extra_effect="verifier.capture", wrap_workspace=True)
        with RunService(fx["state_dir"]) as svc:
            # Missing effect_receipt must refuse and keep hold.
            ev_missing = self._evidence_for(fx, operation_key=fx["effect_op_key"], outcome="failed", effect_receipt=None)
            with self.assertRaises(CodeSenseiError) as ctx_inc:
                svc.reconcile(fx["run_id"], operation_key="rec-eff-miss", expected_revision=fx["run"]["revision"], evidence=ev_missing)
            self.assertEqual(ctx_inc.exception.code, "reconcile_evidence_incomplete")
            self.assertEqual(svc.inspect(fx["run_id"])["state"], "blocked")

            # Definitive effect_receipt with confirmed cessation settles without redispatch.
            ev_ok = self._evidence_for(
                fx,
                operation_key=fx["effect_op_key"],
                outcome="failed",
                effect_receipt={
                    "effect_id": fx["effect_id"],
                    "operation_key": fx["effect_op_key"],
                    "outcome": "failed",
                    "termination_confirmed": True,
                },
            )
            with mock.patch("code_sensei.workflow.Workflow._launch_supervisor", side_effect=AssertionError("must not redispatch")):
                settled = svc.reconcile(fx["run_id"], operation_key="rec-eff-ok", expected_revision=fx["run"]["revision"], evidence=ev_ok)
            self.assertEqual(settled["state"], "failed")
            self.assertEqual(settled["pending_effect_ids"], [])
            self.assertEqual(svc._store.lease(settled)["state"], "held")
            self.assertEqual(svc._store.detail("effects", fx["effect_id"])["phase"], "observed")
            self.assertEqual(len(settled["attempts"]), 1)

    def test_negative_controls_fail_closed_and_preserve_hold(self) -> None:
        fx = self._create_held_core_run(with_dead_process=True)
        with RunService(fx["state_dir"]) as svc:
            cases = [
                ("ambiguous outcome", self._evidence_for(fx, outcome="unknown"), "reconcile_evidence_ambiguous"),
                ("termination unconfirmed", self._evidence_for(fx, termination_confirmed=False), "cancellation_unconfirmed"),
                ("wrong run_id", self._evidence_for(fx, run_id=str(uuid.uuid4())), "reconcile_identity_mismatch"),
                ("wrong attempt_id", self._evidence_for(fx, attempt_id=str(uuid.uuid4())), "reconcile_identity_mismatch"),
                ("wrong operation_key", self._evidence_for(fx, operation_key="wrong-op"), "reconcile_identity_mismatch"),
                ("wrong subject_ref", self._evidence_for(fx, subject_ref="0" * 64), "subject_mismatch"),
                ("wrong store_uuid_sha256", self._evidence_for(fx, store_uuid_sha256="f" * 64), "store_identity_mismatch"),
                ("wrong lease_generation", self._evidence_for(fx, lease_generation=99), "lease_conflict"),
                ("completed without result artifact", self._evidence_for(fx, outcome="completed"), "reconcile_evidence_ambiguous"),
                ("wrong schema", self._evidence_for(fx, schema="sensei.reconcile.evidence/9.9"), "reconcile_evidence_invalid"),
                ("unexpected extra field", self._evidence_for(fx, extra="nope"), "reconcile_evidence_invalid"),
                ("mismatched process_receipt pid", self._evidence_for(fx, process_receipt={**fx["process_receipt"], "pid": 123456}), "reconcile_identity_mismatch"),
                ("suppressed process_receipt executable_sha256", self._evidence_for(fx, process_receipt={k: v for k, v in fx["process_receipt"].items() if k != "executable_sha256"}), "reconcile_identity_mismatch"),
                ("suppressed process_receipt invocation_id", self._evidence_for(fx, process_receipt={k: v for k, v in fx["process_receipt"].items() if k != "invocation_id"}), "reconcile_identity_mismatch"),
            ]
            for label, bad_ev, expected_code in cases:
                with self.subTest(label=label):
                    with self.assertRaises(CodeSenseiError) as ctx:
                        svc.reconcile(
                            fx["run_id"],
                            operation_key=f"neg-{uuid.uuid4().hex[:6]}",
                            expected_revision=fx["run"]["revision"],
                            evidence=bad_ev,
                        )
                    self.assertEqual(ctx.exception.code, expected_code)
                    still_held = svc.inspect(fx["run_id"])
                    self.assertEqual(still_held["state"], "blocked")
                    self.assertEqual(still_held["active_attempt_id"], fx["attempt_id"])
                    self.assertEqual(svc._store.lease(still_held)["state"], "quarantined")
                    self.assertEqual(len(still_held["attempts"]), 1)

        # Live process receipt MUST refuse.
        fx_live = self._create_held_core_run(with_live_process=True)
        with RunService(fx_live["state_dir"]) as svc_live:
            with self.assertRaises(CodeSenseiError) as ctx_live:
                svc_live.reconcile(
                    fx_live["run_id"],
                    operation_key="neg-live",
                    expected_revision=fx_live["run"]["revision"],
                    evidence=self._evidence_for(fx_live, process_receipt=fx_live["process_receipt"]),
                )
            self.assertEqual(ctx_live.exception.code, "process_identity_unreconciled")
            self.assertEqual(svc_live.inspect(fx_live["run_id"])["state"], "blocked")
            self.assertEqual(svc_live._store.lease(svc_live.inspect(fx_live["run_id"]))["state"], "quarantined")

        # Read-only replica MUST refuse.
        ws_ro = wsc.init_code_run_workspace(
            self.ws_root,
            repository_id="github:demo/hold-ro",
            native_run_id=str(uuid.uuid4()),
            subject_ref="b" * 64,
        )
        with Store(ws_ro["state_dir"], _lookup_only=True) as st_ro:
            ro_uuid_sha = hashlib.sha256(st_ro.store_uuid.encode("utf-8")).hexdigest()
        bk_dir = self.root / "bk-hold"
        wsc.backup_code_workspace_run(self.ws_root, run_namespace=ws_ro["run_namespace"], destination=bk_dir)
        ro_root = self.root / "ro-replica"
        wsc.import_readonly_code_replica(bk_dir, ro_root)
        with self.assertRaises(CodeSenseiError) as ctx_ro:
            wsc.reconcile_held_workspace_run(
                ro_root,
                run_namespace=ws_ro["run_namespace"],
                operation_key="neg-ro",
                evidence={
                    "schema": "sensei.reconcile.evidence/1.0",
                    "run_id": ws_ro["manifest"]["native_run_id"],
                    "attempt_id": None,
                    "operation_key": "op-1",
                    "subject_ref": "b" * 64,
                    "store_uuid_sha256": ro_uuid_sha,
                    "lease_generation": 0,
                    "termination_confirmed": True,
                    "outcome": "cancelled",
                },
            )
        self.assertEqual(ctx_ro.exception.code, "readonly_copy_cannot_write")

        # Unavailable storage backend MUST refuse.
        ws_u = wsc.init_code_run_workspace(
            self.ws_root,
            repository_id="github:demo/hold-unavail",
            native_run_id=str(uuid.uuid4()),
            subject_ref="a" * 64,
            storage_backend={"kind": "unavailable", "durable_across_job_loss": False, "single_writer_fenced": False, "authoritative_eligible": False},
        )
        with Store(ws_u["state_dir"], _lookup_only=True) as st_u:
            u_sha = hashlib.sha256(st_u.store_uuid.encode("utf-8")).hexdigest()
        with self.assertRaises(CodeSenseiError) as ctx_u:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=ws_u["run_namespace"],
                operation_key="neg-unavail",
                evidence={
                    "schema": "sensei.reconcile.evidence/1.0",
                    "run_id": ws_u["manifest"]["native_run_id"],
                    "attempt_id": None,
                    "operation_key": "op-1",
                    "subject_ref": "a" * 64,
                    "store_uuid_sha256": u_sha,
                    "lease_generation": 0,
                    "termination_confirmed": True,
                    "outcome": "cancelled",
                },
            )
        self.assertEqual(ctx_u.exception.code, "unsupported_storage_backend")

    def test_staged_held_workspace_reconcile_and_cli(self) -> None:
        repo, base = _init_repo(self.root)
        run_id = str(uuid.uuid4())
        op_key = "op-staged-hold"
        task_obj = _task()
        subject_ref = hashlib.sha256(b"staged-subject").hexdigest()
        ws = wsc.init_code_run_workspace(
            self.ws_root,
            repository_id="github:demo/staged-hold",
            native_run_id=run_id,
            subject_ref=subject_ref,
        )
        calls: list[dict] = []
        with Store(ws["state_dir"]) as st:
            u_sha = hashlib.sha256(st.store_uuid.encode("utf-8")).hexdigest()
            def crash_coder(ev: str, _entry: dict) -> None:
                if ev == "after_launch_intent:Coder":
                    raise _InjectedCrash("coder_launch")
            with self.assertRaises(_InjectedCrash):
                run_staged_workflow(
                    st, repository=repo, base_commit=base, config=_config(), task=task_obj,
                    run_id=run_id, operation_key=op_key, max_repairs=0, stage_executor=_make_executor(calls),
                    sensei_dir=self.ws_root, workspace_run_namespace=ws["run_namespace"],
                    _checkpoint_hook=crash_coder,
                )
            journal = st.setting(_ckpt_key(run_id))
            subject_ref = journal["task_digest"]
            st.set_setting(
                f"workspace-bound-subject:{run_id}",
                {"run_id": run_id, "subject_ref": subject_ref, "bound_at": "2026-12-26T00:00:00Z"},
            )
            held_stage = next(
                v for v in journal["stages"].values()
                if v.get("acknowledgment_state") in {"unknown", "dispatched_unacknowledged"}
            )
            held_attempt = held_stage.get("native_operation_id")
        calls_before = len(calls)

        # Mark manifest held and align its subject_ref with the native staged task_digest.
        mpath = Path(ws["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        mdoc = json.loads(mpath.read_text(encoding="utf-8"))
        mdoc["writer_eligibility"] = "held_requires_reconcile"
        mdoc["subject_ref"] = subject_ref
        mpath.write_text(json.dumps(mdoc, sort_keys=True), encoding="utf-8")

        ev_path = self.root / "staged-evidence.json"
        ev_bad_path = self.root / "staged-evidence-bad.json"
        ev_body_ok = {
            "schema": "sensei.reconcile.evidence/1.0",
            "run_id": run_id,
            "attempt_id": held_attempt,
            "operation_key": op_key,
            "subject_ref": subject_ref,
            "store_uuid_sha256": u_sha,
            "lease_generation": 0,
            "termination_confirmed": True,
            "outcome": "failed",
        }
        ev_ok = self._raw_sign(Path(ws["state_dir"]), ev_body_ok)
        ev_bad = self._raw_sign(Path(ws["state_dir"]), {**ev_body_ok, "outcome": "unknown"})
        ev_path.write_text(json.dumps(ev_ok), encoding="utf-8")
        ev_bad_path.write_text(json.dumps(ev_bad), encoding="utf-8")

        # RS-6FF65D: Unsigned raw body on CLI fails closed with exit 3 reconcile_evidence_unauthenticated.
        ev_unsigned_path = self.root / "staged-evidence-unsigned.json"
        ev_unsigned_path.write_text(json.dumps(ev_body_ok), encoding="utf-8")
        rc_uns, out_uns = _run_cli(
            "--sensei-dir", str(self.ws_root), "--json",
            "workspace", "reconcile",
            "--run-namespace", ws["run_namespace"],
            "--key", "cli-rec-unsigned",
            "--expected-revision", "1",
            "--evidence", str(ev_unsigned_path),
        )
        self.assertEqual(rc_uns, 3)
        self.assertEqual(out_uns["errors"][0]["code"], "reconcile_evidence_unauthenticated")

        # Negative CLI call preserves hold and exits 5.
        rc_bad, out_bad = _run_cli(
            "--sensei-dir", str(self.ws_root), "--json",
            "workspace", "reconcile",
            "--run-namespace", ws["run_namespace"],
            "--key", "cli-rec-bad",
            "--expected-revision", "1",
            "--evidence", str(ev_bad_path),
        )
        self.assertEqual(rc_bad, 5)
        self.assertEqual(out_bad["errors"][0]["code"], "reconcile_evidence_ambiguous")

        # Mismatched expected_revision on staged workflow must fail closed (revision_conflict).
        rc_rev, out_rev = _run_cli(
            "--sensei-dir", str(self.ws_root), "--json",
            "workspace", "reconcile",
            "--run-namespace", ws["run_namespace"],
            "--key", "cli-rec-bad-rev",
            "--expected-revision", "99",
            "--evidence", str(ev_path),
        )
        self.assertEqual(rc_rev, 4)
        self.assertEqual(out_rev["errors"][0]["code"], "revision_conflict")

        # Valid CLI call settles staged hold without redispatch.
        rc_ok, out_ok = _run_cli(
            "--sensei-dir", str(self.ws_root), "--json",
            "workspace", "reconcile",
            "--run-namespace", ws["run_namespace"],
            "--key", "cli-rec-ok",
            "--expected-revision", "1",
            "--evidence", str(ev_path),
        )
        self.assertEqual(rc_ok, 0)
        self.assertTrue(out_ok["data"]["reconciled"])
        self.assertFalse(out_ok["data"]["redispatched"])
        self.assertEqual(out_ok["data"]["writer_eligibility"], "eligible_native_owner")
        self.assertEqual(len(calls), calls_before)

        # RS-D99F4D: Re-applying already-reconciled evidence under a DIFFERENT operation_key refuses.
        with self.assertRaises(CodeSenseiError) as ctx_reuse:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=ws["run_namespace"],
                operation_key="cli-rec-different-key",
                expected_revision=1,
                evidence=ev_ok,
            )
        self.assertEqual(ctx_reuse.exception.code, "operation_key_conflict")

        # CLI core reconcile --evidence path.
        fx = self._create_held_core_run(with_dead_process=True)
        core_ev_path = self.root / "core-evidence.json"
        core_ev_path.write_text(json.dumps(self._evidence_for(fx, outcome="not_sent")), encoding="utf-8")
        rc_core, out_core = _run_cli(
            "--state-dir", str(fx["state_dir"]), "--json",
            "reconcile", fx["run_id"],
            "--key", "cli-core-rec",
            "--expected-revision", str(fx["run"]["revision"]),
            "--evidence", str(core_ev_path),
        )
        self.assertEqual(rc_core, 0)
        self.assertEqual(out_core["state"], "cancelled")
        self.assertIsNone(out_core["data"]["active_attempt_id"])
        self.assertEqual(out_core["data"]["pending_effect_ids"], [])
        self.assertEqual(len(out_core["data"]["attempts"]), 1)

    def test_review_findings_regressions_161(self) -> None:
        # 1. RS-6EB42A / RS-69C91E: Divergent manifest subject_ref vs core run spec_digest refuses
        #    in BOTH active and terminal branches (single canonical subject_ref).
        fx_div = self._create_held_core_run(
            with_dead_process=True,
            wrap_workspace=True,
            manifest_subject_ref="1" * 64,
            hold_manifest=True,
        )
        ev_div = self._evidence_for(fx_div, subject_ref="1" * 64)
        with self.assertRaises(CodeSenseiError) as ctx_div_active:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=fx_div["ws"]["run_namespace"],
                operation_key="rec-div-active",
                evidence=ev_div,
                expected_revision=fx_div["run"]["revision"],
            )
        self.assertEqual(ctx_div_active.exception.code, "subject_mismatch")

        # Settle core run directly so it is terminal; divergent manifest must STILL refuse.
        with RunService(fx_div["state_dir"]) as svc:
            svc.reconcile(
                fx_div["run_id"],
                operation_key="rec-div-core",
                expected_revision=fx_div["run"]["revision"],
                evidence=self._evidence_for(fx_div, outcome="cancelled"),
            )
        with self.assertRaises(CodeSenseiError) as ctx_div_term:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=fx_div["ws"]["run_namespace"],
                operation_key="rec-div-term",
                evidence=ev_div,
                expected_revision=fx_div["run"]["revision"] + 1,
            )
        self.assertEqual(ctx_div_term.exception.code, "subject_mismatch")

        # 2. RS-25091B (a): Simulated crash between Workflow.reconcile commit / manifest update
        #    and workspace-reconcile-held receipt write -> retry succeeds idempotently.
        fx_cr = self._create_held_core_run(with_dead_process=True, wrap_workspace=True, hold_manifest=True)
        ev_cr = self._evidence_for(fx_cr, outcome="cancelled")
        op_cr = "rec-crash-window"
        with RunService(fx_cr["state_dir"]) as svc:
            svc.reconcile(
                fx_cr["run_id"],
                operation_key=op_cr,
                expected_revision=fx_cr["run"]["revision"],
                evidence=ev_cr,
            )
        # Simulate manifest already restored to eligible_native_owner while receipt_key was never written.
        mpath_cr = Path(fx_cr["ws"]["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        mdoc_cr = json.loads(mpath_cr.read_text(encoding="utf-8"))
        mdoc_cr["writer_eligibility"] = "eligible_native_owner"
        mpath_cr.write_text(json.dumps(mdoc_cr, sort_keys=True), encoding="utf-8")
        with mock.patch("code_sensei.workflow.Workflow._launch_supervisor", side_effect=AssertionError("must not redispatch")):
            recovered = wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=fx_cr["ws"]["run_namespace"],
                operation_key=op_cr,
                evidence=ev_cr,
                expected_revision=fx_cr["run"]["revision"],
            )
        self.assertTrue(recovered["reconciled"])
        self.assertFalse(recovered["redispatched"])
        self.assertEqual(recovered["new_attempts"], 0)
        self.assertEqual(recovered["writer_eligibility"], "eligible_native_owner")

        # 2. RS-25091B (b): Simulated crash between receipt write (manifest_restored=False)
        #    and manifest update -> retry finishes manifest restoration & export idempotently.
        fx_cr2 = self._create_held_core_run(with_dead_process=True, wrap_workspace=True, hold_manifest=True)
        ev_cr2 = self._evidence_for(fx_cr2, outcome="failed")
        op_cr2 = "rec-crash-before-manifest"
        with Store(fx_cr2["state_dir"]) as st2:
            st2.set_setting(
                f"workspace-reconcile-held:{fx_cr2['run_id']}:{op_cr2}",
                {
                    "evidence_digest": digest(ev_cr2),
                    "manifest_restored": False,
                    "export_completed": False,
                    "result": {
                        "reconciled": True,
                        "redispatched": False,
                        "new_attempts": 0,
                        "run_namespace": fx_cr2["ws"]["run_namespace"],
                        "run_id": fx_cr2["run_id"],
                        "operation_key": op_cr2,
                        "evidence_digest": digest(ev_cr2),
                        "outcome": "failed",
                        "acknowledgment_state": "acknowledged",
                        "effect_certainty": "confirmed",
                        "next_safe_action": "inspect",
                        "writer_eligibility": "eligible_native_owner",
                    },
                },
            )
        mpath_cr2 = Path(fx_cr2["ws"]["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        self.assertEqual(json.loads(mpath_cr2.read_text(encoding="utf-8"))["writer_eligibility"], "held_requires_reconcile")
        res_cr2 = wsc.reconcile_held_workspace_run(
            self.ws_root,
            run_namespace=fx_cr2["ws"]["run_namespace"],
            operation_key=op_cr2,
            evidence=ev_cr2,
            expected_revision=fx_cr2["run"]["revision"],
        )
        self.assertTrue(res_cr2["reconciled"])
        self.assertIn("export", res_cr2)
        self.assertEqual(json.loads(mpath_cr2.read_text(encoding="utf-8"))["writer_eligibility"], "eligible_native_owner")

        # 2. RS-5B5966 / RS-9B23D6: Crash after export_completed=True / status=pending_manifest_restore
        #    BEFORE manifest rewrite -> retry finishes restoring manifest idempotently.
        fx_cr3 = self._create_held_core_run(with_dead_process=True, wrap_workspace=True, hold_manifest=True)
        ev_cr3 = self._evidence_for(fx_cr3, outcome="cancelled")
        op_cr3 = "rec-crash-manifest-flag-ahead"
        with Store(fx_cr3["state_dir"]) as st3:
            st3.set_setting(
                f"workspace-reconcile-held:{fx_cr3['run_id']}:{op_cr3}",
                {
                    "evidence_digest": digest(ev_cr3),
                    "status": "pending_manifest_restore",
                    "manifest_restored": False,
                    "export_completed": True,
                    "result": {
                        "reconciled": True,
                        "redispatched": False,
                        "new_attempts": 0,
                        "run_namespace": fx_cr3["ws"]["run_namespace"],
                        "run_id": fx_cr3["run_id"],
                        "operation_key": op_cr3,
                        "evidence_digest": digest(ev_cr3),
                        "outcome": "cancelled",
                        "acknowledgment_state": "acknowledged",
                        "effect_certainty": "confirmed",
                        "next_safe_action": "inspect",
                        "writer_eligibility": "eligible_native_owner",
                    },
                },
            )
        mpath_cr3 = Path(fx_cr3["ws"]["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        self.assertEqual(json.loads(mpath_cr3.read_text(encoding="utf-8"))["writer_eligibility"], "held_requires_reconcile")
        # Different operation_key MUST be refused while pending_manifest_restore exists.
        with self.assertRaises(CodeSenseiError) as ctx_inprog:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=fx_cr3["ws"]["run_namespace"],
                operation_key="different-op-while-pending",
                evidence=ev_cr3,
                expected_revision=fx_cr3["run"]["revision"],
            )
        self.assertEqual(ctx_inprog.exception.code, "reconcile_in_progress")
        res_cr3 = wsc.reconcile_held_workspace_run(
            self.ws_root,
            run_namespace=fx_cr3["ws"]["run_namespace"],
            operation_key=op_cr3,
            evidence=ev_cr3,
            expected_revision=fx_cr3["run"]["revision"],
        )
        self.assertTrue(res_cr3["reconciled"])
        self.assertEqual(json.loads(mpath_cr3.read_text(encoding="utf-8"))["writer_eligibility"], "eligible_native_owner")

        # 2b. RS-9B23D6 / RS-5154BB: Fault-injection at export_code_run_to_workspace keeps
        #     manifest.json at held_requires_reconcile until export succeeds; retry finishes cleanly.
        fx_flt = self._create_held_core_run(with_dead_process=True, wrap_workspace=True, hold_manifest=True)
        ev_flt = self._evidence_for(fx_flt, outcome="cancelled")
        op_flt = "rec-export-fault"
        mpath_flt = Path(fx_flt["ws"]["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        with mock.patch("code_sensei.workspace_checkpoint.export_code_run_to_workspace", side_effect=RuntimeError("injected export crash")):
            with self.assertRaises(RuntimeError):
                wsc.reconcile_held_workspace_run(
                    self.ws_root,
                    run_namespace=fx_flt["ws"]["run_namespace"],
                    operation_key=op_flt,
                    evidence=ev_flt,
                    expected_revision=fx_flt["run"]["revision"],
                )
        self.assertEqual(json.loads(mpath_flt.read_text(encoding="utf-8"))["writer_eligibility"], "held_requires_reconcile")
        res_flt = wsc.reconcile_held_workspace_run(
            self.ws_root,
            run_namespace=fx_flt["ws"]["run_namespace"],
            operation_key=op_flt,
            evidence=ev_flt,
            expected_revision=fx_flt["run"]["revision"],
        )
        self.assertTrue(res_flt["reconciled"])
        self.assertEqual(json.loads(mpath_flt.read_text(encoding="utf-8"))["writer_eligibility"], "eligible_native_owner")

        # 2c. RS-6FF65D: Unsigned, tampered, and wrong-key HMAC envelopes fail closed (exit 3).
        fx_hmac = self._create_held_core_run(with_dead_process=True)
        good_env = self._evidence_for(fx_hmac, outcome="cancelled")
        tampered_env = {"schema": good_env["schema"], "body": {**good_env["body"], "outcome": "failed"}, "mac": good_env["mac"]}
        wrong_key_env = self._raw_sign(fx_flt["state_dir"], good_env["body"])
        with RunService(fx_hmac["state_dir"]) as svc_h:
            for lbl, bad_env in (("unsigned", good_env["body"]), ("tampered", tampered_env), ("wrong-key", wrong_key_env)):
                with self.subTest(hmac_case=lbl):
                    with self.assertRaises(CodeSenseiError) as ctx_h:
                        svc_h.reconcile(
                            fx_hmac["run_id"],
                            operation_key=f"hmac-{lbl}",
                            expected_revision=fx_hmac["run"]["revision"],
                            evidence=bad_env,
                        )
                    self.assertEqual(ctx_h.exception.code, "reconcile_evidence_unauthenticated")
                    self.assertEqual(ctx_h.exception.exit_code, 3)

        # 2d. RS-47647E: Non-uncertainty blockers are preserved on observed effect-only reconcile.
        fx_pres = self._create_held_core_run(extra_effect="verifier.capture")
        with Store(fx_pres["state_dir"]) as st_p:
            run_p = st_p.run(fx_pres["run_id"])
            run_p["blockers"].append({"code": "policy_hold", "effect_outcome": "known", "message": "Keep me"})
            st_p.db.execute("UPDATE runs SET document=? WHERE run_id=?", (json.dumps(run_p, sort_keys=True), fx_pres["run_id"]))
        ev_obs = self._evidence_for(
            fx_pres,
            operation_key=fx_pres["effect_op_key"],
            outcome="observed",
            effect_receipt={
                "effect_id": fx_pres["effect_id"],
                "operation_key": fx_pres["effect_op_key"],
                "outcome": "observed",
                "termination_confirmed": True,
            },
        )
        with RunService(fx_pres["state_dir"]) as svc_p:
            settled_p = svc_p.reconcile(
                fx_pres["run_id"],
                operation_key="rec-preserve-blocker",
                expected_revision=fx_pres["run"]["revision"],
                evidence=ev_obs,
            )
        codes_p = {b["code"] for b in settled_p["blockers"]}
        self.assertIn("policy_hold", codes_p)
        self.assertIn("continuation_required", codes_p)

        # 2. RS-026BAC / RS-AC6102: Historical non-held events preserve replay hint; unknown events stay unknown/hold.
        with Store(fx_cr3["state_dir"]) as st3_ev:
            fake_acc_evs = [
                {"event_id": "ea1", "seq": 1, "type": "candidate.frozen", "at": "2026-12-26T00:00:00Z"},
                {"event_id": "ea2", "seq": 2, "type": "run.accepted", "at": "2026-12-26T00:00:01Z"},
                {"event_id": "ea3", "seq": 3, "type": "future.unlisted.event", "at": "2026-12-26T00:00:02Z"},
            ]
            with mock.patch.object(Store, "events", return_value=fake_acc_evs):
                _, exported_acc = wsc._map_core_workflow_export(
                    st3_ev, fx_cr3["ws"]["manifest"], Path(fx_cr3["ws"]["run_dir"]), run_id=fx_cr3["run_id"], correlation_id="CORR-ACC"
                )
        by_eid = {e["event_id"]: e for e in exported_acc}
        for eid in ("ea1", "ea2"):
            self.assertEqual(by_eid[eid]["acknowledgment_state"], "acknowledged")
            self.assertEqual(by_eid[eid]["next_safe_action"], "replay")
        self.assertEqual(by_eid["ea3"]["acknowledgment_state"], "unknown")
        self.assertEqual(by_eid["ea3"]["next_safe_action"], "hold")

        # 3. RS-6349E6: Omitted --expected-revision rejected on CLI and core API path.
        ev_rev_path = self.root / "ev-rev.json"
        ev_rev_path.write_text(json.dumps(self._evidence_for(fx_cr)), encoding="utf-8")
        rc_norev, out_norev = _run_cli(
            "--sensei-dir", str(self.ws_root), "--json",
            "workspace", "reconcile",
            "--run-namespace", fx_cr["ws"]["run_namespace"],
            "--key", "cli-no-rev",
            "--evidence", str(ev_rev_path),
        )
        self.assertEqual(rc_norev, 2)
        self.assertEqual(out_norev["errors"][0]["code"], "invalid_cli")
        with self.assertRaises(CodeSenseiError) as ctx_norev:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=fx_cr["ws"]["run_namespace"],
                operation_key="api-no-rev",
                evidence=ev_cr,
                expected_revision=None,
            )
        self.assertEqual(ctx_norev.exception.code, "revision_required")

        # 4. RS-A844E4: blocked run without known effect_outcome / resume recovery exports hold/unknown.
        fx_blk = self._create_held_core_run(with_dead_process=True, wrap_workspace=True)
        with Store(fx_blk["state_dir"]) as st_blk:
            fake_blocked = {
                **fx_blk["run"],
                "active_attempt_id": None,
                "pending_effect_ids": [],
                "blockers": [{"code": "operator_review_needed", "message": "Needs review", "recovery": []}],
            }
            with mock.patch.object(Store, "run", return_value=fake_blocked), mock.patch.object(
                Store, "lease", return_value={"state": "held"}
            ):
                ckpts, _ = wsc._map_core_workflow_export(
                    st_blk, fx_blk["ws"]["manifest"], Path(fx_blk["ws"]["run_dir"]), run_id=fx_blk["run_id"], correlation_id="CORR-BLK"
                )
        self.assertEqual(ckpts[0]["acknowledgment_state"], "unknown")
        self.assertEqual(ckpts[0]["effect_certainty"], "unknown")
        self.assertEqual(ckpts[0]["next_safe_action"], "hold")

        # 5. RS-456EC6: Staged journal with no held stage records workspace_reconciliation explicitly.
        st_run_id = str(uuid.uuid4())
        st_subj = "c" * 64
        ws_st = wsc.init_code_run_workspace(
            self.ws_root, repository_id="github:demo/staged-top", native_run_id=st_run_id, subject_ref=st_subj
        )
        with Store(ws_st["state_dir"]) as st_top:
            st_uuid = hashlib.sha256(st_top.store_uuid.encode("utf-8")).hexdigest()
            st_top.set_setting(
                f"staged-workflow-checkpoint:{st_run_id}",
                {
                    "operation_key": "op-top-staged",
                    "stages": {
                        "plan": {
                            "workspace_stage_id": "code:plan",
                            "sequence": 1,
                            "acknowledgment_state": "acknowledged",
                            "execution_state": "completed",
                            "effect_certainty": "confirmed",
                            "next_safe_action": "inspect",
                            "native_operation_id": "op-top-staged:plan:0",
                        }
                    },
                },
            )
        mpath_st = Path(ws_st["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        mdoc_st = json.loads(mpath_st.read_text(encoding="utf-8"))
        mdoc_st["writer_eligibility"] = "held_requires_reconcile"
        mpath_st.write_text(json.dumps(mdoc_st, sort_keys=True), encoding="utf-8")
        res_top = wsc.reconcile_held_workspace_run(
            self.ws_root,
            run_namespace=ws_st["run_namespace"],
            operation_key="rec-top-staged",
            expected_revision=1,
            evidence=self._raw_sign(Path(ws_st["state_dir"]), {
                "schema": "sensei.reconcile.evidence/1.0",
                "run_id": st_run_id,
                "attempt_id": None,
                "operation_key": "op-top-staged",
                "subject_ref": st_subj,
                "store_uuid_sha256": st_uuid,
                "lease_generation": 0,
                "termination_confirmed": True,
                "outcome": "cancelled",
            }),
        )
        self.assertTrue(res_top["reconciled"])
        with Store(ws_st["state_dir"], _lookup_only=True) as st_top_check:
            j = st_top_check.setting(f"staged-workflow-checkpoint:{st_run_id}")
            self.assertEqual(j["workspace_reconciliation"]["operation_key"], "rec-top-staged")
            self.assertEqual(j["workspace_reconciliation"]["outcome"], "cancelled")

        # 6. RS-06263F (a): Crash right after _atomic_write_private(manifest_path, ...) BEFORE final
        #    set_setting(status="completed") -> require_writer_eligible, unrelated export, and
        #    different-key reconcile ALL refuse reconcile_in_progress; same-key retry completes cleanly.
        fx_pm = self._create_held_core_run(with_dead_process=True, wrap_workspace=True, hold_manifest=True)
        ev_pm = self._evidence_for(fx_pm, outcome="cancelled")
        op_pm = "rec-crash-post-manifest-write"
        mpath_pm = Path(fx_pm["ws"]["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        orig_set_setting = Store.set_setting

        def _crash_on_completed(store_self, name, document):
            if name == f"workspace-reconcile-held:{fx_pm['run_id']}:{op_pm}" and document.get("status") == "completed":
                raise RuntimeError("injected crash before completed receipt")
            return orig_set_setting(store_self, name, document)

        with mock.patch.object(Store, "set_setting", _crash_on_completed):
            with self.assertRaises(RuntimeError):
                wsc.reconcile_held_workspace_run(
                    self.ws_root,
                    run_namespace=fx_pm["ws"]["run_namespace"],
                    operation_key=op_pm,
                    evidence=ev_pm,
                    expected_revision=fx_pm["run"]["revision"],
                )
        # Manifest was written, but final status="completed" was NOT yet persisted.
        self.assertEqual(json.loads(mpath_pm.read_text(encoding="utf-8"))["writer_eligibility"], "eligible_native_owner")
        with self.assertRaises(CodeSenseiError) as ctx_rwe:
            wsc.require_writer_eligible(self.ws_root, run_namespace=fx_pm["ws"]["run_namespace"])
        self.assertEqual(ctx_rwe.exception.code, "reconcile_in_progress")
        with self.assertRaises(CodeSenseiError) as ctx_exp:
            wsc.export_code_run_to_workspace(self.ws_root, run_namespace=fx_pm["ws"]["run_namespace"])
        self.assertEqual(ctx_exp.exception.code, "reconcile_in_progress")
        with self.assertRaises(CodeSenseiError) as ctx_diff:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=fx_pm["ws"]["run_namespace"],
                operation_key="different-key-after-manifest-write",
                evidence=ev_pm,
                expected_revision=fx_pm["run"]["revision"],
            )
        self.assertEqual(ctx_diff.exception.code, "reconcile_in_progress")
        # Same operation_key retry finishes cleanly with zero redispatch.
        with mock.patch("code_sensei.workflow.Workflow._launch_supervisor", side_effect=AssertionError("must not redispatch")):
            done_pm = wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=fx_pm["ws"]["run_namespace"],
                operation_key=op_pm,
                evidence=ev_pm,
                expected_revision=fx_pm["run"]["revision"],
            )
        self.assertTrue(done_pm["reconciled"])
        self.assertEqual(done_pm["writer_eligibility"], "eligible_native_owner")
        # Now require_writer_eligible and export_code_run_to_workspace succeed.
        self.assertEqual(
            wsc.require_writer_eligible(self.ws_root, run_namespace=fx_pm["ws"]["run_namespace"])["writer_eligibility"],
            "eligible_native_owner",
        )
        wsc.export_code_run_to_workspace(self.ws_root, run_namespace=fx_pm["ws"]["run_namespace"])

        # 6. RS-06263F (b): Staged-branch crash inside _finalize_manifest_and_export recovers idempotently.
        st2_id = str(uuid.uuid4())
        st2_subj = "d" * 64
        ws_st2 = wsc.init_code_run_workspace(
            self.ws_root, repository_id="github:demo/staged-crash", native_run_id=st2_id, subject_ref=st2_subj
        )
        with Store(ws_st2["state_dir"]) as st2_s:
            st2_uuid = hashlib.sha256(st2_s.store_uuid.encode("utf-8")).hexdigest()
            st2_s.set_setting(
                f"staged-workflow-checkpoint:{st2_id}",
                {
                    "operation_key": "op-st2",
                    "task_digest": st2_subj,
                    "stages": {
                        "attempt": {
                            "workspace_stage_id": "code:attempt",
                            "sequence": 1,
                            "acknowledgment_state": "unknown",
                            "execution_state": "unknown",
                            "effect_certainty": "unknown",
                            "next_safe_action": "hold",
                            "native_operation_id": "att-st2",
                        }
                    },
                },
            )
        mpath_st2 = Path(ws_st2["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        mdoc_st2 = json.loads(mpath_st2.read_text(encoding="utf-8"))
        mdoc_st2["writer_eligibility"] = "held_requires_reconcile"
        mpath_st2.write_text(json.dumps(mdoc_st2, sort_keys=True), encoding="utf-8")
        ev_st2 = self._raw_sign(Path(ws_st2["state_dir"]), {
            "schema": "sensei.reconcile.evidence/1.0",
            "run_id": st2_id,
            "attempt_id": "att-st2",
            "operation_key": "op-st2",
            "subject_ref": st2_subj,
            "store_uuid_sha256": st2_uuid,
            "lease_generation": 0,
            "termination_confirmed": True,
            "outcome": "failed",
        })
        with mock.patch("code_sensei.workspace_checkpoint.export_code_run_to_workspace", side_effect=RuntimeError("staged export crash")):
            with self.assertRaises(RuntimeError):
                wsc.reconcile_held_workspace_run(
                    self.ws_root,
                    run_namespace=ws_st2["run_namespace"],
                    operation_key="rec-st2",
                    expected_revision=1,
                    evidence=ev_st2,
                )
        self.assertEqual(json.loads(mpath_st2.read_text(encoding="utf-8"))["writer_eligibility"], "held_requires_reconcile")
        res_st2 = wsc.reconcile_held_workspace_run(
            self.ws_root,
            run_namespace=ws_st2["run_namespace"],
            operation_key="rec-st2",
            expected_revision=1,
            evidence=ev_st2,
        )
        self.assertTrue(res_st2["reconciled"])
        self.assertEqual(json.loads(mpath_st2.read_text(encoding="utf-8"))["writer_eligibility"], "eligible_native_owner")

        # 6. RS-415D24: Workspace-only hold missing native workspace-bound-subject refuses exit 3.
        ub_id = str(uuid.uuid4())
        ub_subj = "e" * 64
        ws_ub = wsc.init_code_run_workspace(
            self.ws_root, repository_id="github:demo/unbound", native_run_id=ub_id, subject_ref=ub_subj
        )
        with Store(ws_ub["state_dir"]) as st_ub:
            ub_uuid = hashlib.sha256(st_ub.store_uuid.encode("utf-8")).hexdigest()
            with st_ub.transaction() as db:
                db.execute("DELETE FROM settings WHERE name=?", (f"workspace-bound-subject:{ub_id}",))
        mpath_ub = Path(ws_ub["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        mdoc_ub = json.loads(mpath_ub.read_text(encoding="utf-8"))
        mdoc_ub["writer_eligibility"] = "held_requires_reconcile"
        mpath_ub.write_text(json.dumps(mdoc_ub, sort_keys=True), encoding="utf-8")
        with self.assertRaises(CodeSenseiError) as ctx_ub:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=ws_ub["run_namespace"],
                operation_key="rec-ub",
                expected_revision=1,
                evidence=self._raw_sign(Path(ws_ub["state_dir"]), {
                    "schema": "sensei.reconcile.evidence/1.0",
                    "run_id": ub_id,
                    "attempt_id": None,
                    "operation_key": "op-ub",
                    "subject_ref": ub_subj,
                    "store_uuid_sha256": ub_uuid,
                    "lease_generation": 0,
                    "termination_confirmed": True,
                    "outcome": "cancelled",
                }),
            )
        self.assertEqual(ctx_ub.exception.code, "reconcile_unverifiable_subject")
        self.assertEqual(ctx_ub.exception.exit_code, 3)

        # 7. RS-58E085: Staged journal with subject_ref != task_digest refuses subject_mismatch.
        st3_id = str(uuid.uuid4())
        ws_st3 = wsc.init_code_run_workspace(
            self.ws_root, repository_id="github:demo/staged-div-subj", native_run_id=st3_id, subject_ref="1" * 64
        )
        with Store(ws_st3["state_dir"]) as st3_s:
            st3_uuid = hashlib.sha256(st3_s.store_uuid.encode("utf-8")).hexdigest()
            st3_s.set_setting(
                f"staged-workflow-checkpoint:{st3_id}",
                {
                    "operation_key": "op-st3",
                    "subject_ref": "1" * 64,
                    "task_digest": "2" * 64,
                    "stages": {
                        "attempt": {
                            "workspace_stage_id": "code:attempt",
                            "sequence": 1,
                            "acknowledgment_state": "unknown",
                            "execution_state": "unknown",
                            "effect_certainty": "unknown",
                            "next_safe_action": "hold",
                            "native_operation_id": "att-st3",
                        }
                    },
                },
            )
        mpath_st3 = Path(ws_st3["run_dir"]) / wsc.RUN_MANIFEST_FILENAME
        mdoc_st3 = json.loads(mpath_st3.read_text(encoding="utf-8"))
        mdoc_st3["writer_eligibility"] = "held_requires_reconcile"
        mpath_st3.write_text(json.dumps(mdoc_st3, sort_keys=True), encoding="utf-8")
        with self.assertRaises(CodeSenseiError) as ctx_st3:
            wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=ws_st3["run_namespace"],
                operation_key="rec-st3",
                expected_revision=1,
                evidence=self._raw_sign(Path(ws_st3["state_dir"]), {
                    "schema": "sensei.reconcile.evidence/1.0",
                    "run_id": st3_id,
                    "attempt_id": "att-st3",
                    "operation_key": "op-st3",
                    "subject_ref": "1" * 64,
                    "store_uuid_sha256": st3_uuid,
                    "lease_generation": 0,
                    "termination_confirmed": True,
                    "outcome": "failed",
                }),
            )
        self.assertEqual(ctx_st3.exception.code, "subject_mismatch")

        # 8. RS-851735: Crash window with status=pending_manifest_restore, export_completed=True,
        #    manifest_restored=False, manifest already eligible_native_owner -> retry completes
        #    with ZERO redundant export_code_run_to_workspace calls.
        fx_skip = self._create_held_core_run(with_dead_process=True, wrap_workspace=True, hold_manifest=False)
        ev_skip = self._evidence_for(fx_skip, outcome="cancelled")
        op_skip = "rec-skip-redundant-export"
        with Store(fx_skip["state_dir"]) as st_skip:
            st_skip.set_setting(
                f"workspace-reconcile-held:{fx_skip['run_id']}:{op_skip}",
                {
                    "evidence_digest": digest(ev_skip),
                    "status": "pending_manifest_restore",
                    "manifest_restored": False,
                    "export_completed": True,
                    "result": {
                        "reconciled": True,
                        "redispatched": False,
                        "new_attempts": 0,
                        "run_namespace": fx_skip["ws"]["run_namespace"],
                        "run_id": fx_skip["run_id"],
                        "operation_key": op_skip,
                        "evidence_digest": digest(ev_skip),
                        "outcome": "cancelled",
                        "acknowledgment_state": "acknowledged",
                        "effect_certainty": "confirmed",
                        "next_safe_action": "inspect",
                        "writer_eligibility": "eligible_native_owner",
                    },
                },
            )
        export_calls = []
        orig_export = wsc.export_code_run_to_workspace

        def _spy_export(*args, **kwargs):
            export_calls.append((args, kwargs))
            return orig_export(*args, **kwargs)

        with mock.patch("code_sensei.workspace_checkpoint.export_code_run_to_workspace", side_effect=_spy_export):
            res_skip = wsc.reconcile_held_workspace_run(
                self.ws_root,
                run_namespace=fx_skip["ws"]["run_namespace"],
                operation_key=op_skip,
                expected_revision=fx_skip["run"]["revision"],
                evidence=ev_skip,
            )
        self.assertTrue(res_skip["reconciled"])
        self.assertEqual(len(export_calls), 0)
        with Store(fx_skip["state_dir"], _lookup_only=True) as st_skip_chk:
            rec_skip = st_skip_chk.setting(f"workspace-reconcile-held:{fx_skip['run_id']}:{op_skip}")
            self.assertEqual(rec_skip["status"], "completed")

        # 9. RS-97D83E: effect.prepared / attempt.prepared export intent_committed + inspect.
        with Store(fx_skip["state_dir"]) as st_ev9:
            fake_prep_evs = [
                {"event_id": "ep1", "seq": 1, "type": "effect.prepared", "at": "2026-12-26T00:00:00Z"},
                {"event_id": "ep2", "seq": 2, "type": "attempt.prepared", "at": "2026-12-26T00:00:01Z"},
                {"event_id": "ep3", "seq": 3, "type": "intent.committed", "at": "2026-12-26T00:00:02Z"},
            ]
            with mock.patch.object(Store, "events", return_value=fake_prep_evs):
                _, exported_prep = wsc._map_core_workflow_export(
                    st_ev9, fx_skip["ws"]["manifest"], Path(fx_skip["ws"]["run_dir"]), run_id=fx_skip["run_id"], correlation_id="CORR-PREP"
                )
        prep_by_id = {e["event_id"]: e for e in exported_prep}
        for eid in ("ep1", "ep2"):
            self.assertEqual(prep_by_id[eid]["acknowledgment_state"], "intent_committed")
            self.assertEqual(prep_by_id[eid]["next_safe_action"], "inspect")
        self.assertEqual(prep_by_id["ep3"]["acknowledgment_state"], "intent_committed")
        self.assertEqual(prep_by_id["ep3"]["next_safe_action"], "reconcile")

        # 10. RS-C8CEB8 / RS-5055C8: blocked run with only known/non-uncertain blocker,
        #     no pending effects, and non-quarantined lease refuses reconcile_not_held.
        fx_notheld = self._create_held_core_run(extra_effect="verifier.capture", quarantine_lease=False)
        with Store(fx_notheld["state_dir"]) as st_nh:
            run_nh = st_nh.run(fx_notheld["run_id"])
            run_nh["pending_effect_ids"] = []
            run_nh["blockers"] = [{"code": "operator_review_needed", "effect_outcome": "known", "message": "Not uncertain"}]
            st_nh.db.execute("UPDATE runs SET document=? WHERE run_id=?", (json.dumps(run_nh, sort_keys=True), fx_notheld["run_id"]))
        with RunService(fx_notheld["state_dir"]) as svc_nh:
            with self.assertRaises(CodeSenseiError) as ctx_nh:
                svc_nh.reconcile(
                    fx_notheld["run_id"],
                    operation_key="rec-not-held",
                    expected_revision=fx_notheld["run"]["revision"],
                    evidence=self._evidence_for(fx_notheld, effect_receipt=None),
                )
        self.assertEqual(ctx_nh.exception.code, "reconcile_not_held")

        # 11. RS-1BFF8F: active attempt with recorded_proc=None rejects caller-supplied process_receipt.
        fx_noproc = self._create_held_core_run(with_dead_process=False, with_live_process=False)
        with RunService(fx_noproc["state_dir"]) as svc_np:
            with self.assertRaises(CodeSenseiError) as ctx_np:
                svc_np.reconcile(
                    fx_noproc["run_id"],
                    operation_key="rec-forged-proc",
                    expected_revision=fx_noproc["run"]["revision"],
                    evidence=self._evidence_for(
                        fx_noproc,
                        process_receipt={
                            "invocation_id": str(uuid.uuid4()),
                            "pid": 999999,
                            "pgid": 999999,
                            "supervisor_pid": os.getpid(),
                            "started_unix_ms": 1700000000000,
                            "executable_sha256": "0" * 64,
                        },
                    ),
                )
        self.assertEqual(ctx_np.exception.code, "reconcile_identity_mismatch")

        # 12. RS-CA59EF: pending executor.start with no effect_receipt refuses reconcile_evidence_incomplete.
        with RunService(fx_noproc["state_dir"]) as svc_es:
            with self.assertRaises(CodeSenseiError) as ctx_es:
                svc_es.reconcile(
                    fx_noproc["run_id"],
                    operation_key="rec-missing-exec-receipt",
                    expected_revision=fx_noproc["run"]["revision"],
                    evidence=self._evidence_for(fx_noproc, outcome="not_sent", effect_receipt=None),
                )
        self.assertEqual(ctx_es.exception.code, "reconcile_evidence_incomplete")


if __name__ == "__main__":
    unittest.main()
