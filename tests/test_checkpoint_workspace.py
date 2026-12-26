"""Comprehensive conformance and recovery tests for CodeSensei #139 / Manager #124."""
from __future__ import annotations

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
_MGR_FIXTURES = Path(
    "/Users/master/.gemini/antigravity/worktrees/manager-sensei/epic123_checkpoint_handoff/fixtures/workspace-v1"
)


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
        # Verify Manager #124 fixtures if present locally.
        if _MGR_FIXTURES.is_dir():
            report = wsc.verify_manager_124_fixtures(_MGR_FIXTURES)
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
        # 3. qualified hosted_durable_private with original identity -> eligible
        ok_sec = wsc.attach_secondary_runner_writer(
            self.ws_root,
            run_namespace=ws["run_namespace"],
            storage_backend={"kind": "hosted_durable_private", "durable_across_job_loss": True, "single_writer_fenced": True, "authoritative_eligible": True, "backend_ref": "private-bucket:cs-139"},
            expected_store_uuid_sha256=orig_uuid_sha,
            expected_subject_ref=self.subject_ref,
            writer_authorized=True,
        )
        self.assertTrue(ok_sec["eligible"])
        self.assertEqual(ok_sec["state"], "writer_eligible")
        self.assertEqual(ok_sec["store_uuid_sha256"], orig_uuid_sha)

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
                "calls": 1,
            }
            res_b = reconcile_staged_workflow(
                st_b, run_id=run_b, repository=repo_b, base_commit=base_b, config=_config(), task=_task(),
                operation_key="op-probe-b", max_repairs=0, stage_executor=_make_executor(calls_b),
                original_status_probe=lambda stage, _entry: resolved_plan if stage == "plan" else {"status": "unknown"},
            )
            self.assertTrue(res_b["verified_pass"])
            self.assertEqual([c["stage"] for c in calls_b], ["Coder", "SelfReviewer"])
            self.assertEqual(res_b["new_model_calls"], 2)

    def test_concurrent_writer_and_provider_run_hold_controls(self) -> None:
        run_id = str(uuid.uuid4())
        ws = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/lock", native_run_id=run_id, subject_ref=self.subject_ref)
        with Store(ws["state_dir"]) as st:
            uuid_sha = hashlib.sha256(st.store_uuid.encode()).hexdigest()
            # Simulate active dispatch guard held by another writer.
            with st.guard(run_id, "dispatch"):
                held = wsc.attach_secondary_runner_writer(
                    self.ws_root,
                    run_namespace=ws["run_namespace"],
                    storage_backend={"kind": "hosted_durable_private", "durable_across_job_loss": True, "single_writer_fenced": True, "authoritative_eligible": True},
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
        ws_ret = wsc.init_code_run_workspace(self.ws_root, repository_id="github:demo/ret", native_run_id=run_ret, subject_ref=self.subject_ref)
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
                    storage_backend={"kind": "hosted_durable_private", "durable_across_job_loss": True, "single_writer_fenced": True, "authoritative_eligible": True},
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


if __name__ == "__main__":
    unittest.main()
