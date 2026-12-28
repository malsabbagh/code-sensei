"""Round-2 regression tests for P0-1 failed-check repair and P0-2 build-receipt lineage.

No skips are used anywhere in this suite so ``qualify_installed.py`` accepts it
unchanged across CI shards.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any

from unittest import mock

from code_sensei.build_receipt import record_build_receipt, verify_build_receipt
from code_sensei.delivery_integrity import (
    compute_git_diff_tree_inventory,
    inspect_candidate_handoff,
    reconcile_delivery_integrity,
)
from code_sensei.errors import CodeSenseiError
from code_sensei.staged_runner import (
    _MAX_BUILD_ARTIFACT_BYTES,
    _MAX_DIAGNOSTIC_EXCERPT_CHARS,
    _bounded_diagnostic_excerpt,
    _hash_declared_build_inputs,
    _normalize_build_spec,
    _run_independent_checks_with_diagnostics,
    _stream_hash_regular_file,
    reconcile_staged_workflow,
    replay_staged_workflow,
    run_staged_workflow,
)
from code_sensei.store import Store


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_repo(root: Path) -> tuple[Path, str]:
    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@local.invalid")
    (repo / "src").mkdir()
    (repo / "src" / "math_ops.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (repo / "src" / "old_name.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "src" / "obsolete.py").write_text("UNUSED = True\n", encoding="utf-8")
    (repo / "scripts").mkdir()
    (repo / "scripts" / "tool.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "check_math.py").write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, str(Path('src').resolve()))\n"
        "import math_ops\n"
        "got = math_ops.add(2, 3)\n"
        "if got != 5:\n"
        "    print(f'ASSERTION_FAILED expected=5 got={got}', file=sys.stderr)\n"
        "    print(json.dumps({'schema': 'sensei.code.assertion-failure/1.0', 'check_id': 'chk-math', "
        "'outcome_ids': ['ac-add'], 'expected': 5, 'observed': got}))\n"
        "    raise SystemExit(1)\n"
        "print('OK')\n",
        encoding="utf-8",
    )
    (repo / "build_pkg.py").write_text(
        "import io, tarfile\n"
        "from pathlib import Path\n"
        "out = Path('dist') / 'pkg.tar.gz'\n"
        "out.parent.mkdir(parents=True, exist_ok=True)\n"
        "data = Path('src/math_ops.py').read_bytes()\n"
        "with tarfile.open(out, 'w:gz') as tf:\n"
        "    info = tarfile.TarInfo('math_ops.py')\n"
        "    info.size = len(data)\n"
        "    info.mtime = 0\n"
        "    info.uid = 0\n"
        "    info.gid = 0\n"
        "    info.uname = ''\n"
        "    info.gname = ''\n"
        "    tf.addfile(info, io.BytesIO(data))\n"
        "print(str(out))\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "--no-gpg-sign", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    return repo, base


def _base_config() -> dict[str, Any]:
    return {
        "schema": "sensei.code.staged-workflow-config/1",
        "default_route": {
            "provider": "claude-code",
            "model": "claude-sonnet-5",
            "route_mode": "live_provider",
            "qualified": True,
            "health": "healthy",
            "capabilities": ["plan", "edit", "review", "structured_output"],
        },
        "stage_overrides": {
            "Coder": {
                "provider": "codex",
                "model": "gpt-5.6-luna",
                "route_mode": "live_provider",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["edit", "structured_output"],
            },
            "SelfReviewer": {
                "provider": "claude-code",
                "model": "claude-haiku-4-5-20251001",
                "route_mode": "live_provider",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["review", "structured_output"],
            },
        },
    }


def _base_task(
    *,
    write_scope: list[str] | None = None,
    checks: list[dict[str, Any]] | None = None,
    build: dict[str, Any] | None = None,
    permitted_runner_outputs: list[str] | None = None,
    permitted_effects: list[str] | None = None,
) -> dict[str, Any]:
    task: dict[str, Any] = {
        "story_id": "round2-p0",
        "story_revision": 1,
        "goal": "Fix add(a, b) to return a + b.",
        "acceptance_criteria": ["add(2, 3) returns 5"],
        "intended_outcome_ids": ["ac-add"],
        "permitted_write_scope": write_scope or ["src/math_ops.py"],
        "read_scope": ["src", "tests", "build_pkg.py"],
        "permitted_effects": permitted_effects or ["modify"],
        "permitted_runner_outputs": permitted_runner_outputs or [],
        "checks": checks if checks is not None else [
            {
                "check_id": "chk-math",
                "command": [sys.executable, "tests/check_math.py"],
                "repair_evidence": "sensei.code.assertion-failure/1.0",
                "kind": "behavioral",
                "mandatory": True,
                "phase": "candidate",
                "outcome_ids": ["ac-add"],
            }
        ],
    }
    if build is not None:
        task["build"] = build
    return task


def _plan_output(target_path: str = "src/math_ops.py") -> dict[str, Any]:
    return {
        "summary": "Fix add implementation.",
        "steps": [
            {
                "step_id": "s1",
                "order": 1,
                "description": "Replace subtraction with addition.",
                "target_paths": [target_path],
                "verification_checks": ["chk-math"],
            }
        ],
        "scope_summary": [target_path],
        "risks": [],
    }


def _coder_output(changes: list[dict[str, Any]], *, effects: list[str] | None = None) -> dict[str, Any]:
    return {
        "summary": "Updated math_ops.add.",
        "changes": changes,
        "claimed_steps": ["s1"],
        "claimed_outcomes": ["ac-add"],
        "claimed_effects": effects or ["modify"],
        "claimed_checks": ["chk-math"],
        "unresolved_work": [],
    }


def _clean_sr() -> dict[str, Any]:
    return {"clean": True, "summary": "No issues found.", "findings": []}


def _meta(stage: str, route: dict[str, Any]) -> dict[str, Any]:
    return {
        "observed_route": {
            "provider": route["provider"],
            "model": route["model"],
        },
        "usage_cost": "unknown",
        "calls": 1,
    }


class Round2FailedCheckRepairTests(unittest.TestCase):
    def test_completed_check_is_sanitized_before_next_check(self):
        with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "state") as store:
            repo, base = _init_repo(Path(tmp))
            checks = [dict(_base_task()["checks"][0], check_id=key) for key in ("math", "other")]
            retained = []
            put = store.put_blob

            def save(data, **kwargs):
                self.assertNotIn(b"fixture@example.invalid", data)
                retained.append(data)
                return put(data, **kwargs)

            def run(*args, **kwargs):
                key = checks[len(retained)]["check_id"]
                self.assertEqual(len(retained), run_check.call_count - 1)
                report = dict(schema="sensei.code.assertion-failure/1.0", check_id=key,
                              outcome_ids=checks[0]["outcome_ids"], expected=5,
                              observed="fixture@example.invalid")
                return mock.Mock(stdout=json.dumps(report).encode(), stderr=b"fixture@example.invalid",
                                 exit_code=1, timed_out=False, cancelled=False, output_limited=False)

            tree = _git(repo, "rev-parse", "HEAD^{tree}")
            with mock.patch.object(store, "put_blob", side_effect=save), \
                    mock.patch("code_sensei.staged_runner.run_bounded", side_effect=run) as run_check:
                observations, meta = _run_independent_checks_with_diagnostics(
                    repo, checks, phase="candidate", commit=base, tree=tree, diagnostic_store=store,
                )
            self.assertEqual(len(observations), 2)
            self.assertEqual(len(retained), 2)
            for key, raw in zip(("math", "other"), retained):
                self.assertNotIn("assertion_data", meta[key])
                self.assertNotIn("assertion_stderr", meta[key])
                self.assertEqual(meta[key]["diagnostic_sha256"], _sha256_bytes(raw))
                self.assertNotIn("fixture@example.invalid", str(meta[key]))

    def test_aggregate_repair_capacity_stops_before_loading_another_blob(self):
        from code_sensei.staged_runner import _repair_diagnostic

        checks = [dict(check_id=key, outcome_ids=["ac-add"], evidence_digest="1" * 64)
                  for key in ("one", "two", "three")]
        data = b"x" * 300
        sha = _sha256_bytes(data)
        meta = {c["check_id"]: dict(diagnostic_sha256=sha, diagnostic_bytes=len(data),
                                    reason="unittest_assertion_failure", excerpt="excerpt") for c in checks}
        store = mock.Mock()
        store.get_blob.return_value = data
        with mock.patch("code_sensei.staged_runner.MAX_STAGE_WIRE_BYTES", 680):
            with self.assertRaises(CodeSenseiError) as caught:
                _repair_diagnostic(store, 0, checks, meta)
        self.assertEqual(caught.exception.code, "stage_input_capacity")
        self.assertLessEqual(store.get_blob.call_count, 1)

    def test_literal_labels_survive_and_only_emitted_check_tokens_block_edits(self):
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_runner import _apply_coder_changes, _repair_diagnostic, _retain_check_diagnostics

        check = dict(check_id="unit", outcome_ids=["ac-add"], evidence_digest="1" * 64)
        literal = "<<CS_EMAIL_1>>"
        untouched = "<<CK_EMAIL_9>>"
        report = dict(schema="sensei.code.assertion-failure/1.0", check_id="unit",
                      outcome_ids=["ac-add"], expected={literal: ["<<CS_", untouched]},
                      observed=["fixture@example.invalid"])
        with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "state") as store:
            meta = {"unit": dict(classification="repairable_product_failure", mandatory=True,
                                 reason="assertion_report", excerpt="", assertion_data=report,
                                 assertion_stderr="expected <<CS_ and " + untouched)}
            _retain_check_diagnostics(store, meta, task_scope="check")
            saved = json.loads(store.get_blob(meta["unit"]["diagnostic_sha256"]))
            self.assertEqual(saved["expected"], report["expected"])
            self.assertEqual(saved["observed"], ["<<CK_EMAIL_1>>"])
            self.assertEqual(meta["unit"]["excerpt"], "expected <<CS_ and " + untouched)
            for frame in (meta, json.loads(json.dumps(meta))):
                blocked = set()
                _repair_diagnostic(store, 0, [check], frame, blocked_labels=blocked)
                self.assertEqual(blocked, {literal, "<<CK_EMAIL_1>>"})
                source = SanitizationSession(task_scope="source")
                self.assertEqual(source.sanitize_text("source@example.invalid", path_label="source"), literal)
                def apply(text):
                    _apply_coder_changes(Path(tmp), [{"path": "kept.txt", "content": None},
                                         {"path": "output.txt", "content": text}],
                                         permitted_write_scope=["kept.txt", "output.txt"],
                                         writable_outputs=["kept.txt", "output.txt"],
                                         sanitizer=source, blocked_labels=blocked)
                kept = Path(tmp) / "kept.txt"
                kept.write_text("original")
                for token in blocked:
                    with self.assertRaises(CodeSenseiError) as failure:
                        apply(token)
                    self.assertEqual(failure.exception.code, "stage_sanitization_rehydration_failed")
                    self.assertEqual(kept.read_text(), "original")
                apply(untouched)
                self.assertEqual((Path(tmp) / "output.txt").read_text(), untouched)

    def test_preview_truncates_only_the_sanitized_diagnostic(self):
        from code_sensei.staged_runner import (
            _MAX_DIAGNOSTIC_EXCERPT_CHARS, _bounded_diagnostic_excerpt, _retain_check_diagnostics,
        )

        address = "privatefixture@example.invalid"
        suffix = "@example.invalid "
        report = "FAIL " + address + " " + "x" * (_MAX_DIAGNOSTIC_EXCERPT_CHARS - len(suffix))
        partial = _bounded_diagnostic_excerpt(report.encode(), b"")
        self.assertTrue(partial.startswith(suffix))
        with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "state") as store:
            info = {"mandatory": True, "classification": "repairable_product_failure",
                    "reason": "unittest_assertion_failure", "excerpt": partial, "assertion_data": report}
            _retain_check_diagnostics(store, {"unit": info}, task_scope="check")
            retained = store.get_blob(info["diagnostic_sha256"])
            self.assertEqual(info["excerpt"], _bounded_diagnostic_excerpt(retained, b""))
            self.assertNotIn("example.invalid", info["excerpt"])
            self.assertNotIn(address.encode(), retained)
            structured = {"mandatory": True, "classification": "repairable_product_failure",
                          "reason": "assertion_report", "assertion_data": {"expected": 1, "observed": 2},
                          "assertion_stderr": report, "excerpt": partial}
            _retain_check_diagnostics(store, {"unit": structured}, task_scope="check")
            self.assertEqual(structured["excerpt"], info["excerpt"])
            self.assertNotIn("assertion_stderr", structured)
            self.assertNotIn("example.invalid", json.dumps(structured))

    def test_retained_check_redactions_cannot_resolve_to_source_values(self):
        from code_sensei.sanitization import SanitizationSession
        from code_sensei.staged_runner import _repair_diagnostic, _retain_check_diagnostics
        from code_sensei.staged_workflow import _normalize_diagnostic

        source, checked = "source@example.invalid", "check@example.invalid"
        session = SanitizationSession(task_scope="source")
        token = session.sanitize_text(source, path_label="source")
        self.assertEqual(session.rehydrate_text(token), source)
        check = {"check_id": "unit", "outcome_ids": ["ac-add"], "evidence_digest": "1" * 64}
        report = {"schema": "sensei.code.assertion-failure/1.0", "check_id": "unit",
                  "outcome_ids": ["ac-add"], "expected": [checked], "observed": ["other@example.invalid"]}
        with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "state") as store:
            for reason, assertion in (("unittest_assertion_failure", checked), ("assertion_report", report)):
                with self.subTest(reason=reason):
                    meta = {"unit": {"classification": "repairable_product_failure", "mandatory": True,
                                     "reason": reason, "excerpt": checked, "assertion_data": assertion}}
                    _retain_check_diagnostics(store, meta, task_scope="check")
                    saved = json.loads(json.dumps(meta))
                    first = _repair_diagnostic(store, 0, [check], meta)
                    again = _repair_diagnostic(store, 0, [check], saved)
                    self.assertEqual(first, again)
                    normalized = _normalize_diagnostic(again, input_version=2)
                    item, = normalized["failures"]
                    retained = store.get_blob(item["diagnostic_sha256"]).decode()
                    for text in (retained, normalized["excerpt"], json.dumps(item["diagnostic"])):
                        self.assertNotIn(checked, text)
                        self.assertNotIn(token, text)
                        self.assertIn("<<CK_EMAIL_1>>", text)
                        self.assertEqual(session.rehydrate_text(text), text)
                        self.assertEqual(SanitizationSession(task_scope="replay").rehydrate_text(text), text)
                        self.assertNotIn(source, text)
                    if reason == "assertion_report":
                        evidence = json.loads(retained)
                        self.assertNotEqual(evidence["expected"], evidence["observed"])
                    self.assertEqual(session.rehydrate_text(token), source)
                    for field in ("excerpt", "blob"):
                        legacy = copy.deepcopy(saved)
                        if field == "excerpt":
                            legacy["unit"]["excerpt"] = token
                        else:
                            old = token.encode()
                            sha = store.put_blob(old, media_type="text/plain")["sha256"]
                            legacy["unit"].update(diagnostic_sha256=sha, diagnostic_bytes=len(old))
                        with self.assertRaises(CodeSenseiError) as stopped:
                            _repair_diagnostic(store, 0, [check], legacy)
                        self.assertEqual(stopped.exception.code, "staged_checks_corrupt")

    def test_large_text_repair_retains_exact_order_and_whole_digest(self):
        from code_sensei.staged_runner import _repair_diagnostic, _retain_check_diagnostics
        from code_sensei.staged_workflow import _normalize_diagnostic
        from code_sensei.validation import MAX_DOCUMENT_BYTES

        with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "state") as store:
            original = "failure line π\n" * 70000
            self.assertGreater(len(original.encode()), MAX_DOCUMENT_BYTES)
            meta = {"unit": {"classification": "repairable_product_failure", "mandatory": True,
                             "reason": "unittest_assertion_failure", "excerpt": "failure",
                             "assertion_data": original}}
            _retain_check_diagnostics(store, meta, task_scope="synthetic-check")
            check = {"check_id": "unit", "outcome_ids": ["ac-add"], "evidence_digest": "1" * 64}
            diagnostic = _repair_diagnostic(store, 0, [check], meta)
            item = _normalize_diagnostic(diagnostic, input_version=2)["failures"][0]
            chunks = item["diagnostic"]
            self.assertGreater(len(chunks), 1)
            self.assertEqual("".join(chunks), original)
            self.assertTrue(all(0 < len(part.encode()) <= MAX_DOCUMENT_BYTES for part in chunks))
            self.assertEqual(store.get_blob(item["diagnostic_sha256"]), original.encode())
            diagnostic["failures"][0]["diagnostic"].pop()
            with self.assertRaises(CodeSenseiError):
                _normalize_diagnostic(diagnostic, input_version=2)

    def test_all_mandatory_reports_survive_repair_projection_and_checkpoint(self) -> None:
        from code_sensei.validation import MAX_DOCUMENT_BYTES, stage_wire_bytes

        with tempfile.TemporaryDirectory(prefix="cs-repair-evidence-") as tmp:
            root = Path(tmp)
            repo, _ = _init_repo(root)
            checks = []
            for name in ("first", "last"):
                script = repo / "tests" / f"{name}.py"
                script.write_text(
                    "import sys, json\n"
                    "sys.path.insert(0, 'src')\n"
                    "from math_ops import add\n"
                    "if add(2, 3) == 5: raise SystemExit(0)\n"
                    "print('ancillary log', file=sys.stderr)\n"
                    f"print(json.dumps(dict(schema='sensei.code.assertion-failure/1.0', check_id='{name}', "
                    "outcome_ids=['ac-add'], expected='start-' + 'x '*270000 + '-end', observed='y '*270000)))\n"
                    "raise SystemExit(1)\n", encoding="utf-8",
                )
                checks.append({**_base_task()["checks"][0], "check_id": name,
                               "command": [sys.executable, f"tests/{name}.py"]})
            _git(repo, "add", "tests")
            _git(repo, "commit", "-m", "Two failing mandatory checks")
            base = _git(repo, "rev-parse", "HEAD")
            calls = []
            run_id = str(uuid.uuid4())

            def crash_before_repair(event, entry):
                if event == "before_launch:Coder" and entry["native_operation_id"] == "all-failures:coder:1":
                    self.assertFalse(entry["dispatched"])
                    raise RuntimeError("repair intent saved")

            def execute(*, stage, envelope, **kwargs):
                calls.append(stage)
                if stage == "ImplementationPlanner":
                    plan = _plan_output()
                    plan["steps"][0]["verification_checks"] = ["first", "last"]
                    return plan
                if stage == "SelfReviewer":
                    return _clean_sr()
                content = "def add(a, b): return 3\n"
                if calls.count("Coder") > 1:
                    diag = envelope["payload"]["targeted_diagnostic"]
                    self.assertEqual([f["check_id"] for f in diag["failures"]], ["first", "last"])
                    for item in diag["failures"]:
                        report = item["diagnostic"]
                        self.assertEqual(report["check_id"], item["check_id"])
                        self.assertEqual(report["expected"], "start-" + "x "*270000 + "-end")
                        self.assertEqual(report["observed"], "y " * 270000)
                        raw = stage_wire_bytes(report)
                        self.assertGreater(len(raw), MAX_DOCUMENT_BYTES)
                        self.assertEqual(hashlib.sha256(raw).hexdigest(), item["diagnostic_sha256"])
                        self.assertEqual(store.get_blob(item["diagnostic_sha256"]), raw)
                    content = "def add(a, b): return a + b\n"
                proposal = _coder_output([{"path": "src/math_ops.py", "content": content}])
                proposal["claimed_checks"] = ["first", "last"]
                return proposal

            args = {
                "repository": repo, "base_commit": base, "config": _base_config(), "task": _base_task(checks=checks),
                "run_id": run_id, "operation_key": "all-failures", "stage_executor": execute, "max_repairs": 1,
                "invocation": {"max_input_bytes": 3 * 1024 * 1024},
            }
            with Store(root / "state") as store:
                with self.assertRaisesRegex(RuntimeError, "repair intent saved"):
                    run_staged_workflow(store, **args, _checkpoint_hook=crash_before_repair)
                self.assertEqual(calls.count("Coder"), 1)
            with Store(root / "state") as store:
                result = reconcile_staged_workflow(store, **args)
                self.assertTrue(result["verified_pass"])
                self.assertEqual(result["repairs_performed"], 1)
                self.assertEqual(replay_staged_workflow(store, run_id=run_id)["new_model_calls"], 0)
            self.assertEqual(calls.count("ImplementationPlanner"), 1)
            self.assertEqual(calls.count("Coder"), 2)

    def test_assertion_object_keys_are_inert_json_evidence_for_repair(self) -> None:
        report = {
            "schema": "sensei.code.assertion-failure/1.0", "check_id": "chk-math", "outcome_ids": ["ac-add"],
            "expected": {"messages": ["before"]}, "observed": [{"messages": ["after"]}],
        }
        with tempfile.TemporaryDirectory(prefix="cs-object-report-") as tmp:
            root = Path(tmp)
            repo, _ = _init_repo(root)
            (repo / "tests" / "check_math.py").write_text(
                f"print({json.dumps(report)!r})\nraise SystemExit(1)\n", encoding="utf-8",
            )
            _git(repo, "add", "tests/check_math.py")
            _git(repo, "commit", "-m", "Compare structured assertion values")
            base = _git(repo, "rev-parse", "HEAD")

            def execute(*, stage, envelope, **kwargs):
                if stage == "ImplementationPlanner":
                    return _plan_output()
                if stage == "SelfReviewer":
                    return _clean_sr()
                if envelope["payload"].get("targeted_diagnostic"):
                    item = envelope["payload"]["targeted_diagnostic"]["failures"][0]
                    evidence = item["diagnostic"]
                    self.assertEqual(evidence["schema"], "sensei.code.assertion-json-evidence/1.0")
                    raw = "".join(evidence["report_json"]).encode("utf-8")
                    self.assertEqual(json.loads(raw), report)
                    self.assertEqual(_sha256_bytes(raw), item["diagnostic_sha256"])
                    self.assertEqual(store.get_blob(item["diagnostic_sha256"]), raw)
                    raise RuntimeError("checked structured evidence")
                return _coder_output([{"path": "src/math_ops.py", "content": "def add(a, b): return 3\n"}])

            with Store(root / "state") as store, self.assertRaisesRegex(RuntimeError, "checked structured evidence"):
                run_staged_workflow(
                    store, repository=repo, base_commit=base, config=_base_config(), task=_base_task(),
                    run_id=str(uuid.uuid4()), operation_key="object-repair", stage_executor=execute,
                )

    def test_clean_self_review_with_failing_mandatory_check_triggers_bounded_repair(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-p01-") as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            calls: list[dict[str, Any]] = []
            coder_attempts = 0

            def executor(*, stage: str, route: dict[str, Any], envelope: dict[str, Any], **_: Any) -> dict[str, Any]:
                nonlocal coder_attempts
                calls.append({"stage": stage, "envelope": copy.deepcopy(envelope)})
                if stage == "ImplementationPlanner":
                    return {"output": _plan_output(), **_meta(stage, route)}
                if stage == "Coder":
                    coder_attempts += 1
                    if coder_attempts == 1:
                        return {
                            "output": _coder_output([{"path": "src/math_ops.py", "content": "def add(a, b):\n    return a * b\n"}]),
                            **_meta(stage, route),
                        }
                    return {
                        "output": _coder_output([{"path": "src/math_ops.py", "content": "def add(a, b):\n    return a + b\n"}]),
                        **_meta(stage, route),
                    }
                # Clean SelfReviewer on BOTH attempts!
                return {"output": _clean_sr(), **_meta(stage, route)}

            run_id = str(uuid.uuid4())
            res = run_staged_workflow(
                store,
                repository=repo,
                base_commit=base,
                config=_base_config(),
                task=_base_task(),
                run_id=run_id,
                operation_key="r2-p01-repair",
                max_repairs=1,
                stage_executor=executor,
            )
            self.assertTrue(res["verified_pass"], res)
            self.assertEqual(res["attempts"], 2)
            self.assertEqual(res["repairs_performed"], 1)
            self.assertEqual(res["repair_trigger"], "independent_check_failure")
            self.assertIsNone(res["repair_blocked_reason"])
            self.assertEqual([c["stage"] for c in calls], [
                "ImplementationPlanner", "Coder", "SelfReviewer", "Coder", "SelfReviewer",
            ])
            # Second Coder call must receive bounded diagnostic referencing failing check & excerpt.
            repair_env = calls[3]["envelope"]
            diag = repair_env["payload"]["targeted_diagnostic"]
            self.assertIsNotNone(diag)
            self.assertEqual(diag["check_id"], "chk-math")
            self.assertIn("ASSERTION_FAILED", diag.get("excerpt", ""))
            # Scope and chat_history invariants preserved.
            self.assertIs(repair_env["payload"]["chat_history_included"], False)
            self.assertEqual(repair_env["payload"]["permitted_write_scope"], ["src/math_ops.py"])
            self.assertEqual(res["handoff"]["integrity_status"], "verified_pass")

            # Replay makes zero additional calls.
            replayed = replay_staged_workflow(store, run_id=run_id)
            self.assertTrue(replayed["replayed"])
            self.assertEqual(replayed["new_model_calls"], 0)
            self.assertEqual(replayed["handoff"]["digest"], res["handoff"]["digest"])

    def test_clean_self_review_failing_check_with_zero_repairs_left_holds_and_reuses_planner(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-p01-exhaust-") as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            held_calls: list[str] = []

            def failing_executor(*, stage: str, route: dict[str, Any], **_: Any) -> dict[str, Any]:
                held_calls.append(stage)
                if stage == "ImplementationPlanner":
                    return {"output": _plan_output(), **_meta(stage, route)}
                if stage == "Coder":
                    return {
                        "output": _coder_output([{"path": "src/math_ops.py", "content": "def add(a, b):\n    return a * b\n"}]),
                        **_meta(stage, route),
                    }
                return {"output": _clean_sr(), **_meta(stage, route)}

            held_run_id = str(uuid.uuid4())
            held = run_staged_workflow(
                store,
                repository=repo,
                base_commit=base,
                config=_base_config(),
                task=_base_task(),
                run_id=held_run_id,
                operation_key="r2-p01-held",
                max_repairs=0,
                stage_executor=failing_executor,
            )
            self.assertFalse(held["verified_pass"])
            self.assertEqual(held["status"], "rejected")
            self.assertEqual(held["repair_trigger"], "independent_check_failure")
            self.assertIsNone(held["handoff"])
            codes = {d["code"] for d in held["integrity_receipt"]["discrepancies"]}
            self.assertIn("mandatory_check_failed", codes)
            self.assertEqual(held_calls, ["ImplementationPlanner", "Coder", "SelfReviewer"])

            # Held-base rerun reuses ONLY valid ImplementationPlanner and reruns Coder + SelfReviewer.
            follow_calls: list[str] = []

            def fixed_executor(*, stage: str, route: dict[str, Any], **_: Any) -> dict[str, Any]:
                follow_calls.append(stage)
                if stage == "Coder":
                    return {
                        "output": _coder_output([{"path": "src/math_ops.py", "content": "def add(a, b):\n    return a + b\n"}]),
                        **_meta(stage, route),
                    }
                return {"output": _clean_sr(), **_meta(stage, route)}

            follow = run_staged_workflow(
                store,
                repository=repo,
                base_commit=base,
                config=_base_config(),
                task=_base_task(),
                run_id=str(uuid.uuid4()),
                operation_key="r2-p01-follow",
                base_run_id=held_run_id,
                max_repairs=0,
                stage_executor=fixed_executor,
            )
            self.assertTrue(follow["verified_pass"], follow)
            self.assertEqual(follow["reuse_summary"]["reused_stages"], ["ImplementationPlanner"])
            self.assertEqual(follow_calls, ["Coder", "SelfReviewer"])

    def test_nonrepairable_mandatory_check_failures_do_not_loop_coder(self) -> None:
        cases = [
            ("missing_bin", ["nonexistent-code-sensei-check-bin-xyz"], "executable_not_found"),
            ("missing_driver", [sys.executable, "-B", "--", "tests/unavailable.py"], "python_script_not_found"),
            ("missing_dep", [sys.executable, "-c", "import unavailable_fixture_dependency"], "assertion_evidence_missing"),
            ("opaque_exit_1", [sys.executable, "-c", "raise SystemExit(1)"], "assertion_evidence_missing"),
            ("unbound_marker", [sys.executable, "-c",
                                "import sys; print('ASSERTION_FAILED expected=5 got=6', file=sys.stderr); sys.exit(1)"],
             "assertion_evidence_missing"),
            ("no_tests", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "nomatch*"],
             "no_tests_executed"),
            ("collection_error", [sys.executable, "-m", "unittest", "not_provisioned_tests"],
             "assertion_evidence_missing"),
            ("timeout", [sys.executable, "-c", "import time; time.sleep(5)"], "timed_out"),
            ("exit_127", [sys.executable, "-c", "raise SystemExit(127)"], "signal_or_exec_exit"),
        ]
        for label, cmd, reason in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix=f"cs-r2-nonrep-{label}-") as tmp:
                    root = Path(tmp)
                    repo, base = _init_repo(root)
                    store = Store(root / "state")
                    calls: list[str] = []

                    def executor(*, stage: str, route: dict[str, Any], **_: Any) -> dict[str, Any]:
                        calls.append(stage)
                        if stage == "ImplementationPlanner":
                            return {"output": _plan_output(), **_meta(stage, route)}
                        if stage == "Coder":
                            return {
                                "output": _coder_output([{"path": "src/math_ops.py", "content": "def add(a, b):\n    return a + b\n"}]),
                                **_meta(stage, route),
                            }
                        return {"output": _clean_sr(), **_meta(stage, route)}

                    task = _base_task(checks=[{
                        "check_id": f"chk-{label}",
                        "command": cmd,
                        "kind": "behavioral",
                        "mandatory": True,
                        "phase": "candidate",
                        "outcome_ids": ["ac-add"],
                    }])
                    if label == "timeout":
                        task["check_timeout_seconds"] = 1
                    res = run_staged_workflow(
                        store,
                        repository=repo,
                        base_commit=base,
                        config=_base_config(),
                        task=task,
                        run_id=str(uuid.uuid4()),
                        operation_key=f"r2-nonrep-{label}",
                        max_repairs=2,
                        timeout_seconds=30,
                        stage_executor=executor,
                    )
                    self.assertFalse(res["verified_pass"])
                    self.assertIsNone(res["handoff"])
                    self.assertEqual(res["attempts"], 1)
                    self.assertEqual(res["repairs_performed"], 0)
                    self.assertEqual(res["repair_blocked_reason"], "nonrepairable_check_failure")
                    self.assertIn(reason, res["candidate_checks"][0]["detail"])
                    self.assertEqual(calls, ["ImplementationPlanner", "Coder", "SelfReviewer"])

    def test_assertion_report_binds_check_outcomes_and_genuine_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-assertion-contract-") as tmp:
            repo, base = _init_repo(Path(tmp))
            tree = _git(repo, "rev-parse", "HEAD^{tree}")
            contract = "sensei.code.assertion-failure/1.0"
            original = {"schema": contract, "check_id": "chk-math", "outcome_ids": ["ac-add"],
                        "expected": 5, "observed": 6}
            for label, report, declared, exit_code, proved in [
                ("good", original, True, 1, True),
                ("long", {**original, "observed": "x" * 4097}, True, 1, True),
                ("wrong-check", {**original, "check_id": "other"}, True, 1, False),
                ("wrong-outcome", {**original, "outcome_ids": ["different"]}, True, 1, False),
                ("equal-result", {**original, "observed": 5}, True, 1, False),
                ("truncated", "{", True, 1, False),
                ("array-of-objects", [{"observed": "x" * 4097}], True, 1, False),
                ("null", None, True, 1, False),
                ("not-declared", original, False, 1, False),
                ("wrong-exit", original, True, 2, False),
            ]:
                with self.subTest(label=label):
                    report_text = report if type(report) is str else json.dumps(report)
                    chk = {
                        **_base_task()["checks"][0],
                        "command": [sys.executable, "-c", f"print({report_text!r}); raise SystemExit({exit_code})"],
                    }
                    if not declared:
                        del chk["repair_evidence"]
                    obs, meta = _run_independent_checks_with_diagnostics(
                        repo, [chk], phase="candidate", commit=base, tree=tree,
                    )
                    self.assertEqual(obs[0]["status"], "failed")
                    self.assertTrue(obs[0]["evidence_digest"])
                    self.assertEqual(meta["chk-math"]["reason"], "assertion_report" if proved else "assertion_evidence_missing")

    def test_unittest_invalid_utf8_in_failure_section_is_not_repair_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-invalid-unittest-") as tmp:
            repo, base = _init_repo(Path(tmp))
            check = {**_base_task()["checks"][0], "command": [sys.executable, "-m", "unittest"]}
            del check["repair_evidence"]
            raw = b"FAIL: test_one\nAssertionError: \xff\nRan 1 test in 0.01s\nFAILED (failures=1)\n"
            proc = mock.Mock(stdout=b"", stderr=raw, exit_code=1, timed_out=False, cancelled=False, output_limited=False)
            with mock.patch("code_sensei.staged_runner.run_bounded", return_value=proc):
                observed, meta = _run_independent_checks_with_diagnostics(
                    repo, [check], phase="candidate", commit=base, tree=_git(repo, "rev-parse", "HEAD^{tree}"),
                )
            self.assertEqual(observed[0]["status"], "failed")
            self.assertIn(_sha256_bytes(raw), observed[0]["detail"])
            self.assertEqual(meta["chk-math"]["classification"], "nonrepairable_infra_failure")
            self.assertEqual(meta["chk-math"]["reason"], "assertion_evidence_invalid_utf8")
            self.assertNotIn("assertion_data", meta["chk-math"])

    def test_unittest_assertion_not_import_or_collection_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-unittest-evidence-") as tmp:
            repo, base = _init_repo(Path(tmp))
            (repo / "tests" / "observed_tests.py").write_text(
                "import unittest\nclass Check(unittest.TestCase):\n"
                "    def test_value(self):\n        self.assertEqual(1, 2)\n", encoding="utf-8",
            )
            tree = _git(repo, "rev-parse", "HEAD^{tree}")
            for name, flags, reason in (
                ("observed_tests", [], "unittest_assertion_failure"),
                ("observed_tests", ["-X", "faulthandler"], "unittest_assertion_failure"),
                ("observed_tests", ["-W", "error::DeprecationWarning", "-B"], "unittest_assertion_failure"),
                ("observed_tests", ["-Xdev", "-OB"], "unittest_assertion_failure"),
                ("observed_tests", ["-bb", "-E"], "unittest_assertion_failure"),
                ("observed_tests", ["-O"], "unittest_assertion_failure"),
                ("not_present", [], "assertion_evidence_missing"),
            ):
                with self.subTest(name=name, flags=flags):
                    chk = {
                        **_base_task()["checks"][0],
                        "command": [sys.executable, *flags, "-m", "unittest", f"tests/{name}.py"],
                    }
                    del chk["repair_evidence"]
                    obs, meta = _run_independent_checks_with_diagnostics(
                        repo, [chk], phase="candidate", commit=base, tree=tree,
                    )
                    self.assertEqual(obs[0]["exit_code"], 1)
                    self.assertEqual(meta["chk-math"]["reason"], reason)

    def test_self_reviewer_finding_only_repair_and_unauthorized_edit_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-sr-") as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            sr_count = 0

            def sr_only_executor(*, stage: str, route: dict[str, Any], **_: Any) -> dict[str, Any]:
                nonlocal sr_count
                if stage == "ImplementationPlanner":
                    return {"output": _plan_output(), **_meta(stage, route)}
                if stage == "Coder":
                    return {
                        "output": _coder_output([{"path": "src/math_ops.py", "content": "def add(a, b):\n    return a + b\n"}]),
                        **_meta(stage, route),
                    }
                sr_count += 1
                if sr_count == 1:
                    return {
                        "output": {
                            "clean": False,
                            "summary": "Add brief docstring.",
                            "findings": [{
                                "finding_id": "SR-1",
                                "severity": "medium",
                                "path": "src/math_ops.py",
                                "line": 1,
                                "message": "Add a docstring.",
                                "step_id": "s1",
                                "blocking": True,
                            }],
                        },
                        **_meta(stage, route),
                    }
                return {"output": _clean_sr(), **_meta(stage, route)}

            res = run_staged_workflow(
                store,
                repository=repo,
                base_commit=base,
                config=_base_config(),
                task=_base_task(),
                run_id=str(uuid.uuid4()),
                operation_key="r2-sr-only",
                max_repairs=1,
                stage_executor=sr_only_executor,
            )
            self.assertTrue(res["verified_pass"], res)
            self.assertEqual(res["repair_trigger"], "self_review_findings")
            self.assertEqual(res["repairs_performed"], 1)

            # Unauthorized edit during repair fails closed with stage_scope_violation.
            coder_n = 0

            def bad_repair_executor(*, stage: str, route: dict[str, Any], **_: Any) -> dict[str, Any]:
                nonlocal coder_n
                if stage == "ImplementationPlanner":
                    return {"output": _plan_output(), **_meta(stage, route)}
                if stage == "Coder":
                    coder_n += 1
                    if coder_n == 1:
                        return {
                            "output": _coder_output([{"path": "src/math_ops.py", "content": "def add(a, b):\n    return a * b\n"}]),
                            **_meta(stage, route),
                        }
                    return {
                        "output": _coder_output([
                            {"path": "src/math_ops.py", "content": "def add(a, b):\n    return a + b\n"},
                            {"path": "tests/check_math.py", "content": "print('cheated')\n"},
                        ]),
                        **_meta(stage, route),
                    }
                return {"output": _clean_sr(), **_meta(stage, route)}

            with self.assertRaises(CodeSenseiError) as ctx:
                run_staged_workflow(
                    store,
                    repository=repo,
                    base_commit=base,
                    config=_base_config(),
                    task=_base_task(),
                    run_id=str(uuid.uuid4()),
                    operation_key="r2-bad-repair",
                    max_repairs=1,
                    stage_executor=bad_repair_executor,
                )
            self.assertEqual(ctx.exception.code, "stage_scope_violation")


class Round2BuildReceiptLineageTests(unittest.TestCase):
    def _run_with_build(
        self,
        root: Path,
        *,
        build: dict[str, Any] | None,
        op_key: str,
        build_receipt: dict[str, Any] | None = None,
        changes: list[dict[str, Any]] | None = None,
        write_scope: list[str] | None = None,
        permitted_effects: list[str] | None = None,
        permitted_runner_outputs: list[str] | None = None,
    ) -> tuple[dict[str, Any], Store, Path, str]:
        repo, base = _init_repo(root)
        store = Store(root / f"state-{op_key}")
        wt_out = root / f"wt-{op_key}"
        target_changes = changes if changes is not None else [
            {"path": "src/math_ops.py", "content": "def add(a, b):\n    return a + b\n"}
        ]

        def executor(*, stage: str, route: dict[str, Any], **_: Any) -> dict[str, Any]:
            if stage == "ImplementationPlanner":
                return {"output": _plan_output((write_scope or ["src/math_ops.py"])[0]), **_meta(stage, route)}
            if stage == "Coder":
                return {"output": _coder_output(target_changes, effects=permitted_effects), **_meta(stage, route)}
            return {"output": _clean_sr(), **_meta(stage, route)}

        res = run_staged_workflow(
            store,
            repository=repo,
            base_commit=base,
            config=_base_config(),
            task=_base_task(
                write_scope=write_scope,
                build=build,
                permitted_effects=permitted_effects,
                permitted_runner_outputs=permitted_runner_outputs,
            ),
            run_id=str(uuid.uuid4()),
            operation_key=op_key,
            max_repairs=0,
            worktree_output=wt_out,
            stage_executor=executor,
            build_receipt=build_receipt,
        )
        return res, store, wt_out, base

    def test_real_candidate_archive_build_binds_verified_native_receipt_into_handoff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-build-ok-") as tmp:
            root = Path(tmp)
            res, store, wt_out, base = self._run_with_build(
                root,
                op_key="r2-build-ok",
                permitted_runner_outputs=["dist/"],
                build={
                    "mode": "required",
                    "command": [sys.executable, "build_pkg.py"],
                    "output_path": "dist/pkg.tar.gz",
                    "output_kind": "archive",
                    "scope": "story",
                    "stage": "pre_merge",
                    "builder_id": "code-sensei-local-builder",
                    "builder_profile": "round2-archive/1",
                    "evidence_mode": "actual",
                    "recipe_paths": ["build_pkg.py"],
                    "materials_paths": ["src/math_ops.py"],
                },
            )
            self.assertTrue(res["verified_pass"], res)
            self.assertEqual(res["build_status"], "verified")
            self.assertIsNotNone(res["build_receipt"])
            self.assertIsNotNone(res["build_receipt_digest"])
            artifact_bytes = (wt_out / "dist" / "pkg.tar.gz").read_bytes()
            actual_sha = _sha256_bytes(artifact_bytes)
            receipt = res["build_receipt"]
            self.assertEqual(receipt["schema"], "sensei.code.build-receipt/1.0")
            self.assertEqual(receipt["output_sha256"], actual_sha)
            self.assertEqual(receipt["base_commit"], base)
            self.assertEqual(receipt["commit"], res["subject"]["candidate_commit"])
            self.assertEqual(receipt["tree"], res["subject"]["candidate_tree"])
            self.assertEqual(receipt["diff_sha256"], res["subject"]["diff_sha256"])

            handoff = res["handoff"]
            self.assertEqual(handoff["build_receipt_digest"], res["build_receipt_digest"])
            self.assertIsNotNone(handoff["build_lineage"])
            self.assertTrue(handoff["build_lineage"]["matched"])
            self.assertEqual(handoff["build_lineage"]["output_sha256"], actual_sha)
            # Stored handoff passes native inspect.
            inspected = inspect_candidate_handoff(store, handoff_digest=handoff["digest"])
            self.assertEqual(inspected["build_receipt_digest"], res["build_receipt_digest"])

            # Replay preserves exact build receipt digest with 0 calls.
            replayed = replay_staged_workflow(store, run_id=res["run_id"])
            self.assertTrue(replayed["replayed"])
            self.assertEqual(replayed["new_model_calls"], 0)
            self.assertEqual(replayed["handoff"]["build_receipt_digest"], handoff["build_receipt_digest"])

    def test_missing_or_failing_required_build_holds_without_handoff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-build-hold-") as tmp:
            root = Path(tmp)
            # 1) Required build with neither command nor receipt -> holds.
            res_missing, _, _, _ = self._run_with_build(
                root / "missing",
                op_key="r2-build-missing",
                build={"mode": "required"},
            )
            self.assertFalse(res_missing["verified_pass"])
            self.assertEqual(res_missing["status"], "held")
            self.assertEqual(res_missing["build_status"], "missing")
            self.assertIsNone(res_missing["handoff"])
            codes = {d["code"] for d in res_missing["integrity_receipt"]["discrepancies"]}
            self.assertIn("missing_required_build_receipt", codes)

            # 2) Failing build command -> holds.
            res_fail, _, _, _ = self._run_with_build(
                root / "fail",
                op_key="r2-build-fail",
                permitted_runner_outputs=["dist/"],
                build={
                    "mode": "required",
                    "command": [sys.executable, "-c", "raise SystemExit(2)"],
                    "output_path": "dist/pkg.tar.gz",
                },
            )
            self.assertFalse(res_fail["verified_pass"])
            self.assertEqual(res_fail["status"], "held")
            self.assertEqual(res_fail["build_status"], "failed")
            self.assertIsNone(res_fail["handoff"])

    def test_borrowed_stale_wrong_tree_and_wrong_artifact_receipts_reject(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-build-bad-") as tmp:
            root = Path(tmp)
            # Build a genuine receipt against the base commit (wrong candidate commit/tree).
            repo, base = _init_repo(root / "donor")
            donor_store = Store(root / "donor-state")
            other_tree_commit = _git(repo, "commit-tree", _git(repo, "rev-parse", "HEAD^{tree}"), "-p", base, "-m", "other")
            stale = record_build_receipt(donor_store, {
                "operation_id": "donor-build",
                "plan_sha256": "a" * 64,
                "revision": "rev-1",
                "scope": "story",
                "stage": "pre_merge",
                "repository": str(repo),
                "base_commit": base,
                "commit": other_tree_commit,
                "recipe_sha256": "b" * 64,
                "materials_sha256": "c" * 64,
                "builder_id": "donor",
                "builder_profile": "donor/1",
                "platform": "darwin-arm64",
                "output_kind": "archive",
                "digest_algorithm": "sha256",
                "digest_scope": "artifact_bytes",
                "output_sha256": "d" * 64,
                "evidence_mode": "fixture",
            })["receipt"]

            res_stale, _, _, _ = self._run_with_build(
                root / "stale-case",
                op_key="r2-build-stale",
                build={"mode": "required"},
                build_receipt=stale,
            )
            self.assertFalse(res_stale["verified_pass"])
            self.assertEqual(res_stale["status"], "rejected")
            self.assertIsNone(res_stale["handoff"])
            codes = {d["code"] for d in res_stale["integrity_receipt"]["discrepancies"]}
            self.assertIn("stale_or_swapped_receipt", codes)

            # Wrong-artifact digest check directly via reconcile_delivery_integrity.
            inv = compute_git_diff_tree_inventory(repo, base, other_tree_commit)
            contract = {
                "schema": "sensei.code.delivery-contract/1.0",
                "contract_id": "c-wrong-art",
                "role": "code",
                "permitted_write_scope": ["src"],
                "permitted_effects": ["modify"],
                "permitted_runner_outputs": [],
                "intended_outcome_ids": ["ac-1"],
                "required_checks": [],
                "required_operations": [],
                "admitted_methods": [],
            }
            bad_art = reconcile_delivery_integrity(
                donor_store,
                contract=contract,
                candidate={
                    "repository_id": "donor",
                    "base_commit": base,
                    "commit": other_tree_commit,
                    "tree": inv["candidate_tree"],
                    "diff_sha256": inv["diff_sha256"],
                },
                observed_operations=[],
                observed_checks=[],
                claims={
                    "claimed_changed_paths": [],
                    "claimed_completed_outcomes": [],
                    "claimed_checks_passed": [],
                    "claimed_methods_executed": [],
                    "claimed_done": True,
                    "summary_prose": "ok",
                },
                operation_key="wrong-art-reconcile",
                repository=repo,
                build_receipt=stale,
                build_required=True,
                expected_build_output_sha256="e" * 64,
            )
            self.assertEqual(bad_art["status"], "rejected")
            self.assertFalse(bad_art["candidate_lineage"]["build_lineage"]["matched"])

    def test_explicit_not_applicable_and_default_non_build_are_not_penalized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-build-na-") as tmp:
            root = Path(tmp)
            res_explicit, _, _, _ = self._run_with_build(
                root / "explicit",
                op_key="r2-build-na-explicit",
                build={"mode": "not_applicable", "reason": "pure_python_source_edit"},
            )
            self.assertTrue(res_explicit["verified_pass"], res_explicit)
            self.assertEqual(res_explicit["build_status"], "not_applicable")
            self.assertEqual(res_explicit["build_reason"], "pure_python_source_edit")
            self.assertIsNone(res_explicit["handoff"]["build_receipt_digest"])

            res_default, _, _, _ = self._run_with_build(
                root / "default",
                op_key="r2-build-na-default",
                build=None,
            )
            self.assertTrue(res_default["verified_pass"], res_default)
            self.assertEqual(res_default["build_status"], "not_applicable")

    def test_git_inventory_controls_rename_delete_mode_and_untracked_with_build(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-inv-") as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            _git(repo, "mv", "src/old_name.py", "src/new_name.py")
            _git(repo, "rm", "src/obsolete.py")
            os.chmod(repo / "scripts" / "tool.sh", 0o755)
            (repo / "src" / "math_ops.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "--no-gpg-sign", "-m", "cand")
            cand = _git(repo, "rev-parse", "HEAD")
            inv = compute_git_diff_tree_inventory(repo, base, cand)
            kinds = {e["change_kind"] for e in inv["entries"]}
            self.assertIn("rename", kinds)
            self.assertIn("delete", kinds)
            self.assertIn("chmod", kinds)
            # Both sides of rename appear in touched_paths.
            self.assertIn("src/old_name.py", inv["touched_paths"])
            self.assertIn("src/new_name.py", inv["touched_paths"])

            # Untracked product file outside permitted_runner_outputs rejects.
            (repo / "stray_product.txt").write_text("unexpected\n", encoding="utf-8")
            store = Store(root / "state")
            contract = {
                "schema": "sensei.code.delivery-contract/1.0",
                "contract_id": "c-inv",
                "role": "code",
                "permitted_write_scope": ["src", "scripts"],
                "permitted_effects": ["modify", "rename", "delete", "chmod"],
                "permitted_runner_outputs": ["dist/"],
                "intended_outcome_ids": ["ac-1"],
                "required_checks": [],
                "required_operations": [],
                "admitted_methods": [],
            }
            rec = reconcile_delivery_integrity(
                store,
                contract=contract,
                candidate={
                    "repository_id": "inv-repo",
                    "base_commit": base,
                    "commit": cand,
                    "tree": inv["candidate_tree"],
                    "diff_sha256": inv["diff_sha256"],
                },
                observed_operations=[{
                    "operation_id": "op-1",
                    "kind": "git_commit",
                    "status": "observed",
                    "observed_by": "code-sensei-runner",
                    "commit": cand,
                    "tree": inv["candidate_tree"],
                    "paths": inv["touched_paths"],
                }],
                observed_checks=[],
                claims={
                    "claimed_changed_paths": inv["touched_paths"],
                    "claimed_completed_outcomes": ["ac-1"],
                    "claimed_checks_passed": [],
                    "claimed_methods_executed": [],
                    "claimed_done": True,
                    "summary_prose": "done",
                },
                operation_key="inv-untracked",
                repository=repo,
            )
            self.assertEqual(rec["status"], "rejected")
            codes = {d["code"] for d in rec["discrepancies"]}
            self.assertIn("untracked_product_file", codes)

    def test_pr158_build_expected_sha_mismatch_isolated_untracked_and_artifact_match_false(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cs-r2-pr158-") as tmp:
            root = Path(tmp)
            # RS-E5561B: expected_output_sha256 != actual measured archive digest must mismatch & reject.
            exp_root = root / "exp-mismatch"
            exp_root.mkdir()
            wrong_sha = "0" * 64
            res_exp, _store, _wt, _base = self._run_with_build(
                exp_root,
                op_key="r2-exp-mismatch",
                permitted_runner_outputs=["dist/"],
                build={
                    "mode": "required",
                    "command": [sys.executable, "build_pkg.py"],
                    "output_path": "dist/pkg.tar.gz",
                    "output_kind": "archive",
                    "scope": "story",
                    "stage": "pre_merge",
                    "builder_id": "code-sensei-local-builder",
                    "builder_profile": "round2-archive/1",
                    "evidence_mode": "actual",
                    "expected_output_sha256": wrong_sha,
                },
            )
            self.assertFalse(res_exp["verified_pass"])
            self.assertIsNone(res_exp["handoff"])
            self.assertEqual(res_exp["build_status"], "mismatch")
            self.assertEqual(res_exp["build_reason"], "build_output_sha256_mismatch")
            codes = {d["code"] for d in res_exp["integrity_receipt"]["discrepancies"]}
            self.assertIn("stale_or_swapped_receipt", codes)

            # RS-021609: build script creating extra untracked file must fail & leave candidate worktree clean.
            rogue_root = root / "rogue-build"
            rogue_root.mkdir()
            res_rogue, _s2, wt_rogue, _b2 = self._run_with_build(
                rogue_root,
                op_key="r2-rogue-build",
                permitted_runner_outputs=["dist/"],
                build={
                    "mode": "required",
                    "command": [
                        sys.executable,
                        "-c",
                        "from pathlib import Path; Path('dist').mkdir(exist_ok=True); "
                        "Path('dist/pkg.tar.gz').write_bytes(b'ok'); Path('stray.txt').write_text('bad')",
                    ],
                    "output_path": "dist/pkg.tar.gz",
                    "evidence_mode": "actual",
                },
            )
            self.assertFalse(res_rogue["verified_pass"])
            self.assertIsNone(res_rogue["handoff"])
            self.assertEqual(res_rogue["build_status"], "failed")
            self.assertEqual(res_rogue["build_reason"], "build_mutated_candidate_source")
            self.assertFalse((wt_rogue / "stray.txt").exists())

            # RS-2CCD7A: verify_build_receipt artifact_match=False without output_sha diff cannot pass.
            fake_verify = {
                "lineage_status": "verified",
                "artifact_match": False,
                "reason": "forced_mismatch",
            }
            am_root = root / "artifact-match-false"
            am_root.mkdir()
            with mock.patch("code_sensei.staged_runner.verify_build_receipt", return_value=fake_verify):
                res_am, _s3, _wt3, _b3 = self._run_with_build(
                    am_root,
                    op_key="r2-artifact-match-false",
                    permitted_runner_outputs=["dist/"],
                    build={
                        "mode": "required",
                        "command": [sys.executable, "build_pkg.py"],
                        "output_path": "dist/pkg.tar.gz",
                        "evidence_mode": "actual",
                    },
                )
            self.assertFalse(res_am["verified_pass"])
            self.assertIsNone(res_am["handoff"])
            self.assertEqual(res_am["build_status"], "mismatch")

    def test_pr158_build_size_cap_symlink_rejection_and_diagnostic_boundaries(self) -> None:
        # RS-C42CAE: stream hash enforces size cap and rejects empty / symlink.
        with tempfile.TemporaryDirectory(prefix="cs-r2-limits-") as tmp:
            root = Path(tmp)
            big_file = root / "big.bin"
            big_file.write_bytes(b"a" * 64)
            digest, err = _stream_hash_regular_file(big_file, max_bytes=32)
            self.assertIsNone(digest)
            self.assertEqual(err, "build_output_too_large")
            empty_file = root / "empty.bin"
            empty_file.write_bytes(b"")
            digest, err = _stream_hash_regular_file(empty_file, max_bytes=32)
            self.assertIsNone(digest)
            self.assertEqual(err, "build_output_empty")
            self.assertGreater(_MAX_BUILD_ARTIFACT_BYTES, 1024 * 1024)

            # RS-554966: symlink in recipe_paths is rejected.
            outside = root / "outside.txt"
            outside.write_text("secret\n", encoding="utf-8")
            wt = root / "wt"
            wt.mkdir()
            sym = wt / "recipe.py"
            sym.symlink_to(outside)
            with self.assertRaises(CodeSenseiError):
                _hash_declared_build_inputs(wt, ["recipe.py"], {"fallback": True})

            # RS-B2931E: excerpt control-stripping + exact length & +1 truncation.
            raw = b"abc\x00\x01\x07def"
            self.assertEqual(_bounded_diagnostic_excerpt(raw, b""), "abc  def")
            exact = ("x" * _MAX_DIAGNOSTIC_EXCERPT_CHARS).encode("utf-8")
            self.assertEqual(len(_bounded_diagnostic_excerpt(exact, b"")), _MAX_DIAGNOSTIC_EXCERPT_CHARS)
            plus_one = ("y" + ("z" * _MAX_DIAGNOSTIC_EXCERPT_CHARS)).encode("utf-8")
            truncated = _bounded_diagnostic_excerpt(plus_one, b"")
            self.assertEqual(len(truncated), _MAX_DIAGNOSTIC_EXCERPT_CHARS)
            self.assertEqual(truncated, "z" * _MAX_DIAGNOSTIC_EXCERPT_CHARS)

            # _normalize_build_spec rejects non-dict build.receipt.
            with self.assertRaises(CodeSenseiError):
                _normalize_build_spec({"mode": "required", "receipt": "not-a-dict"})

            # _run_independent_checks_with_diagnostics classifies exit>=128, output_limited, and execution_error.
            repo, base = _init_repo(root)
            tree = _git(repo, "rev-parse", "HEAD^{tree}")
            checks = [
                {
                    "check_id": "chk-sig",
                    "command": [sys.executable, "-c", "raise SystemExit(137)"],
                    "kind": "behavioral",
                    "mandatory": True,
                    "phase": "candidate",
                    "outcome_ids": ["ac-1"],
                },
                {
                    "check_id": "chk-outlim",
                    "command": [sys.executable, "-c", "print('x' * 10)"],
                    "kind": "behavioral",
                    "mandatory": True,
                    "phase": "candidate",
                    "outcome_ids": ["ac-1"],
                },
                {
                    "check_id": "chk-execerr",
                    "command": [sys.executable, "-c", "print('ok')"],
                    "kind": "behavioral",
                    "mandatory": True,
                    "phase": "candidate",
                    "outcome_ids": ["ac-1"],
                },
            ]
            from types import SimpleNamespace
            fake_outlim = SimpleNamespace(
                exit_code=1, timed_out=False, cancelled=False, output_limited=True, stdout=b"", stderr=b""
            )
            _obs, meta = _run_independent_checks_with_diagnostics(repo, [checks[0]], phase="candidate", commit=base, tree=tree)
            self.assertEqual(meta["chk-sig"]["classification"], "nonrepairable_infra_failure")
            self.assertEqual(meta["chk-sig"]["reason"], "signal_or_exec_exit")
            with mock.patch("code_sensei.staged_runner.run_bounded", return_value=fake_outlim):
                _obs, meta = _run_independent_checks_with_diagnostics(repo, [checks[1]], phase="candidate", commit=base, tree=tree)
            self.assertEqual(meta["chk-outlim"]["classification"], "nonrepairable_infra_failure")
            self.assertEqual(meta["chk-outlim"]["reason"], "output_limited")
            with mock.patch("code_sensei.staged_runner.run_bounded", side_effect=OSError("boom")):
                _obs, meta = _run_independent_checks_with_diagnostics(repo, [checks[2]], phase="candidate", commit=base, tree=tree)
            self.assertEqual(meta["chk-execerr"]["classification"], "nonrepairable_infra_failure")
            self.assertEqual(meta["chk-execerr"]["reason"], "execution_error")

            # RS-6CC5DC: required build with output_path outside permitted_runner_outputs fails cleanly.
            unperm_root = root / "unperm-build"
            unperm_root.mkdir()
            res_unperm, _su, _wtu, _bu = self._run_with_build(
                unperm_root,
                op_key="r2-unperm-build",
                permitted_runner_outputs=[],
                build={
                    "mode": "required",
                    "command": [sys.executable, "build_pkg.py"],
                    "output_path": "dist/pkg.tar.gz",
                    "evidence_mode": "actual",
                },
            )
            self.assertFalse(res_unperm["verified_pass"])
            self.assertIsNone(res_unperm["handoff"])
            self.assertEqual(res_unperm["build_status"], "failed")
            self.assertEqual(res_unperm["build_reason"], "build_output_not_permitted")

            # RS-DC24BC: sidecar under permitted_runner_outputs is allowed without leaking into candidate worktree.
            sidecar_root = root / "sidecar-build"
            sidecar_root.mkdir()
            res_sc, _ss, wt_sc, _bs = self._run_with_build(
                sidecar_root,
                op_key="r2-sidecar-build",
                permitted_runner_outputs=["dist/"],
                build={
                    "mode": "required",
                    "command": [
                        sys.executable,
                        "-c",
                        "from pathlib import Path; Path('dist').mkdir(exist_ok=True); "
                        "Path('dist/pkg.tar.gz').write_bytes(b'ok'); Path('dist/sidecar.txt').write_text('meta')",
                    ],
                    "output_path": "dist/pkg.tar.gz",
                    "evidence_mode": "actual",
                },
            )
            self.assertTrue(res_sc["verified_pass"])
            self.assertTrue((wt_sc / "dist" / "pkg.tar.gz").is_file())
            self.assertFalse((wt_sc / "dist" / "sidecar.txt").exists())

            # RS-3D6494: implicit host platform is excluded from task_digest_payload.
            from code_sensei.staged_runner import _normalize_task
            t_in = _base_task(build={
                "mode": "required",
                "command": [sys.executable, "build_pkg.py"],
                "output_path": "dist/pkg.tar.gz",
            })
            _ti, _ct, _ck, payload_a, _wo, _rb, _bs = _normalize_task(
                t_in, repository=str(repo), run_id=str(uuid.uuid4()), base_commit=base
            )
            self.assertNotIn("platform", payload_a["build"])
            t_in_exp = _base_task(build={
                "mode": "required",
                "command": [sys.executable, "build_pkg.py"],
                "output_path": "dist/pkg.tar.gz",
                "platform": "linux-x86_64",
            })
            _ti2, _ct2, _ck2, payload_b, _wo2, _rb2, _bs2 = _normalize_task(
                t_in_exp, repository=str(repo), run_id=str(uuid.uuid4()), base_commit=base
            )
            self.assertEqual(payload_b["build"]["platform"], "linux-x86_64")


if __name__ == "__main__":
    unittest.main()
