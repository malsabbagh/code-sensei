"""Tests for declarative persona workflow recipes, safe overlays, advisory ports, and stage reuse."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from code_sensei.api import RunService
from code_sensei.cli import main as cli_main
from code_sensei.errors import CodeSenseiError
from code_sensei.persona_workflow import (
    ADVISORY_INPUT_SCHEMA,
    ADVISORY_KIND,
    ADVISORY_OUTPUT_SCHEMA,
    AVAILABLE_PORTS,
    BUILTIN_STAGE_PROMPTS,
    DEFAULT_RECIPE_ID,
    DEFAULT_RECIPE_PACKAGED,
    EFFECTIVE_WORKFLOW_SCHEMA,
    MAX_OVERLAY_BYTES,
    MAX_PROMPT_BYTES,
    OVERLAY_SCHEMA,
    explain_staged_workflow,
    load_persona_overlay,
    project_advisory_reads,
    resolve_effective_workflow,
    validate_persona_overlay,
)
from code_sensei.staged_runner import (
    _STAGE_SYSTEM_INSTRUCTIONS,
    _advice_entry_from_artifact,
    _ckpt_key,
    reconcile_staged_workflow,
    replay_staged_workflow,
    run_staged_workflow,
)
from code_sensei.staged_workflow import (
    STAGE_CONFIG_SCHEMA,
    build_advisory_input,
    build_coder_input,
    build_planner_input,
    build_self_reviewer_input,
    inspect_staged_workflow,
    invalidate_dependents,
    prepare_code_task,
    record_advisory_output,
    record_implementation_plan,
    validate_stage_config,
)
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes, digest

BASE = "a" * 40
HEAD1 = "b" * 40


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@local.invalid", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(root: Path) -> tuple[Path, str]:
    repo = root / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\n"
        "from src.calc import add\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(2, 3), 5)\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _config(*, include_named_routes: bool = True) -> dict:
    cfg: dict = {
        "schema": STAGE_CONFIG_SCHEMA,
        "default_route": {
            "provider": "claude-code",
            "model": "sonnet",
            "route_id": "default-claude",
            "qualified": True,
            "health": "healthy",
            "capabilities": ["plan", "edit", "review", "structured_output"],
        },
        "stage_overrides": {
            "ImplementationPlanner": {
                "provider": "claude-code",
                "model": "sonnet",
                "route_id": "planner-claude",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["plan", "structured_output"],
            },
            "Coder": {
                "provider": "codex",
                "model": "gpt-5.6-luna",
                "route_id": "coder-codex",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["edit", "structured_output"],
            },
            "SelfReviewer": {
                "provider": "claude-code",
                "model": "haiku",
                "route_id": "reviewer-claude",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["review", "structured_output"],
            },
        },
        "method_version": "1.0",
        "prompt_versions": {
            "ImplementationPlanner": "1.0",
            "Coder": "1.0",
            "SelfReviewer": "1.0",
        },
    }
    if include_named_routes:
        cfg["named_routes"] = {
            "advisory_fast": {
                "provider": "claude-code",
                "model": "haiku",
                "route_id": "named-advisory-haiku",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["structured_output"],
            },
            "reviewer_alt": {
                "provider": "claude-code",
                "model": "sonnet",
                "route_id": "named-reviewer-sonnet",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["review", "structured_output"],
            },
            "no_structured": {
                "provider": "claude-code",
                "model": "haiku",
                "route_id": "named-no-structured",
                "qualified": True,
                "health": "healthy",
                "capabilities": ["review"],
            },
        }
    return cfg


def _task(python_bin: str = "python3") -> dict:
    return {
        "story_id": "STORY-146",
        "story_revision": 1,
        "goal": "Fix add(a, b) API function so it returns the sum while preserving signature.",
        "non_goals": ["Do not modify test files"],
        "acceptance_criteria": ["add(2, 3) returns 5", "Preserve public add(a, b) API signature"],
        "permitted_write_scope": ["src/calc.py"],
        "read_scope": ["src/", "tests/"],
        "permitted_effects": ["modify"],
        "intended_outcome_ids": ["ac-add-sum"],
        "checks": [
            {
                "check_id": "unit-calc",
                "command": [python_bin, "-B", "-m", "unittest", "tests/test_calc.py"],
                "kind": "behavioral",
                "outcome_ids": ["ac-add-sum"],
                "mandatory": True,
            }
        ],
    }


def _run_cli(*args: str) -> tuple[int, dict]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli_main(list(args))
    return rc, json.loads(out.getvalue())


class PersonaRecipeAndOverlayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="cs-test-persona-")
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_native_route_budgets_require_explicit_config_and_overlay_v2(self) -> None:
        cfg = _config()
        cfg["default_route"]["max_input_bytes"] = 900_000
        route = dict(cfg["stage_overrides"]["Coder"], max_input_bytes=721_000)
        overlay = {"recipe": DEFAULT_RECIPE_ID, "overrides": {"Coder": {"route": route}}}
        with self.assertRaises(CodeSenseiError) as config_error:
            validate_stage_config(cfg)
        self.assertEqual(config_error.exception.code, "stage_route_invalid")
        for old in (overlay, dict(overlay, schema=OVERLAY_SCHEMA)):
            with self.subTest(schema=old.get("schema")), self.assertRaises(CodeSenseiError) as overlay_error:
                validate_persona_overlay(old)
            self.assertEqual(overlay_error.exception.code, "persona_overlay_invalid")
        cfg["schema"] = "sensei.code.staged-workflow-config/2"
        overlay["schema"] = "sensei.code.persona-overlay/2"
        self.assertEqual(validate_stage_config(cfg)["schema"], cfg["schema"])
        self.assertEqual(validate_persona_overlay(overlay)["schema"], overlay["schema"])
        config_path = self.root / "config.json"
        overlay_path = self.root / "overlay.json"
        config_path.write_text(json.dumps(cfg), encoding="utf-8")
        overlay_path.write_text(json.dumps(overlay), encoding="utf-8")
        rc, out = _run_cli(
            "staged-workflow", "explain", "--repository", str(self.root),
            "--config", str(config_path), "--overlay", str(overlay_path), "--workflow-version", "2", "--json",
        )
        self.assertEqual(rc, 0, out)
        actual = {s["id"]: s["route"]["budget"]["max_input_bytes"]["effective"] for s in out["data"]["stages"]}
        self.assertEqual(actual, {"ImplementationPlanner": 900_000, "Coder": 721_000, "SelfReviewer": 900_000})
        self.assertEqual(out["data"]["invariants"]["calls_performed"], 0)

    def test_single_source_of_truth_and_default_explain(self) -> None:
        # staged_runner shares the exact canonical prompt dictionary.
        self.assertIs(_STAGE_SYSTEM_INSTRUCTIONS, BUILTIN_STAGE_PROMPTS)
        self.assertEqual(DEFAULT_RECIPE_PACKAGED["recipe"], DEFAULT_RECIPE_ID)

        # Config without named_routes preserves exact normalized keys (golden digest).
        minimal_cfg = _config(include_named_routes=False)
        norm = validate_stage_config(minimal_cfg)
        self.assertNotIn("named_routes", norm)

        explained = explain_staged_workflow(minimal_cfg)
        self.assertEqual(explained["schema"], EFFECTIVE_WORKFLOW_SCHEMA)
        self.assertEqual(explained["recipe"], DEFAULT_RECIPE_ID)
        self.assertFalse(explained["overlay_applied"])
        self.assertIsNone(explained["overlay_sha256"])
        self.assertEqual([s["id"] for s in explained["stages"]], ["ImplementationPlanner", "Coder", "SelfReviewer"])
        self.assertEqual(explained["invariants"], {
            "calls_performed": 0,
            "workspace_mutated": False,
            "dynamic_code_loaded": False,
            "fallback_used": False,
        })
        for stage in explained["stages"]:
            self.assertEqual(stage["prompt_sha256"], _sha(BUILTIN_STAGE_PROMPTS[stage["id"]]))
            self.assertEqual(stage["prompt_source"], f"builtin:{stage['id']}")
            self.assertNotIn("prompt_text", stage)
        canonical_bytes(explained)

    def test_safe_overlay_loader_and_security_rejections(self) -> None:
        ov_dir = self.root / "ov"
        prompts = ov_dir / "prompts"
        prompts.mkdir(parents=True)
        api_prompt = prompts / "api-compat.md"
        api_prompt.write_text("Check public API compatibility strictly.", encoding="utf-8")
        sr_prompt = prompts / "sr.md"
        sr_prompt.write_text("Review diff for subtle regressions.", encoding="utf-8")

        overlay_doc = {
            "schema": OVERLAY_SCHEMA,
            "recipe": DEFAULT_RECIPE_ID,
            "overrides": {
                "SelfReviewer": {
                    "prompt": "prompts/sr.md",
                    "prompt_version": "2.0",
                    "route": "reviewer_alt",
                }
            },
            "add": [
                {
                    "id": "api-compatibility",
                    "before": "Coder",
                    "kind": ADVISORY_KIND,
                    "reads": ["prepared.acceptance", "plan.interface_steps"],
                    "deliver_to": "Coder.advice",
                    "prompt": "prompts/api-compat.md",
                    "prompt_version": "1.1",
                    "route": "advisory_fast",
                    "role": "api_compatibility_advisor",
                }
            ],
        }
        ov_file = ov_dir / "overlay.json"
        ov_file.write_text(json.dumps(overlay_doc), encoding="utf-8")

        loaded = load_persona_overlay(ov_file)
        # RS-FE10DA: overlay_sha256 is canonical parsed JSON digest, identical across file and dict inputs.
        expected_canonical_sha = digest(overlay_doc, exclude_digest=False)
        self.assertEqual(loaded["overlay_sha256"], expected_canonical_sha)
        reordered_ov = ov_dir / "overlay-reordered.json"
        reordered_ov.write_text(json.dumps(overlay_doc, indent=4, sort_keys=True), encoding="utf-8")
        loaded_reordered = load_persona_overlay(reordered_ov)
        self.assertEqual(loaded_reordered["overlay_sha256"], expected_canonical_sha)
        explained_from_file = explain_staged_workflow(_config(), overlay=reordered_ov)
        explained_from_dict = explain_staged_workflow(_config(), overlay=overlay_doc, overlay_dir=ov_dir)
        self.assertEqual(explained_from_file["overlay_sha256"], explained_from_dict["overlay_sha256"])
        self.assertEqual(
            explained_from_file["effective_workflow_digest"],
            explained_from_dict["effective_workflow_digest"],
        )
        # Mismatched explicit overlay_sha256 fails closed.
        with self.assertRaises(CodeSenseiError) as ctx_sha:
            validate_persona_overlay(overlay_doc, overlay_dir=ov_dir, overlay_sha256="0" * 64)
        self.assertEqual(ctx_sha.exception.code, "persona_overlay_invalid")
        self.assertEqual(loaded["overrides"]["SelfReviewer"]["prompt_source"], "prompts/sr.md")
        self.assertEqual(loaded["add"][0]["prompt_source"], "prompts/api-compat.md")
        self.assertNotIn(str(self.root), json.dumps(loaded["overrides"]["SelfReviewer"]["prompt_source"]))

        explained = explain_staged_workflow(_config(), overlay=ov_file)
        self.assertTrue(explained["overlay_applied"])
        self.assertEqual(explained["overlay_sha256"], loaded["overlay_sha256"])
        self.assertEqual(
            [s["id"] for s in explained["stages"]],
            ["ImplementationPlanner", "api-compatibility", "Coder", "SelfReviewer"],
        )
        # Ensure no absolute host path or raw prompt leaked in explain output.
        serialized = json.dumps(explained)
        self.assertNotIn(str(self.root), serialized)
        self.assertNotIn("Check public API compatibility", serialized)
        self.assertNotIn("Review diff for subtle regressions", serialized)

        coder_spec = next(s for s in explained["stages"] if s["id"] == "Coder")
        self.assertIn("api-compatibility", coder_spec["depends_on"])
        adv_spec = next(s for s in explained["stages"] if s["id"] == "api-compatibility")
        self.assertEqual(adv_spec["depends_on"], ["PreparedTask", "ImplementationPlanner"])
        self.assertEqual(adv_spec["route"]["source"], "named_route:advisory_fast")
        self.assertEqual(adv_spec["allowed_effects"], ["read_only"])

        # Reject symlink overlay file.
        sym_ov = self.root / "sym-overlay.json"
        sym_ov.symlink_to(ov_file)
        with self.assertRaises(CodeSenseiError) as ctx:
            load_persona_overlay(sym_ov)
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Reject symlink prompt file inside overlay_dir.
        outside = self.root / "outside.md"
        outside.write_text("escape attempt", encoding="utf-8")
        sym_prompt = prompts / "sym.md"
        sym_prompt.symlink_to(outside)
        bad_sym_ov = copy.deepcopy(overlay_doc)
        bad_sym_ov["add"][0]["prompt"] = "prompts/sym.md"
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay(bad_sym_ov, overlay_dir=ov_dir)
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Reject intermediate directory symlink inside overlay_dir.
        ext_dir = self.root / "ext_dir"
        ext_dir.mkdir()
        (ext_dir / "p.md").write_text("nested escape", encoding="utf-8")
        (ov_dir / "linked_dir").symlink_to(ext_dir)
        bad_dir_sym = copy.deepcopy(overlay_doc)
        bad_dir_sym["add"][0]["prompt"] = "linked_dir/p.md"
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay(bad_dir_sym, overlay_dir=ov_dir)
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Reject '..' traversal, absolute paths, and unsafe segment characters (RS-A9CAA5).
        for bad_path in (
            "../outside.md",
            str(outside),
            "/etc/passwd",
            "prompts/../api-compat.md",
            "prompts/bad:name.md",
            'prompts/bad"quote.md',
            "prompts/bad name.md",
        ):
            with self.subTest(bad_path=bad_path):
                bad = copy.deepcopy(overlay_doc)
                bad["add"][0]["prompt"] = bad_path
                with self.assertRaises(CodeSenseiError) as ctx:
                    validate_persona_overlay(bad, overlay_dir=ov_dir)
                self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Reject overlay file > 64 KiB and prompt file > 64 KiB.
        big_ov = ov_dir / "big.json"
        big_ov.write_text(json.dumps({"recipe": DEFAULT_RECIPE_ID}) + (" " * MAX_OVERLAY_BYTES), encoding="utf-8")
        with self.assertRaises(CodeSenseiError) as ctx:
            load_persona_overlay(big_ov)
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        big_prompt = prompts / "big.md"
        big_prompt.write_text("x" * (MAX_PROMPT_BYTES + 1), encoding="utf-8")
        bad_big_p = copy.deepcopy(overlay_doc)
        bad_big_p["add"][0]["prompt"] = "prompts/big.md"
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay(bad_big_p, overlay_dir=ov_dir)
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Reject directory as overlay.
        with self.assertRaises(CodeSenseiError) as ctx:
            load_persona_overlay(ov_dir)
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Reject non-UTF8 prompt.
        bad_utf8 = prompts / "bad.md"
        bad_utf8.write_bytes(b"\xff\xfe\x00")
        bad_utf8_ov = copy.deepcopy(overlay_doc)
        bad_utf8_ov["add"][0]["prompt"] = "prompts/bad.md"
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay(bad_utf8_ov, overlay_dir=ov_dir)
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Reject credential in prompt.
        cred_prompt = prompts / "cred.md"
        cred_prompt.write_text("Use api_key=sk-1234567890abcdefghijklmnop", encoding="utf-8")
        bad_cred_ov = copy.deepcopy(overlay_doc)
        bad_cred_ov["add"][0]["prompt"] = "prompts/cred.md"
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay(bad_cred_ov, overlay_dir=ov_dir)
        self.assertEqual(ctx.exception.code, "sensitive_input")

    def test_overlay_validation_negative_codes(self) -> None:
        # Unsupported recipe.
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({"recipe": "code.other/9"})
        self.assertEqual(ctx.exception.code, "persona_recipe_unsupported")
        self.assertEqual(ctx.exception.exit_code, 2)

        # Wrong schema.
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({"schema": "wrong/1", "recipe": DEFAULT_RECIPE_ID})
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Unknown top-level / nested key.
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({"recipe": DEFAULT_RECIPE_ID, "remove": ["SelfReviewer"]})
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({
                "recipe": DEFAULT_RECIPE_ID,
                "overrides": {"Coder": {"unknown_field": True}},
            })
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Unsupported kind.
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({
                "recipe": DEFAULT_RECIPE_ID,
                "add": [{
                    "id": "writer-bot",
                    "before": "Coder",
                    "kind": "mutator/1",
                    "reads": ["prepared.task"],
                    "deliver_to": "Coder.advice",
                }],
            })
        self.assertEqual(ctx.exception.code, "persona_kind_unsupported")

        # Reserved & invalid IDs & duplicates.
        for bad_id in ("Coder", "all", "default", "repair", "overlay", "BadCase", "x"):
            with self.subTest(bad_id=bad_id):
                with self.assertRaises(CodeSenseiError) as ctx:
                    validate_persona_overlay({
                        "recipe": DEFAULT_RECIPE_ID,
                        "add": [{
                            "id": bad_id,
                            "before": "Coder",
                            "kind": ADVISORY_KIND,
                            "reads": ["prepared.task"],
                            "deliver_to": "Coder.advice",
                        }],
                    })
                self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({
                "recipe": DEFAULT_RECIPE_ID,
                "add": [
                    {"id": "dup-spec", "before": "Coder", "kind": ADVISORY_KIND, "reads": ["prepared.task"], "deliver_to": "Coder.advice"},
                    {"id": "dup-spec", "before": "SelfReviewer", "kind": ADVISORY_KIND, "reads": ["prepared.task"], "deliver_to": "SelfReviewer.advice"},
                ],
            })
        self.assertEqual(ctx.exception.code, "persona_overlay_invalid")

        # Unknown read port.
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({
                "recipe": DEFAULT_RECIPE_ID,
                "add": [{
                    "id": "api-check",
                    "before": "Coder",
                    "kind": ADVISORY_KIND,
                    "reads": ["nonexistent.port"],
                    "deliver_to": "Coder.advice",
                }],
            })
        self.assertEqual(ctx.exception.code, "persona_port_unknown")

        # Forward port ref (reading coder.diff before Coder).
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({
                "recipe": DEFAULT_RECIPE_ID,
                "add": [{
                    "id": "cyclic-check",
                    "before": "Coder",
                    "kind": ADVISORY_KIND,
                    "reads": ["coder.diff"],
                    "deliver_to": "Coder.advice",
                }],
            })
        self.assertEqual(ctx.exception.code, "persona_port_order_invalid")

        # Backward deliver_to (before Coder, delivering to ImplementationPlanner.advice).
        with self.assertRaises(CodeSenseiError) as ctx:
            validate_persona_overlay({
                "recipe": DEFAULT_RECIPE_ID,
                "add": [{
                    "id": "back-deliver",
                    "before": "Coder",
                    "kind": ADVISORY_KIND,
                    "reads": ["prepared.task"],
                    "deliver_to": "ImplementationPlanner.advice",
                }],
            })
        self.assertEqual(ctx.exception.code, "persona_port_order_invalid")

        # Unknown named_routes reference.
        with self.assertRaises(CodeSenseiError) as ctx:
            resolve_effective_workflow(
                _config(),
                overlay={
                    "recipe": DEFAULT_RECIPE_ID,
                    "add": [{
                        "id": "api-check",
                        "before": "Coder",
                        "kind": ADVISORY_KIND,
                        "reads": ["prepared.acceptance"],
                        "deliver_to": "Coder.advice",
                        "route": "does_not_exist",
                    }],
                },
            )
        self.assertEqual(ctx.exception.code, "persona_route_unknown")

        # RS-B98395: named_routes stays optional; invalid key names fail schema validation.
        bad_named_cfg = _config()
        bad_named_cfg["named_routes"]["bad key with spaces"] = {
            "provider": "claude-code",
            "model": "haiku",
            "capabilities": ["structured_output"],
        }
        with self.assertRaises(CodeSenseiError) as ctx_named:
            validate_stage_config(bad_named_cfg)
        self.assertEqual(ctx_named.exception.code, "stage_route_invalid")

        # RS-FCE481: _advice_entry_from_artifact drops extra keys and rejects invalid types.
        tainted_adv = {
            "specialist_id": "api-compatibility",
            "status": "completed",
            "artifact_id": "advisory:api-compatibility:1234567890ab",
            "digest": "1" * 64,
            "summary": "All good.",
            "notes": ["n1"],
            "risks": [],
            "constraints": [],
            "questions": [],
            "limitations": [],
            "extra_secret_key": "must_not_leak",
        }
        cleaned_adv = _advice_entry_from_artifact(tainted_adv)
        self.assertNotIn("extra_secret_key", cleaned_adv)
        self.assertEqual(set(cleaned_adv), {
            "specialist_id",
            "status",
            "artifact_id",
            "artifact_digest",
            "summary",
            "notes",
            "risks",
            "constraints",
            "questions",
            "limitations",
        })
        bad_adv = dict(tainted_adv)
        bad_adv["notes"] = [123]
        with self.assertRaises(CodeSenseiError) as ctx_adv:
            _advice_entry_from_artifact(bad_adv)
        self.assertEqual(ctx_adv.exception.code, "stage_artifact_invalid")

        # Advisory route lacking structured_output capability fails closed (zero fallback).
        with self.assertRaises(CodeSenseiError) as ctx:
            resolve_effective_workflow(
                _config(),
                overlay={
                    "recipe": DEFAULT_RECIPE_ID,
                    "add": [{
                        "id": "api-check",
                        "before": "Coder",
                        "kind": ADVISORY_KIND,
                        "reads": ["prepared.acceptance"],
                        "deliver_to": "Coder.advice",
                        "route": "no_structured",
                    }],
                },
            )
        self.assertEqual(ctx.exception.code, "stage_route_unavailable")

    def test_port_projector_sentinel_isolation_and_interface_filter(self) -> None:
        store = Store(self.root / "state")
        self.addCleanup(store.close)
        run_id = str(uuid.uuid4())
        prepared = prepare_code_task(
            store,
            task_input={
                "schema": "CodeTaskInput/v1",
                "run_id": run_id,
                "repository": "org/repo",
                "base_commit": BASE,
                "story_id": "S-1",
                "goal": "Update add API.",
                "acceptance_criteria": ["add(2, 3) == 5"],
                "permitted_write_scope": ["src/calc.py"],
                "read_scope": ["src/"],
                "developer_checks": ["unit-calc"],
                "constraints": ["keep signature"],
            },
            operation_key="prep-1",
        )["artifact"]
        sentinel = "SENTINEL_RAW_TRANSCRIPT_777"
        tainted_prep = {**prepared, "raw_transcript": sentinel}
        tainted_plan = {
            "steps": [
                {
                    "step_id": "s1",
                    "order": 1,
                    "description": "Preserve public API signature in calc.py",
                    "target_paths": ["src/calc.py"],
                    "verification_checks": ["unit-calc"],
                },
                {
                    "step_id": "s2",
                    "order": 2,
                    "description": "Tidy whitespace comment",
                    "target_paths": ["src/calc.py"],
                    "verification_checks": [],
                },
            ],
            "scope_summary": ["src/calc.py"],
            "risks": ["check caller"],
            "questions": ["any deprecations?"],
            "chain_of_thought": sentinel,
        }
        tainted_prop = {
            "plan_digest": "1" * 64,
            "selected_step_ids": ["s1"],
            "changed_paths": ["src/calc.py"],
            "patch_refs": [{"ref_id": "write:src/calc.py", "sha256": "2" * 64, "path": "src/calc.py", "secret": sentinel}],
            "summary": "Updated add",
            "hidden": sentinel,
        }

        proj = project_advisory_reads(
            list(AVAILABLE_PORTS),
            prepared_task=tainted_prep,
            source_snippets=[{"path": "src/calc.py", "content": "def add(a, b): return a - b\n"}],
            implementation_plan=tainted_plan,
            worker_proposal=tainted_prop,
            actual_diff="diff --git a/src/calc.py b/src/calc.py\n+return a + b\n",
            candidate_commit=HEAD1,
            claimed_outcomes=["ac-1"],
            claimed_effects=["modify"],
            claimed_checks=[],
        )
        self.assertEqual(set(proj), set(AVAILABLE_PORTS))
        self.assertNotIn(sentinel, json.dumps(proj))
        self.assertEqual([s["step_id"] for s in proj["plan.interface_steps"]], ["s1"])
        self.assertIs(proj["coder.claims"]["claims_are_evidence"], False)

        # Default envelopes MUST NOT contain 'advice' key when advice is None.
        p_env = build_planner_input(prepared_task=prepared, source_snippets=[], qualified_skills=[])
        self.assertNotIn("advice", p_env["payload"])
        plan_art = record_implementation_plan(
            store,
            run_id=run_id,
            operation_key="plan-1",
            prepared_task=prepared,
            plan={
                "subject": {"repo": "org/repo", "base": BASE, "head": None},
                "prepared_task_digest": prepared["digest"],
                "base_commit": BASE,
                "summary": "Plan",
                "steps": tainted_plan["steps"][:1],
                "scope_summary": ["src/calc.py"],
                "risks": [],
            },
            attempt_id="p-1",
            requested_route={"provider": "claude-code", "model": "sonnet"},
        )["artifact"]
        c_env = build_coder_input(
            prepared_task=prepared,
            implementation_plan=plan_art,
            selected_step_ids=["s1"],
            read_context=[],
            writable_outputs=["src/calc.py"],
            qualified_skills=[],
            attempt_id="c-1",
        )
        self.assertNotIn("advice", c_env["payload"])
        sr_env = build_self_reviewer_input(
            prepared_task=prepared,
            actual_diff="+x\n",
            candidate_commit=HEAD1,
            claimed_outcomes=[],
            claimed_effects=[],
            qualified_skills=[],
        )
        self.assertNotIn("advice", sr_env["payload"])

        # build_advisory_input + record_advisory_output + invalidate_dependents.
        adv_env = build_advisory_input(
            specialist_id="api-compatibility",
            role="api_advisor",
            before="Coder",
            deliver_to="Coder.advice",
            reads=["prepared.acceptance", "plan.interface_steps"],
            projected_reads={
                "prepared.acceptance": proj["prepared.acceptance"],
                "plan.interface_steps": proj["plan.interface_steps"],
            },
            prepared_task=prepared,
            qualified_skills=[],
        )
        self.assertEqual(adv_env["schema"], ADVISORY_INPUT_SCHEMA)
        self.assertEqual(len(adv_env), 6)

        adv_rec = record_advisory_output(
            store,
            run_id=run_id,
            operation_key="adv-1",
            specialist_id="api-compatibility",
            prepared_task=prepared,
            advisory={
                "subject": {"repo": "org/repo", "base": BASE, "head": None},
                "specialist_id": "api-compatibility",
                "kind": ADVISORY_KIND,
                "status": "completed",
                "deliver_to": "Coder.advice",
                "reads": ["prepared.acceptance", "plan.interface_steps"],
                "summary": "Signature unchanged.",
                "notes": ["Keep two int parameters."],
                "risks": [],
                "constraints": [],
                "questions": [],
                "limitations": [],
                "advisory_only": True,
                "workspace_mutated": False,
                "scope_expanded": False,
            },
            attempt_id="adv-att-1",
            requested_route={"provider": "claude-code", "model": "haiku"},
            predecessor_digests=[prepared["digest"], plan_art["digest"]],
            depends_on=["PreparedTask", "ImplementationPlanner"],
        )
        self.assertEqual(adv_rec["artifact"]["schema"], ADVISORY_OUTPUT_SCHEMA)
        status = inspect_staged_workflow(store, run_id=run_id)
        self.assertIn("api-compatibility", status["stages"])
        self.assertEqual(status["stages"]["api-compatibility"]["status"], "valid")
        self.assertEqual(
            status["stages"]["api-compatibility"]["depends_on"],
            ["PreparedTask", "ImplementationPlanner"],
        )

        # Coder envelope with advice binds artifact in upstream.
        c_adv_env = build_coder_input(
            prepared_task=prepared,
            implementation_plan=plan_art,
            selected_step_ids=["s1"],
            read_context=[],
            writable_outputs=["src/calc.py"],
            qualified_skills=[],
            attempt_id="c-2",
            advice=[{
                "specialist_id": "api-compatibility",
                "status": "completed",
                "artifact_id": adv_rec["artifact"]["artifact_id"],
                "artifact_digest": adv_rec["artifact"]["digest"],
                "summary": "Signature unchanged.",
                "notes": ["Keep two int parameters."],
                "risks": [],
                "constraints": [],
                "questions": [],
                "limitations": [],
            }],
        )
        self.assertIn("advice", c_adv_env["payload"])
        self.assertIn(adv_rec["artifact"]["digest"], [u["artifact_digest"] for u in c_adv_env["upstream"]])

        # RS-914491: unknown revised_stage refuses with stage_route_invalid before creating any blob.
        blobs_before = store.db.execute("SELECT COUNT(*) FROM blobs").fetchone()[0]
        with self.assertRaises(CodeSenseiError) as ctx_unk:
            invalidate_dependents(store, run_id=run_id, revised_stage="nonexistent-stage", reason="Bad")
        self.assertEqual(ctx_unk.exception.code, "stage_route_invalid")
        self.assertEqual(ctx_unk.exception.exit_code, 2)
        blobs_after = store.db.execute("SELECT COUNT(*) FROM blobs").fetchone()[0]
        self.assertEqual(blobs_after, blobs_before)

        # RS-956AB4 / RS-BE8D9C: built-in stage rejects advisory digest targeted at a different advice port.
        from code_sensei.staged_workflow import _load_state, _validate_predecessor_receipts
        cur_state = _load_state(store.db, run_id)
        with self.assertRaises(CodeSenseiError) as ctx_port:
            _validate_predecessor_receipts(
                cur_state,
                run_id=run_id,
                stage="SelfReviewer",
                predecessor_digests=[prepared["digest"], adv_rec["artifact"]["digest"]],
                expected_digests=(prepared["digest"],),
            )
        self.assertEqual(ctx_port.exception.code, "stage_subject_mismatch")

        # Advisory stage rejects undeclared upstream digest not in expected_depends_on.
        with self.assertRaises(CodeSenseiError) as ctx_adv_dep:
            _validate_predecessor_receipts(
                cur_state,
                run_id=run_id,
                stage="early-advisor",
                predecessor_digests=[prepared["digest"], plan_art["digest"]],
                expected_digests=(prepared["digest"],),
                is_advisory=True,
                expected_depends_on=("PreparedTask",),
            )
        self.assertEqual(ctx_adv_dep.exception.code, "stage_subject_mismatch")

        # RS-2026CE / RS-0B76A3 / RS-71AA7C: advisory requires non-empty depends_on;
        # _apply_sanitizer rejects unknown stage names.
        with self.assertRaises(CodeSenseiError) as ctx_empty_dep:
            _validate_predecessor_receipts(
                cur_state,
                run_id=run_id,
                stage="early-advisor",
                predecessor_digests=[prepared["digest"]],
                expected_digests=(prepared["digest"],),
                is_advisory=True,
                expected_depends_on=(),
            )
        self.assertEqual(ctx_empty_dep.exception.code, "stage_artifact_invalid")
        from code_sensei.staged_workflow import _apply_sanitizer
        with self.assertRaises(CodeSenseiError) as ctx_unk_stage:
            _apply_sanitizer("bogus-stage", {"chat_history_included": False}, None)
        self.assertEqual(ctx_unk_stage.exception.code, "stage_route_invalid")

        # Revising ImplementationPlanner invalidates dependent advisory stage.
        inv = invalidate_dependents(store, run_id=run_id, revised_stage="ImplementationPlanner", reason="Replan")
        self.assertIn("api-compatibility", inv["invalidated_stages"])


class PersonaWorkflowRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="cs-test-persona-run-")
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "state")
        self.addCleanup(self.store.close)
        self.addCleanup(self.tmp.cleanup)

    def _write_overlay(self, api_prompt_text: str, sr_prompt_text: str, *, optional_adv: bool = False) -> Path:
        ov_dir = self.root / "overlay"
        prompts = ov_dir / "prompts"
        prompts.mkdir(parents=True, exist_ok=True)
        (prompts / "api-compat.md").write_text(api_prompt_text, encoding="utf-8")
        (prompts / "sr.md").write_text(sr_prompt_text, encoding="utf-8")
        ov_doc = {
            "schema": OVERLAY_SCHEMA,
            "recipe": DEFAULT_RECIPE_ID,
            "overrides": {
                "SelfReviewer": {
                    "prompt": "prompts/sr.md",
                    "prompt_version": "2.0",
                    "route": "reviewer_alt",
                }
            },
            "add": [
                {
                    "id": "api-compatibility",
                    "before": "Coder",
                    "kind": ADVISORY_KIND,
                    "reads": ["prepared.acceptance", "plan.interface_steps"],
                    "deliver_to": "Coder.advice",
                    "prompt": "prompts/api-compat.md",
                    "prompt_version": "1.0",
                    "route": "advisory_fast",
                    "optional": optional_adv,
                }
            ],
        }
        ov_file = ov_dir / "overlay.json"
        ov_file.write_text(json.dumps(ov_doc), encoding="utf-8")
        return ov_file

    def test_selected_advisory_source_without_candidate_ports(self):
        from code_sensei.staged_workflow import PREPARED_TASK_SCHEMA

        prepared = {
            "schema": PREPARED_TASK_SCHEMA, "story_id": "role-source-test", "story_revision": 1,
            "goal": "Check the declared interface.", "acceptance_criteria": ["Source is scoped."],
        }
        selected = [{"path": "docs/api.md", "content": "advisory-only evidence"}]
        ports = project_advisory_reads(
            ["source.snippets"], prepared_task=prepared, source_snippets=selected,
            actual_diff="unpermitted candidate diff", claimed_outcomes=["unpermitted worker claim"],
        )
        self.assertEqual(set(ports), {"source.snippets"})
        self.assertEqual(ports["source.snippets"][0]["content"], "advisory-only evidence")
        self.assertNotIn("unpermitted", repr(ports))

    def test_custom_advisor_model_override_does_not_change_prompt_only_persona(self):
        repo, _ = _init_repo(self.root)
        overlay = self._write_overlay("Compare public routes.", "Read the candidate diff.")
        doc = json.loads(overlay.read_text())
        # An actual custom advisor has a route scope. The SelfReviewer prompt
        # overlay below changes only its prompt, not its independent route.
        doc["add"][0]["id"] = "dispatch-style"
        del doc["overrides"]["SelfReviewer"]["route"]
        overlay.write_text(json.dumps(doc))
        config = _config()
        config["named_routes"]["style_model"] = {
            "provider": "claude-code", "model": "style-mock", "route_id": "style-mock", "profile_id": "style-advisor",
            "qualified": True, "capabilities": ["structured_output"],
        }
        with mock.patch.dict(os.environ, {"SENSEI_CODE_ADVISORY_DISPATCH_STYLE_MODEL": "style-mock"}):
            explained = explain_staged_workflow(config, overlay=overlay, repository=repo)
        observed = {stage["id"]: stage["route"] for stage in explained["stages"]}
        self.assertEqual(observed["dispatch-style"]["model"], "style-mock")
        self.assertEqual(observed["dispatch-style"]["source"], "provider:native.stage;model:env.stage")
        self.assertEqual(observed["SelfReviewer"]["model"], "haiku")
        self.assertEqual(observed["Coder"]["model"], "gpt-5.6-luna")
        self.assertEqual(explained["invariants"]["calls_performed"], 0)

    def _make_executor(self, seen_calls: list[dict], *, fail_adv: bool = False):
        def executor(*, stage, route, envelope, attempt_id, output_schema):
            seen_calls.append({"stage": stage, "route": route, "envelope": envelope, "attempt_id": attempt_id})
            if stage == "ImplementationPlanner":
                return {
                    "output": {
                        "summary": "Fix add function preserving API signature.",
                        "steps": [{
                            "step_id": "s1",
                            "order": 1,
                            "description": "Preserve public API signature for add(a, b) in src/calc.py",
                            "target_paths": ["src/calc.py"],
                            "verification_checks": ["unit-calc"],
                        }],
                        "scope_summary": ["src/calc.py"],
                        "risks": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "claude-sonnet-test"},
                    "usage_cost": {"provider": "claude-code", "total_cost_usd": "0.001"},
                    "calls": 1,
                }
            if stage == "api-compatibility":
                if fail_adv:
                    raise CodeSenseiError("stage_provider_failed", "simulated advisory outage")
                self.assertEqual(set(envelope["payload"]["projected_reads"]), {"prepared.acceptance", "plan.interface_steps"})
                self.assertEqual(route["model"], "haiku")
                return {
                    "output": {
                        "summary": "API signature add(a: int, b: int) -> int preserved.",
                        "notes": ["Keep parameter names and types unchanged."],
                        "risks": [],
                        "constraints": ["Do not rename add()."],
                        "questions": [],
                        "limitations": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "claude-haiku-test"},
                    "usage_cost": {"provider": "claude-code", "total_cost_usd": "0.0002"},
                    "calls": 1,
                }
            if stage == "Coder":
                return {
                    "output": {
                        "summary": "Fixed add to return a + b.",
                        "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a + b\n"}],
                        "claimed_steps": ["s1"],
                        "claimed_outcomes": ["ac-add-sum"],
                        "claimed_effects": ["modify"],
                        "claimed_checks": [],
                        "unresolved_work": [],
                    },
                    "observed_route": "unknown",
                    "usage_cost": "unknown",
                    "calls": 1,
                }
            if stage == "SelfReviewer":
                self.assertNotIn("advice", envelope["payload"])
                return {
                    "output": {"clean": True, "summary": "No blocking defects.", "findings": []},
                    "observed_route": {"provider": "claude-code", "model": "claude-sonnet-test"},
                    "usage_cost": {"provider": "claude-code", "total_cost_usd": "0.0004"},
                    "calls": 1,
                }
            raise AssertionError(f"Unexpected stage {stage!r}")

        return executor

    def test_overlay_delivery_selective_reuse_and_replay(self) -> None:
        repo, base = _init_repo(self.root)
        ov_file = self._write_overlay(
            "Version 1 API compatibility prompt.",
            "Version 1 SelfReviewer prompt.",
        )

        # Run 1: default workflow (no overlay) -> no 'advice' key anywhere.
        default_calls: list[dict] = []
        default_run_id = str(uuid.uuid4())
        res_default = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=default_run_id,
            operation_key="op-default-1",
            stage_executor=self._make_executor(default_calls),
        )
        self.assertTrue(res_default["verified_pass"])
        self.assertEqual(res_default["recipe"], DEFAULT_RECIPE_ID)
        self.assertFalse(res_default["overlay_applied"])
        self.assertIsNone(res_default["overlay_sha256"])
        self.assertEqual(res_default["stage_order"], ["ImplementationPlanner", "Coder", "SelfReviewer"])
        self.assertEqual(res_default["total_model_calls"], 3)
        for call in default_calls:
            self.assertNotIn("advice", call["envelope"]["payload"])
        self.assertEqual(
            res_default["stage_receipts"]["ImplementationPlanner"]["active_receipt"]["prompt_source"],
            "builtin:ImplementationPlanner",
        )

        # Run 2: overlaid workflow with api-compatibility before Coder + SelfReviewer override.
        ov_calls: list[dict] = []
        ov_run_id = str(uuid.uuid4())
        res_ov = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=ov_run_id,
            operation_key="op-ov-1",
            overlay=ov_file,
            stage_executor=self._make_executor(ov_calls),
        )
        self.assertTrue(res_ov["verified_pass"])
        self.assertTrue(res_ov["overlay_applied"])
        self.assertEqual(res_ov["stage_order"], ["ImplementationPlanner", "api-compatibility", "Coder", "SelfReviewer"])
        self.assertEqual([c["stage"] for c in ov_calls], ["ImplementationPlanner", "api-compatibility", "Coder", "SelfReviewer"])
        self.assertEqual(res_ov["total_model_calls"], 4)
        self.assertEqual(len(res_ov["advisory_outputs"]), 1)
        # Advice delivered ONLY to Coder.
        self.assertNotIn("advice", ov_calls[0]["envelope"]["payload"])
        self.assertIn("advice", ov_calls[2]["envelope"]["payload"])
        self.assertEqual(ov_calls[2]["envelope"]["payload"]["advice"][0]["specialist_id"], "api-compatibility")
        self.assertNotIn("advice", ov_calls[3]["envelope"]["payload"])
        self.assertEqual(ov_calls[3]["route"]["model"], "sonnet")
        self.assertEqual(
            res_ov["stage_receipts"]["SelfReviewer"]["active_receipt"]["prompt_source"],
            "prompts/sr.md",
        )
        self.assertEqual(
            res_ov["stage_receipts"]["api-compatibility"]["active_receipt"]["prompt_source"],
            "prompts/api-compat.md",
        )

        # Run 3: mutate ONLY api-compatibility prompt -> reuse ImplementationPlanner, rerun api-compat/Coder/SelfReviewer.
        ov_file = self._write_overlay(
            "Version 2 API compatibility prompt (mutated!).",
            "Version 1 SelfReviewer prompt.",
        )
        rerun_calls: list[dict] = []
        rerun_id = str(uuid.uuid4())
        res_rerun = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=rerun_id,
            operation_key="op-ov-2",
            overlay=ov_file,
            base_run_id=ov_run_id,
            stage_executor=self._make_executor(rerun_calls),
        )
        self.assertTrue(res_rerun["verified_pass"])
        self.assertEqual(res_rerun["reuse_summary"]["reused_stages"], ["ImplementationPlanner"])
        self.assertEqual(
            res_rerun["reuse_summary"]["executed_stages"],
            ["api-compatibility", "Coder", "SelfReviewer"],
        )
        self.assertEqual([c["stage"] for c in rerun_calls], ["api-compatibility", "Coder", "SelfReviewer"])
        self.assertEqual(res_rerun["new_model_calls"], 3)

        # Run 4: mutate ONLY SelfReviewer prompt -> reuse Planner + api-compat + Coder, rerun SelfReviewer only.
        ov_file = self._write_overlay(
            "Version 2 API compatibility prompt (mutated!).",
            "Version 2 SelfReviewer prompt (mutated!).",
        )
        sr_only_calls: list[dict] = []
        sr_only_id = str(uuid.uuid4())
        res_sr_only = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=sr_only_id,
            operation_key="op-ov-3",
            overlay=ov_file,
            base_run_id=rerun_id,
            stage_executor=self._make_executor(sr_only_calls),
        )
        self.assertTrue(res_sr_only["verified_pass"])
        self.assertEqual(
            res_sr_only["reuse_summary"]["reused_stages"],
            ["ImplementationPlanner", "api-compatibility", "Coder"],
        )
        self.assertEqual(res_sr_only["reuse_summary"]["executed_stages"], ["SelfReviewer"])
        self.assertEqual([c["stage"] for c in sr_only_calls], ["SelfReviewer"])
        self.assertEqual(res_sr_only["new_model_calls"], 1)

        # Replay overlaid run with zero new model calls.
        rep = replay_staged_workflow(self.store, run_id=sr_only_id)
        self.assertTrue(rep["replayed"])
        self.assertEqual(rep["new_model_calls"], 0)
        self.assertEqual(rep["handoff"]["digest"], res_sr_only["handoff"]["digest"])

        # Mismatched base_run_id subject fails closed.
        with self.assertRaises(CodeSenseiError) as ctx_subj:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit="f" * 40,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-ov-bad-base",
                overlay=ov_file,
                base_run_id=ov_run_id,
                stage_executor=self._make_executor([]),
            )
        self.assertEqual(ctx_subj.exception.code, "stage_subject_mismatch")

    def test_failed_and_rejected_runs_still_persist_stage_cache_for_reuse(self) -> None:
        # RS-48AA76 / RS-25145D(b): handoff=None (repair_exhausted & rejected) still caches stages.
        repo, base = _init_repo(self.root)
        ov_file = self._write_overlay("Cache test prompt v1.", "SR prompt v1.")

        def failing_sr_executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "ImplementationPlanner":
                return {
                    "output": {
                        "summary": "Fix add preserving API signature.",
                        "steps": [{
                            "step_id": "s1",
                            "order": 1,
                            "description": "Preserve public API signature for add(a, b) in src/calc.py",
                            "target_paths": ["src/calc.py"],
                            "verification_checks": ["unit-calc"],
                        }],
                        "scope_summary": ["src/calc.py"],
                        "risks": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "claude-sonnet-test"},
                    "usage_cost": "unknown",
                    "calls": 1,
                }
            if stage == "api-compatibility":
                return {
                    "output": {
                        "summary": "Signature OK.",
                        "notes": [],
                        "risks": [],
                        "constraints": [],
                        "questions": [],
                        "limitations": [],
                    },
                    "observed_route": {"provider": "claude-code", "model": "claude-haiku-test"},
                    "usage_cost": "unknown",
                    "calls": 1,
                }
            if stage == "Coder":
                return {
                    "output": {
                        "summary": "Attempt with bug.",
                        "changes": [{"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a - b + 0\n"}],
                        "claimed_steps": ["s1"],
                        "claimed_outcomes": ["ac-add-sum"],
                        "claimed_effects": ["modify"],
                        "claimed_checks": ["unit-calc"],
                        "unresolved_work": [],
                    },
                    "observed_route": "unknown",
                    "usage_cost": "unknown",
                    "calls": 1,
                }
            return {
                "output": {
                    "clean": False,
                    "summary": "Still broken.",
                    "findings": [{
                        "finding_id": "F-1",
                        "severity": "critical",
                        "path": "src/calc.py",
                        "line": 2,
                        "message": "Still subtracts.",
                        "step_id": "s1",
                        "blocking": True,
                    }],
                },
                "observed_route": {"provider": "claude-code", "model": "claude-sonnet-test"},
                "usage_cost": "unknown",
                "calls": 1,
            }

        held_run_id = str(uuid.uuid4())
        held_res = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=held_run_id,
            operation_key="op-held-cache",
            max_repairs=0,
            overlay=ov_file,
            stage_executor=failing_sr_executor,
        )
        self.assertEqual(held_res["status"], "held")
        self.assertIsNone(held_res["handoff"])
        with self.assertRaises(CodeSenseiError) as ctx_rep:
            replay_staged_workflow(self.store, run_id=held_run_id)
        self.assertEqual(ctx_rep.exception.code, "staged_workflow_not_found")

        # RS-FB5BF6: With the SAME overlay on a held base run (base_verified_pass=False),
        # ImplementationPlanner and Planner-scoped api-compatibility are reused,
        # while Coder and SelfReviewer MUST NOT be reused.
        same_ov_calls: list[dict] = []
        same_ov_res = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=str(uuid.uuid4()),
            operation_key="op-same-ov-from-held",
            max_repairs=0,
            overlay=ov_file,
            base_run_id=held_run_id,
            stage_executor=self._make_executor(same_ov_calls),
        )
        self.assertTrue(same_ov_res["verified_pass"])
        self.assertEqual(same_ov_res["reuse_summary"]["reused_stages"], ["ImplementationPlanner", "api-compatibility"])
        self.assertEqual([c["stage"] for c in same_ov_calls], ["Coder", "SelfReviewer"])
        self.assertEqual(same_ov_res["new_model_calls"], 2)

        # RS-0FE9C3: None repo/base_commit in base cache fails closed with staged_workflow_corrupt.
        null_subj_id = str(uuid.uuid4())
        with self.store.transaction() as db:
            db.execute(
                "INSERT INTO settings VALUES (?,?)",
                (
                    f"staged-live-stage-cache:{null_subj_id}",
                    canonical_bytes({
                        "run_id": null_subj_id,
                        "recipe": DEFAULT_RECIPE_ID,
                        "repo": None,
                        "base_commit": None,
                        "base_verified_pass": False,
                        "stages": {},
                    }).decode("utf-8"),
                ),
            )
        with self.assertRaises(CodeSenseiError) as ctx_null:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-null-subj",
                base_run_id=null_subj_id,
                stage_executor=self._make_executor([]),
            )
        self.assertEqual(ctx_null.exception.code, "staged_workflow_corrupt")

        # Subsequent run using held_run_id as base_run_id reuses ImplementationPlanner with 0 calls.
        ov_file = self._write_overlay("Cache test prompt v2 (mutated!).", "SR prompt v1.")
        follow_calls: list[dict] = []
        follow_res = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=str(uuid.uuid4()),
            operation_key="op-follow-from-held",
            max_repairs=0,
            overlay=ov_file,
            base_run_id=held_run_id,
            stage_executor=self._make_executor(follow_calls),
        )
        self.assertTrue(follow_res["verified_pass"])
        self.assertEqual(follow_res["reuse_summary"]["reused_stages"], ["ImplementationPlanner"])
        self.assertEqual([c["stage"] for c in follow_calls], ["api-compatibility", "Coder", "SelfReviewer"])
        self.assertEqual(follow_res["new_model_calls"], 3)

        # Integrity-rejected run (handoff=None, status="rejected") also persists cache.
        rejected_run_id = str(uuid.uuid4())
        def blind_sr_executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "SelfReviewer":
                return {"output": {"clean": True, "summary": "Blind.", "findings": []}, "observed_route": "unknown", "usage_cost": "unknown", "calls": 1}
            return failing_sr_executor(stage=stage, route=route, envelope=envelope, attempt_id=attempt_id, output_schema=output_schema)

        rej_res = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=rejected_run_id,
            operation_key="op-rej-cache",
            max_repairs=0,
            overlay=ov_file,
            stage_executor=blind_sr_executor,
        )
        self.assertEqual(rej_res["status"], "rejected")
        self.assertIsNone(rej_res["handoff"])
        ov_file = self._write_overlay("Cache test prompt v3 (mutated!).", "SR prompt v1.")
        follow_rej_calls: list[dict] = []
        follow_rej_res = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=str(uuid.uuid4()),
            operation_key="op-follow-from-rej",
            max_repairs=0,
            overlay=ov_file,
            base_run_id=rejected_run_id,
            stage_executor=self._make_executor(follow_rej_calls),
        )
        self.assertTrue(follow_rej_res["verified_pass"])
        self.assertEqual(follow_rej_res["reuse_summary"]["reused_stages"], ["ImplementationPlanner"])
        self.assertEqual([c["stage"] for c in follow_rej_calls], ["api-compatibility", "Coder", "SelfReviewer"])

        # RS-F88C73: mid-run exception (during SelfReviewer) preserves completed upstream cache.
        crashed_run_id = str(uuid.uuid4())
        def crashing_sr_executor(*, stage, route, envelope, attempt_id, output_schema):
            if stage == "SelfReviewer":
                raise CodeSenseiError("stage_provider_failed", "simulated mid-run crash")
            return failing_sr_executor(stage=stage, route=route, envelope=envelope, attempt_id=attempt_id, output_schema=output_schema)

        with self.assertRaises(CodeSenseiError) as ctx_crash:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=crashed_run_id,
                operation_key="op-crash-cache",
                max_repairs=0,
                overlay=ov_file,
                stage_executor=crashing_sr_executor,
            )
        self.assertEqual(ctx_crash.exception.code, "stage_provider_failed")
        crash_follow_calls: list[dict] = []
        ov_file = self._write_overlay("Cache test prompt v4 (mutated!).", "SR prompt v1.")
        crash_follow = run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=str(uuid.uuid4()),
            operation_key="op-follow-from-crash",
            max_repairs=0,
            overlay=ov_file,
            base_run_id=crashed_run_id,
            stage_executor=self._make_executor(crash_follow_calls),
        )
        self.assertTrue(crash_follow["verified_pass"])
        self.assertEqual(crash_follow["reuse_summary"]["reused_stages"], ["ImplementationPlanner"])
        self.assertEqual([c["stage"] for c in crash_follow_calls], ["api-compatibility", "Coder", "SelfReviewer"])

        # RS-806841 / RS-981A4D: frozen run index stores repo & base_commit;
        # disagreeing base_record vs cache_record fails closed with staged_workflow_corrupt.
        idx_rec = self.store.setting(f"staged-workflow-live-run:{follow_res['run_id']}")
        self.assertEqual(idx_rec["repo"], "repo")
        self.assertEqual(idx_rec["base_commit"], base)
        bad_cache = self.store.setting(f"staged-live-stage-cache:{follow_res['run_id']}")
        bad_cache["repo"] = "other-repo"
        with self.store.transaction() as db:
            db.execute(
                "INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
                (f"staged-live-stage-cache:{follow_res['run_id']}", canonical_bytes(bad_cache).decode("utf-8")),
            )
        with self.assertRaises(CodeSenseiError) as ctx_disagree:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-disagree-cache",
                base_run_id=follow_res["run_id"],
                stage_executor=self._make_executor([]),
            )
        self.assertEqual(ctx_disagree.exception.code, "staged_workflow_corrupt")

        # RS-DB2611: tampered cached advisory output_digest fails closed with staged_workflow_corrupt.
        tampered_run_id = str(uuid.uuid4())
        tamper_ov = self._write_overlay("Stable prompt for tamper check.", "SR prompt v1.")
        run_staged_workflow(
            self.store,
            repository=repo,
            base_commit=base,
            config=_config(),
            task=_task(),
            run_id=tampered_run_id,
            operation_key="op-tamper-src",
            max_repairs=0,
            overlay=tamper_ov,
            stage_executor=self._make_executor([]),
        )
        t_cache = self.store.setting(f"staged-live-stage-cache:{tampered_run_id}")
        t_cache["stages"]["api-compatibility"]["output_digest"] = "0" * 64
        with self.store.transaction() as db:
            db.execute(
                "INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
                (f"staged-live-stage-cache:{tampered_run_id}", canonical_bytes(t_cache).decode("utf-8")),
            )
        with self.assertRaises(CodeSenseiError) as ctx_tamper:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-tamper-reuse",
                max_repairs=0,
                overlay=tamper_ov,
                base_run_id=tampered_run_id,
                stage_executor=self._make_executor([]),
            )
        self.assertEqual(ctx_tamper.exception.code, "staged_workflow_corrupt")

    def test_optional_vs_mandatory_advisory_failure(self) -> None:
        repo, base = _init_repo(self.root)
        # Mandatory advisory failure fails closed.
        mand_ov = self._write_overlay("Mandatory prompt.", "SR prompt.", optional_adv=False)
        with self.assertRaises(CodeSenseiError) as ctx:
            run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-mand-fail",
                overlay=mand_ov,
                stage_executor=self._make_executor([], fail_adv=True),
            )
        self.assertEqual(ctx.exception.code, "stage_provider_failed")

        # Only a built-in route refusal that proves no send may emit absent_optional.
        opt_ov = self._write_overlay("Optional prompt.", "SR prompt.", optional_adv=True)
        opt_calls: list[dict] = []
        fixture = self._make_executor(opt_calls)
        def offline_native(*, stage, model, envelope, **kwargs):
            if stage == "api-compatibility":
                raise CodeSenseiError("stage_route_unavailable", "Fixture preflight refuses the route.")
            return fixture(
                stage=stage, route={"model": model}, envelope=envelope,
                attempt_id="native-fixture", output_schema=kwargs.get("output_schema"),
            )
        with mock.patch("code_sensei.staged_runner._dispatch_claude_code", side_effect=offline_native), \
                mock.patch("code_sensei.staged_runner._dispatch_codex", side_effect=offline_native):
            res_opt = run_staged_workflow(
                self.store,
                repository=repo,
                base_commit=base,
                config=_config(),
                task=_task(),
                run_id=str(uuid.uuid4()),
                operation_key="op-opt-absent",
                overlay=opt_ov,
            )
        self.assertTrue(res_opt["verified_pass"])
        self.assertEqual(res_opt["advisory_outputs"][0]["status"], "absent_optional")
        coder_call = next(c for c in opt_calls if c["stage"] == "Coder")
        self.assertEqual(coder_call["envelope"]["payload"]["advice"][0]["status"], "absent_optional")

    def test_cli_explain_and_api_wiring(self) -> None:
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps(_config()), encoding="utf-8")
        ov_file = self._write_overlay("CLI prompt.", "CLI SR prompt.")

        rc, out = _run_cli("staged-workflow", "explain", "--repository", str(self.root), "--config", str(cfg_file), "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(out["data"]["recipe"], DEFAULT_RECIPE_ID)
        self.assertFalse(out["data"]["overlay_applied"])
        self.assertEqual(out["data"]["invariants"]["calls_performed"], 0)
        self.assertEqual(out["data"]["schema"], "sensei.code.effective-workflow/1.0")
        self.assertTrue(all("budget" not in s["route"] for s in out["data"]["stages"]))
        rc_v2, v2 = _run_cli("staged-workflow", "explain", "--repository", str(self.root),
                             "--config", str(cfg_file), "--workflow-version", "2", "--json")
        self.assertEqual(rc_v2, 0)
        self.assertEqual(v2["data"]["schema"], "sensei.code.effective-workflow/2.0")
        self.assertTrue(all("budget" in s["route"] for s in v2["data"]["stages"]))
        self.assertNotEqual(v2["data"]["effective_workflow_digest"], out["data"]["effective_workflow_digest"])

        rc_ov, out_ov = _run_cli(
            "staged-workflow", "explain",
            "--repository", str(self.root),
            "--config", str(cfg_file),
            "--overlay", str(ov_file),
            "--json",
        )
        self.assertEqual(rc_ov, 0)
        self.assertTrue(out_ov["data"]["overlay_applied"])
        self.assertEqual(
            [s["id"] for s in out_ov["data"]["stages"]],
            ["ImplementationPlanner", "api-compatibility", "Coder", "SelfReviewer"],
        )
        self.assertNotIn(str(self.root), json.dumps(out_ov))

        # Negative CLI control: invalid overlay returns exit 2.
        bad_ov = self.root / "bad.json"
        bad_ov.write_text(json.dumps({"recipe": DEFAULT_RECIPE_ID, "bogus": 1}), encoding="utf-8")
        rc_bad, out_bad = _run_cli(
            "staged-workflow", "explain",
            "--repository", str(self.root),
            "--config", str(cfg_file),
            "--overlay", str(bad_ov),
            "--json",
        )
        self.assertEqual(rc_bad, 2)
        self.assertEqual(out_bad["errors"][0]["code"], "persona_overlay_invalid")

        with RunService(self.root / "svc-state") as svc:
            svc_exp = svc.explain_staged_workflow(_config(), overlay=ov_file, repository=self.root)
            self.assertEqual(svc_exp["effective_workflow_digest"], out_ov["data"]["effective_workflow_digest"])
            self.assertEqual(svc.explain_staged_workflow(_config(), repository=self.root, workflow_version=2),
                             v2["data"])



def _advisory_recovery_inputs(root: Path) -> dict:
    base, run_id = json.loads((root / "run.json").read_text(encoding="utf-8"))
    return {
        "repository": root / "repo",
        "base_commit": base,
        "run_id": run_id,
        "operation_key": "advisory-pinned-operation",
        "config": _config(),
        "task": _task(sys.executable),
        "overlay": root / "overlay" / "overlay.json",
        "max_repairs": 0,
    }


def _counting_advisory_executor(root: Path, mode: str):
    case = PersonaWorkflowRunnerTests()
    builtins = case._make_executor([])
    def execute(**kwargs):
        stage = kwargs["stage"]
        if stage in {"ImplementationPlanner", "Coder"}:
            result = builtins(**kwargs)
        elif stage == "SelfReviewer":
            result = {"output": {"clean": True, "summary": "No findings.", "findings": []}}
        else:
            result = {"output": {
                "summary": "Original advisory result.", "notes": [], "risks": [],
                "constraints": [], "questions": [], "limitations": [],
            }}
        with (root / "accepted.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"stage": stage, "id": kwargs["attempt_id"], "result": result}) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        if stage == "api-compatibility" and mode == "accepted_response_lost":
            os._exit(31)
        if stage == "api-compatibility" and mode == "optional_unknown":
            raise CodeSenseiError("stage_provider_failed", "Fixture response lost.", effect_outcome="unknown")
        if stage == "api-compatibility" and mode == "default_error_after_acceptance":
            raise CodeSenseiError("stage_provider_failed", "Fixture response lost after acceptance.")
        return result
    return execute


def _run_advisory_crash(root: Path, boundary: str) -> None:
    def crash(event: str, _entry: dict) -> None:
        if event == f"{boundary}:api-compatibility":
            os._exit(31)
    with Store(root / "state") as store:
        run_staged_workflow(
            store, **_advisory_recovery_inputs(root),
            stage_executor=_counting_advisory_executor(root, boundary),
            _checkpoint_hook=crash,
        )


@unittest.skipUnless(os.name == "posix", "staged advisory dispatch uses the native POSIX owner guard")
class AdvisoryCheckpointProcessTests(unittest.TestCase):
    def _prepare(self, *, before="Coder", optional=False) -> Path:
        tmp = tempfile.TemporaryDirectory(prefix="cs-advisory-recovery-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        _, base = _init_repo(root)
        case = PersonaWorkflowRunnerTests()
        case.root = root
        overlay_path = case._write_overlay("Advisory fixture.", "Reviewer fixture.", optional_adv=optional)
        doc = json.loads(overlay_path.read_text(encoding="utf-8"))
        doc["add"][0].update(before=before, reads=["prepared.acceptance"], deliver_to=f"{before}.advice")
        overlay_path.write_text(json.dumps(doc), encoding="utf-8")
        (root / "run.json").write_text(json.dumps([base, str(uuid.uuid4())]), encoding="utf-8")
        return root

    def _process_crash(self, root: Path, boundary: str) -> None:
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [
            str(Path(__file__).resolve().parent), os.environ.get("PYTHONPATH"),
        ]))}
        proc = subprocess.run(
            [sys.executable, "-c",
             "import sys; from pathlib import Path; from test_persona_workflow import _run_advisory_crash;"
             " _run_advisory_crash(Path(sys.argv[1]), sys.argv[2])",
             str(root), boundary],
            env=env, cwd=root, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 31, proc.stdout + proc.stderr)

    def _accepted(self, root: Path) -> list[dict]:
        path = root / "accepted.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def _reconcile(self, root: Path, probe=None) -> dict:
        with Store(root / "state") as store:
            return reconcile_staged_workflow(
                store, **_advisory_recovery_inputs(root),
                stage_executor=_counting_advisory_executor(root, "resume"),
                original_status_probe=probe,
            )

    def _cli_reconcile(self, root: Path) -> tuple[int, dict]:
        inputs = _advisory_recovery_inputs(root)
        for name in ("config", "task"):
            (root / f"{name}.json").write_text(json.dumps(inputs[name]), encoding="utf-8")
        run = subprocess.run(
            [sys.executable, "-m", "code_sensei", "--state-dir", str(root / "state"),
             "staged-workflow", "reconcile", "--json",
             "--repository", str(inputs["repository"]), "--base-commit", inputs["base_commit"],
             "--run-id", inputs["run_id"], "--key", inputs["operation_key"],
             "--overlay", str(inputs["overlay"]), "--max-repairs", "0",
             "--config", str(root / "config.json"), "--task", str(root / "task.json")],
            cwd=root, capture_output=True, text=True, timeout=30,
        )
        self.assertTrue(run.stdout, run.stderr)
        return run.returncode, json.loads(run.stdout)["data"]

    def test_accepted_then_process_dies_uses_no_new_dispatch_in_all_placements(self) -> None:
        for before in ("ImplementationPlanner", "Coder", "SelfReviewer"):
            with self.subTest(before=before):
                root = self._prepare(before=before, optional=True)
                self._process_crash(root, "accepted_response_lost")
                original = self._accepted(root)
                self.assertEqual(sum(row["stage"] == "api-compatibility" for row in original), 1)
                if before == "Coder":
                    exit_code, result = self._cli_reconcile(root)
                    self.assertEqual(exit_code, 3)
                else:
                    result = self._reconcile(root)
                self.assertEqual(result["status"], "held")
                self.assertEqual(result["held_stage"], "advisory:api-compatibility:0")
                self.assertEqual(result["new_model_calls"], 0)
                self.assertEqual(self._reconcile(root)["new_model_calls"], 0)
                self.assertEqual(self._accepted(root), original)

    def test_intent_and_definitive_not_sent_keep_single_accepted_invocation(self) -> None:
        for boundary in ("before_launch", "after_launch_intent"):
            with self.subTest(boundary=boundary):
                root = self._prepare()
                self._process_crash(root, boundary)
                self.assertEqual([row["stage"] for row in self._accepted(root)], ["ImplementationPlanner"])
                if boundary == "after_launch_intent":
                    wrong = self._reconcile(root, lambda *_: {"status": "not_sent", "native_operation_id": "other"})
                    self.assertEqual(wrong["reason"], "probe_output_invalid")
                result = self._reconcile(root, lambda _, entry: {
                    "status": "not_sent", "native_operation_id": entry["native_operation_id"],
                })
                self.assertTrue(result["verified_pass"])
                self.assertEqual([row["stage"] for row in self._accepted(root)], [
                    "ImplementationPlanner", "api-compatibility", "Coder", "SelfReviewer",
                ])

    def test_completed_result_and_provider_readback_reuse_original(self) -> None:
        for boundary, before in (
            ("accepted_response_lost", "Coder"),
            ("after_result_before_receipt", "Coder"),
            ("after_result_before_receipt", "SelfReviewer"),
        ):
            with self.subTest(boundary=boundary, before=before):
                root = self._prepare(before=before)
                self._process_crash(root, boundary)
                original = next(row for row in self._accepted(root) if row["stage"] == "api-compatibility")
                probe = None
                if boundary == "accepted_response_lost":
                    invalid = self._reconcile(root, lambda _, entry: {
                        "status": "completed", "native_operation_id": entry["native_operation_id"],
                        "calls": 1, "output": {"summary": "Missing other required fields"},
                    })
                    self.assertEqual(invalid["reason"], "probe_output_invalid")
                    def probe(_key, _entry):
                        return {**original["result"], "status": "completed", "calls": 1,
                                "native_operation_id": original["id"]}
                result = self._reconcile(root, probe)
                self.assertTrue(result["verified_pass"], result.get("reason"))
                self.assertEqual(result["new_model_calls"], 2 if before == "Coder" else 1)
                self.assertEqual(result["advisory_outputs"][0]["summary"], original["result"]["output"]["summary"])
                with Store(root / "state") as store:
                    journal = store.setting(_ckpt_key(result["run_id"]))
                    self.assertEqual(journal["counters"]["model_calls"], 4)
                self.assertEqual(self._reconcile(root)["new_model_calls"], 0)
                order = ["api-compatibility", "Coder"] if before == "Coder" else ["Coder", "api-compatibility"]
                self.assertEqual([row["stage"] for row in self._accepted(root)], [
                    "ImplementationPlanner", *order, "SelfReviewer",
                ])

    def test_original_readback_result_is_durable_before_projection(self) -> None:
        root = self._prepare()
        self._process_crash(root, "accepted_response_lost")
        original = next(row for row in self._accepted(root) if row["stage"] == "api-compatibility")

        def probe(_stage, _entry):
            return {**original["result"], "status": "completed", "calls": 1,
                    "native_operation_id": original["id"]}

        with mock.patch("code_sensei.staged_runner.record_advisory_output", side_effect=RuntimeError("fixture projection loss")):
            with self.assertRaisesRegex(RuntimeError, "fixture projection loss"):
                self._reconcile(root, probe)
        key = _ckpt_key(_advisory_recovery_inputs(root)["run_id"])
        with Store(root / "state") as store:
            entry = store.setting(key)["stages"]["advisory:api-compatibility:0"]
            self.assertEqual(entry["acknowledgment_state"], "receipt_staged")
            self.assertEqual(json.loads(store.get_blob(entry["wire_blob_sha"])), original["result"]["output"])

        result = self._reconcile(root)
        self.assertTrue(result["verified_pass"])
        self.assertEqual(result["new_model_calls"], 2)
        with Store(root / "state") as store:
            entry = store.setting(key)["stages"]["advisory:api-compatibility:0"]
            self.assertEqual(entry["acknowledgment_state"], "acknowledged")
            self.assertEqual(json.loads(store.get_blob(entry["wire_blob_sha"])), original["result"]["output"])
            self.assertEqual(store.setting(key)["counters"]["model_calls"], 4)
        self.assertEqual(self._reconcile(root)["new_model_calls"], 0)
        self.assertEqual(len([row for row in self._accepted(root) if row["id"] == original["id"]]), 1)

    def test_generic_optional_error_after_acceptance_does_not_prove_no_send(self) -> None:
        root = self._prepare(optional=True)
        with Store(root / "state") as store:
            with self.assertRaises(CodeSenseiError) as failure:
                run_staged_workflow(
                    store, **_advisory_recovery_inputs(root),
                    stage_executor=_counting_advisory_executor(root, "default_error_after_acceptance"),
                )
            self.assertEqual(failure.exception.effect_outcome, "unknown")
        rc, held = self._cli_reconcile(root)
        self.assertEqual((rc, held["status"], held["next_safe_action"]), (3, "held", "hold"))
        self.assertEqual(held["new_model_calls"], 0)
        self.assertEqual([row["stage"] for row in self._accepted(root)], ["ImplementationPlanner", "api-compatibility"])

    def test_legacy_partial_overlay_is_not_retroactively_enrolled(self) -> None:
        root = self._prepare()
        self._process_crash(root, "accepted_response_lost")
        inputs = _advisory_recovery_inputs(root)
        with Store(root / "state") as store:
            key = _ckpt_key(inputs["run_id"])
            journal = store.setting(key)
            journal.pop("advisory_dispatch_journal")
            journal["stages"].pop("advisory:api-compatibility:0")
            store.set_setting(key, journal)
        original = self._accepted(root)
        held = self._reconcile(root)
        self.assertEqual(held["reason"], "legacy_advisory_dispatch_untracked")
        self.assertEqual(self._accepted(root), original)

    def test_multiple_specialists_and_repair_attempts_have_distinct_journal_entries(self) -> None:
        root = self._prepare(before="SelfReviewer")
        inputs = _advisory_recovery_inputs(root)
        overlay = inputs["overlay"]
        document = json.loads(overlay.read_text(encoding="utf-8"))
        document["add"].append({**document["add"][0], "id": "review-specialist"})
        overlay.write_text(json.dumps(document), encoding="utf-8")
        fixture = _counting_advisory_executor(root, "normal")
        def execute(**kwargs):
            result = fixture(**kwargs)
            if kwargs["stage"] == "SelfReviewer" and kwargs["attempt_id"].endswith(":0"):
                return {"output": {"clean": False, "summary": "One scoped finding.", "findings": [{
                    "finding_id": "F-1", "severity": "high", "path": "src/calc.py",
                    "line": 2, "message": "Check the return expression.", "step_id": "s1",
                    "blocking": True,
                }]}}
            return result
        with Store(root / "state") as store:
            result = run_staged_workflow(
                store, **{**inputs, "max_repairs": 1}, stage_executor=execute,
            )
            self.assertTrue(result["verified_pass"])
            self.assertEqual(result["repairs_performed"], 1)
            advisory_entries = {
                key: entry for key, entry in store.setting(_ckpt_key(result["run_id"]))["stages"].items()
                if key.startswith("advisory:")
            }
            self.assertEqual(set(advisory_entries), {
                f"advisory:{sid}:{attempt}" for sid in ("api-compatibility", "review-specialist") for attempt in (0, 1)
            })
            self.assertTrue(all(entry["acknowledgment_state"] == "acknowledged" for entry in advisory_entries.values()))
            self.assertEqual(len({entry["native_operation_id"] for entry in advisory_entries.values()}), 4)
            self.assertEqual(len([row for row in self._accepted(root) if ":advisory:" in row["id"]]), 4)

    def test_contradictory_advisory_receipt_holds_before_downstream_dispatch(self) -> None:
        root = self._prepare()
        self._process_crash(root, "after_result_before_receipt")
        key = _ckpt_key(_advisory_recovery_inputs(root)["run_id"])
        stage = "advisory:api-compatibility:0"
        with Store(root / "state") as store:
            original = store.setting(key)
        original_acceptances = self._accepted(root)
        for mutations in (
            {"execution_state": "running"},
            {"effect_certainty": "unknown"},
            {"next_safe_action": "resume"},
            {"dispatched": False, "effect_certainty": "not_sent"},
            {"calls": -1},
            {"advisory_status": "absent_optional"},
            {"acknowledgment_state": "acknowledged", "next_safe_action": "inspect"},
        ):
            with self.subTest(mutations=mutations):
                conflicting = copy.deepcopy(original)
                conflicting["stages"][stage].update(mutations)
                with Store(root / "state") as store:
                    store.set_setting(key, conflicting)
                held = self._reconcile(root)
                self.assertEqual(held["reason"], "advisory_checkpoint_mismatch")
                self.assertEqual(held["new_model_calls"], 0)
                self.assertEqual(self._accepted(root), original_acceptances)
        with Store(root / "state") as store:
            store.set_setting(key, original)
        self.assertTrue(self._reconcile(root)["verified_pass"])

    def test_external_inspect_only_settlement_cannot_admit_new_advisory(self) -> None:
        root = self._prepare()
        self._process_crash(root, "accepted_response_lost")
        with Store(root / "state") as store:
            key = _ckpt_key(_advisory_recovery_inputs(root)["run_id"])
            journal = store.setting(key)
            journal["stages"]["advisory:api-compatibility:0"].update(
                acknowledgment_state="not_sent", execution_state="cancelled", effect_certainty="not_sent",
                next_safe_action="inspect", dispatched=False,
            )
            store.set_setting(key, journal)
        held = self._reconcile(root)
        self.assertEqual(held["reason"], "advisory_checkpoint_mismatch")
        self.assertEqual(held["new_model_calls"], 0)
        self.assertEqual(len(self._accepted(root)), 2)

    def test_live_writer_excludes_competing_cli_and_optional_unknown_holds(self) -> None:
        root = self._prepare(optional=True)
        def hook(event, _entry):
            if event == "after_launch_intent:api-compatibility":
                code, held = self._cli_reconcile(root)
                self.assertEqual((code, held["reason"]), (3, "concurrent_writer_active"))
        with Store(root / "state") as store:
            with self.assertRaises(CodeSenseiError) as failure:
                run_staged_workflow(
                    store, **_advisory_recovery_inputs(root),
                    stage_executor=_counting_advisory_executor(root, "optional_unknown"),
                    _checkpoint_hook=hook,
                )
            self.assertEqual(failure.exception.effect_outcome, "unknown")
        self.assertEqual(self._reconcile(root)["status"], "held")
        self.assertEqual([row["stage"] for row in self._accepted(root)], ["ImplementationPlanner", "api-compatibility"])

if __name__ == "__main__":
    unittest.main()
