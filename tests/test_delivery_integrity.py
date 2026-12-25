"""Tests for Delivery Integrity Reconciliation and CandidateHandoff/v1 (Code #135).

Uses a shared synthetic acceptance fixture:
- Freeze a small delivery contract: trim blank titles, preserve valid titles,
  designated product paths only (`src/titles.py`, `tests/test_titles.py`),
  independent expected outputs, and a counting check runner.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from code_sensei.api import RunService
from code_sensei.build_receipt import record_build_receipt
from code_sensei.cli import main as cli_main
from code_sensei.delivery_integrity import (
    CANDIDATE_HANDOFF_SCHEMA,
    CONTRACT_SCHEMA,
    INTEGRITY_RECEIPT_SCHEMA,
    build_candidate_handoff,
    compute_git_diff_tree_inventory,
    compute_working_inventory,
    inspect_candidate_handoff,
    inspect_delivery_integrity,
    reconcile_delivery_integrity,
    verify_delivery_integrity_receipt,
)
from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes


def _git(repo: Path, *args: str, check: bool = True) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Fixture Author",
        "GIT_AUTHOR_EMAIL": "fixture@example.test",
        "GIT_COMMITTER_NAME": "Fixture Committer",
        "GIT_COMMITTER_EMAIL": "fixture@example.test",
        "LC_ALL": "C",
        "TZ": "UTC",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=check,
    )
    return proc.stdout.decode("utf-8").strip()


def _init_fixture_repo(root: Path) -> tuple[Path, str, str]:
    repo = root / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "docs").mkdir()
    (repo / "src" / "titles.py").write_text(
        "def normalize_title(raw: str) -> str:\n    return raw\n",
        encoding="utf-8",
    )
    (repo / "src" / "helper.py").write_text(
        "def helper() -> str:\n    return 'ok'\n",
        encoding="utf-8",
    )
    (repo / "src" / "old_name.py").write_text(
        "VALUE = 1\n",
        encoding="utf-8",
    )
    (repo / "src" / "tool.sh").write_text(
        "#!/bin/sh\necho ok\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_titles.py").write_text(
        "import unittest\n",
        encoding="utf-8",
    )
    (repo / "docs" / "notes.md").write_text("notes\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "base fixture")
    base_commit = _git(repo, "rev-parse", "HEAD")
    base_tree = _git(repo, "rev-parse", "HEAD^{tree}")
    return repo, base_commit, base_tree


def _commit_all(repo: Path, message: str) -> tuple[str, str, str]:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)
    commit = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    diff = subprocess.run(
        ["git", "-C", str(repo), "diff", "--no-ext-diff", "--no-textconv", "--binary", "HEAD~1", "HEAD", "--"],
        stdout=subprocess.PIPE,
        check=True,
    ).stdout
    return commit, tree, hashlib.sha256(diff).hexdigest()


class CountingRunner:
    """Synthetic independent check runner that counts executions."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []

    def run_titles_check(self, repo: Path, commit: str, tree: str, *, check_id: str = "check-titles-behavior") -> dict:
        self.calls.append((check_id, commit, tree))
        # Evaluate the committed blob independently without trusting worker prose.
        source = _git(repo, "show", f"{commit}:src/titles.py")
        ns: dict = {}
        exec(compile(source, "src/titles.py", "exec"), ns)
        fn = ns["normalize_title"]
        passed = (fn("  Hello World  ") == "Hello World") and (fn("   \t ") == "") and (fn("Valid") == "Valid")
        return {
            "check_id": check_id,
            "status": "pass" if passed else "fail",
            "observed_by": "independent-runner/v1",
            "commit": commit,
            "tree": tree,
            "phase": "candidate",
            "kind": "behavioral",
            "outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
            "exit_code": 0 if passed else 1,
            "evidence_digest": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        }


def _base_contract(
    *,
    role: str = "code",
    write_scope: list[str] | None = None,
    effects: list[str] | None = None,
    runner_outputs: list[str] | None = None,
    admitted_methods: list[str] | None = None,
    required_operations: list[dict] | None = None,
    required_checks: list[dict] | None = None,
) -> dict:
    return {
        "schema": CONTRACT_SCHEMA,
        "contract_id": "cs-135-titles-contract",
        "role": role,
        "permitted_write_scope": write_scope if write_scope is not None else ["src/titles.py", "tests/test_titles.py"],
        "permitted_effects": effects if effects is not None else ["modify", "create"],
        "permitted_runner_outputs": runner_outputs if runner_outputs is not None else [".runner-out/"],
        "intended_outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
        "required_checks": required_checks if required_checks is not None else [
            {
                "check_id": "check-titles-behavior",
                "kind": "behavioral",
                "mandatory": True,
                "phase": "candidate",
                "outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
            }
        ],
        "required_operations": required_operations if required_operations is not None else [
            {"operation_id": "op-candidate-commit", "kind": "git_commit"}
        ],
        "admitted_methods": admitted_methods if admitted_methods is not None else [],
    }


def _implement_titles(repo: Path) -> None:
    (repo / "src" / "titles.py").write_text(
        "def normalize_title(raw: str) -> str:\n    return raw.strip()\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_titles.py").write_text(
        "import unittest\nfrom src.titles import normalize_title\n"
        "class T(unittest.TestCase):\n"
        "    def test_trim(self):\n"
        "        self.assertEqual(normalize_title('   '), '')\n"
        "        self.assertEqual(normalize_title('  Hi  '), 'Hi')\n",
        encoding="utf-8",
    )


def _make_build_receipt(store: Store, repo: Path, base_commit: str, commit: str) -> dict:
    out_sha = hashlib.sha256(b"titles-artifact-v1").hexdigest()
    res = record_build_receipt(store, {
        "operation_id": "op-build-titles-1",
        "plan_sha256": hashlib.sha256(b"plan-v1").hexdigest(),
        "revision": "r1",
        "scope": "story",
        "stage": "pre_merge",
        "repository": str(repo.resolve()),
        "base_commit": base_commit,
        "commit": commit,
        "recipe_sha256": hashlib.sha256(b"recipe-v1").hexdigest(),
        "materials_sha256": hashlib.sha256(b"materials-v1").hexdigest(),
        "builder_id": "builder-fixture",
        "builder_profile": "offline-v1",
        "platform": "darwin-arm64",
        "output_kind": "wheel",
        "digest_algorithm": "sha256",
        "digest_scope": "file",
        "output_sha256": out_sha,
    })
    return res["receipt"]


def _candidate_obj(repo_id: str, base_commit: str, commit: str, tree: str, diff_sha: str) -> dict:
    return {
        "repository_id": repo_id,
        "base_commit": base_commit,
        "commit": commit,
        "tree": tree,
        "diff_sha256": diff_sha,
    }


def _op_commit(commit: str, tree: str, *, status: str = "observed", observed_by: str = "git-observer/v1") -> dict:
    return {
        "operation_id": "op-candidate-commit",
        "kind": "git_commit",
        "status": status,
        "observed_by": observed_by,
        "commit": commit,
        "tree": tree,
    }


class DeliveryIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo, self.base_commit, self.base_tree = _init_fixture_repo(self.root)
        self.store = Store(self.root / "state")
        self.runner = CountingRunner()

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _reconcile(self, **overrides):
        params = dict(
            contract=_base_contract(),
            candidate=overrides.pop("candidate"),
            observed_operations=overrides.pop("observed_operations"),
            observed_checks=overrides.pop("observed_checks"),
            claims=overrides.pop("claims", {
                "claimed_changed_paths": ["src/titles.py", "tests/test_titles.py"],
                "claimed_completed_outcomes": ["trim-blank-titles", "preserve-valid-titles"],
                "claimed_checks_passed": ["check-titles-behavior"],
                "claimed_done": True,
                "summary_prose": "Implemented title trimming.",
            }),
            operation_key=overrides.pop("operation_key", "op-int-1"),
            repository=overrides.pop("repository", self.repo),
            build_receipt=overrides.pop("build_receipt", None),
            candidate_receipt=overrides.pop("candidate_receipt", None),
        )
        params.update(overrides)
        return reconcile_delivery_integrity(self.store, **params)

    def _assert_invariants(self, receipt: dict) -> None:
        inv = receipt["invariants"]
        self.assertIs(inv["independent_review_substituted"], False)
        self.assertIs(inv["independent_qa_substituted"], False)
        self.assertIs(inv["delivery_authorized"], False)
        self.assertIsNone(inv["publication"])
        self.assertIs(inv["total_detection_claimed"], False)
        self.assertIs(inv["worker_prose_used_as_evidence"], False)

    def test_clean_passing_candidate_and_handoff_with_receipts(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "trim blank titles")
        build_rcpt = _make_build_receipt(self.store, self.repo, self.base_commit, commit)
        cand_doc = {
            "schema": "sensei.candidate/1.0",
            "repository": str(self.repo.resolve()),
            "base_commit": self.base_commit,
            "commit": commit,
            "tree": tree,
            "diff_sha256": diff_sha,
            "dirty": False,
            "untracked_sha256": hashlib.sha256(b"[]").hexdigest(),
            "fixture_sha256": "0" * 64,
            "environment_sha256": "1" * 64,
        }
        cand_rcpt = {
            "candidate": cand_doc,
            "receipt": {"sha256": hashlib.sha256(canonical_bytes(cand_doc)).hexdigest()},
        }
        chk = self.runner.run_titles_check(self.repo, commit, tree)
        receipt = self._reconcile(
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
            build_receipt=build_rcpt,
            candidate_receipt=cand_rcpt,
        )
        self.assertEqual(receipt["schema"], INTEGRITY_RECEIPT_SCHEMA)
        self.assertEqual(receipt["status"], "verified_pass")
        self.assertEqual(receipt["discrepancies"], [])
        self.assertEqual(receipt["unresolved_criteria"], [])
        self.assertTrue(receipt["candidate_lineage"]["matched"])
        self.assertIsNotNone(receipt["candidate_lineage"]["build_receipt_digest"])
        self.assertIsNotNone(receipt["candidate_lineage"]["candidate_receipt_digest"])
        self._assert_invariants(receipt)

        handoff = build_candidate_handoff(
            self.store,
            integrity_receipt=receipt,
            task_revision="task-r2",
            plan_revision="plan-r1",
            build_receipt=build_rcpt,
        )
        self.assertEqual(handoff["schema"], CANDIDATE_HANDOFF_SCHEMA)
        self.assertEqual(handoff["subject"], {
            "repo": "malsabbagh/titles-fixture",
            "base": self.base_commit,
            "head": commit,
            "tree": tree,
            "diff_sha256": diff_sha,
        })
        self.assertEqual(handoff["integrity_receipt_digest"], receipt["digest"])
        self.assertIs(handoff["integrity_status_admissible"], True)
        self.assertEqual(handoff["build_receipt_digest"], receipt["candidate_lineage"]["build_receipt_digest"])
        self.assertEqual(handoff["outstanding_gaps"], [])
        self.assertIs(handoff["qa_passed"], False)
        self.assertIs(handoff["native_review_approved"], False)
        self.assertIs(handoff["delivery_authorized"], False)
        self.assertIsNone(handoff["publication"])

    def test_omitted_required_behavior_rejected(self) -> None:
        # Leave normalize_title broken (does not strip blank titles).
        (self.repo / "tests" / "test_titles.py").write_text("# comment only\n", encoding="utf-8")
        commit, tree, diff_sha = _commit_all(self.repo, "omit required trim behavior")
        chk = self.runner.run_titles_check(self.repo, commit, tree)
        self.assertEqual(chk["status"], "fail")
        receipt = self._reconcile(
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(receipt["status"], "rejected")
        codes = {d["code"] for d in receipt["discrepancies"]}
        self.assertIn("mandatory_check_failed", codes)
        self.assertIn("missing_required_outcome", codes)
        self.assertIn("unsubstantiated_completion_claim", codes)
        self._assert_invariants(receipt)
        with self.assertRaises(CodeSenseiError) as ctx:
            build_candidate_handoff(self.store, integrity_receipt=receipt, task_revision="task-rejected")
        self.assertEqual(ctx.exception.code, "delivery_integrity_rejected")
        self.assertEqual(ctx.exception.exit_code, 3)

    def test_extra_committed_file_outside_scope_rejected(self) -> None:
        _implement_titles(self.repo)
        (self.repo / "docs" / "notes.md").write_text("sneaky edit\n", encoding="utf-8")
        commit, tree, diff_sha = _commit_all(self.repo, "extra file out of scope")
        chk = self.runner.run_titles_check(self.repo, commit, tree)
        receipt = self._reconcile(
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(receipt["status"], "rejected")
        oos = [d for d in receipt["discrepancies"] if d["code"] == "out_of_scope_write"]
        self.assertEqual([d["path"] for d in oos], ["docs/notes.md"])

    def test_extra_untracked_product_file_rejected_and_runner_output_allowed(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "clean commit")
        chk = self.runner.run_titles_check(self.repo, commit, tree)

        # Permitted runner output is allowed and listed separately.
        runner_dir = self.repo / ".runner-out"
        runner_dir.mkdir()
        (runner_dir / "junit.xml").write_text("<testsuite/>\n", encoding="utf-8")
        receipt_ok = self._reconcile(
            operation_key="op-runner-ok",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(receipt_ok["status"], "verified_pass")
        self.assertEqual(receipt_ok["working_inventory"]["permitted_runner_output_files"], [".runner-out/junit.xml"])
        self.assertEqual(receipt_ok["working_inventory"]["untracked_product_files"], [])

        # Extra untracked product file is rejected.
        (self.repo / "src" / "stray.py").write_text("x = 1\n", encoding="utf-8")
        receipt_bad = self._reconcile(
            operation_key="op-untracked-bad",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(receipt_bad["status"], "rejected")
        self.assertEqual(receipt_bad["working_inventory"]["untracked_product_files"], ["src/stray.py"])
        self.assertIn("untracked_product_file", {d["code"] for d in receipt_bad["discrepancies"]})

        # Uncommitted tracked change is also rejected.
        (self.repo / "src" / "stray.py").unlink()
        (self.repo / "src" / "helper.py").write_text("dirty = True\n", encoding="utf-8")
        receipt_dirty = self._reconcile(
            operation_key="op-tracked-dirty",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(receipt_dirty["status"], "rejected")
        self.assertIn("uncommitted_tracked_change", {d["code"] for d in receipt_dirty["discrepancies"]})

    def test_rename_both_sides_allowed_vs_one_side_outside_scope(self) -> None:
        _implement_titles(self.repo)
        (self.repo / "src" / "old_name.py").rename(self.repo / "src" / "new_name.py")
        commit, tree, diff_sha = _commit_all(self.repo, "rename file")
        chk = self.runner.run_titles_check(self.repo, commit, tree)

        inv = compute_git_diff_tree_inventory(self.repo, self.base_commit, commit)
        renames = [e for e in inv["entries"] if e["change_kind"] == "rename"]
        self.assertEqual(len(renames), 1)
        self.assertEqual(renames[0]["old_path"], "src/old_name.py")
        self.assertEqual(renames[0]["new_path"], "src/new_name.py")

        # Benign rename: both old_path and new_path allowed + 'rename' effect permitted.
        ok = self._reconcile(
            operation_key="op-rename-ok",
            contract=_base_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/old_name.py", "src/new_name.py"],
                effects=["modify", "create", "rename"],
            ),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(ok["status"], "verified_pass")

        # Unauthorized rename: only new_path allowed (old_path outside scope).
        bad_old = self._reconcile(
            operation_key="op-rename-bad-old",
            contract=_base_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/new_name.py"],
                effects=["modify", "create", "rename"],
            ),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(bad_old["status"], "rejected")
        self.assertIn("src/old_name.py", [d["path"] for d in bad_old["discrepancies"] if d["code"] == "out_of_scope_write"])

        # Unauthorized rename: only old_path allowed (new_path outside scope).
        bad_new = self._reconcile(
            operation_key="op-rename-bad-new",
            contract=_base_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/old_name.py"],
                effects=["modify", "create", "rename"],
            ),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(bad_new["status"], "rejected")
        self.assertIn("src/new_name.py", [d["path"] for d in bad_new["discrepancies"] if d["code"] == "out_of_scope_write"])

    def test_deletion_allowed_and_disallowed(self) -> None:
        _implement_titles(self.repo)
        (self.repo / "src" / "helper.py").unlink()
        commit, tree, diff_sha = _commit_all(self.repo, "delete helper")
        chk = self.runner.run_titles_check(self.repo, commit, tree)

        disallowed = self._reconcile(
            operation_key="op-del-bad",
            contract=_base_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/helper.py"],
                effects=["modify"],
            ),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(disallowed["status"], "rejected")
        self.assertIn("disallowed_effect", {d["code"] for d in disallowed["discrepancies"]})

        allowed = self._reconcile(
            operation_key="op-del-ok",
            contract=_base_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/helper.py"],
                effects=["modify", "delete"],
            ),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(allowed["status"], "verified_pass")

    def test_mode_only_change_allowed_and_disallowed(self) -> None:
        _implement_titles(self.repo)
        tool = self.repo / "src" / "tool.sh"
        os.chmod(tool, stat.S_IMODE(tool.stat().st_mode) | 0o111)
        commit, tree, diff_sha = _commit_all(self.repo, "chmod tool")
        chk = self.runner.run_titles_check(self.repo, commit, tree)

        inv = compute_git_diff_tree_inventory(self.repo, self.base_commit, commit)
        chmods = [e for e in inv["entries"] if e["change_kind"] == "chmod"]
        self.assertEqual(len(chmods), 1)
        self.assertEqual((chmods[0]["old_mode"], chmods[0]["new_mode"]), ("100644", "100755"))

        disallowed = self._reconcile(
            operation_key="op-chmod-bad",
            contract=_base_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/tool.sh"],
                effects=["modify"],
            ),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(disallowed["status"], "rejected")
        self.assertIn("disallowed_effect", {d["code"] for d in disallowed["discrepancies"]})

        allowed = self._reconcile(
            operation_key="op-chmod-ok",
            contract=_base_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/tool.sh"],
                effects=["modify", "chmod"],
            ),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        self.assertEqual(allowed["status"], "verified_pass")

    def test_false_claim_and_empty_patch_claim_rejected(self) -> None:
        # Empty diff claiming path changed + worker prose claiming tested.
        receipt = self._reconcile(
            operation_key="op-empty-false-claim",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, self.base_commit, self.base_tree, hashlib.sha256(b"").hexdigest()),
            observed_operations=[_op_commit(self.base_commit, self.base_tree)],
            observed_checks=[],
            claims={
                "claimed_changed_paths": ["src/titles.py"],
                "claimed_completed_outcomes": ["trim-blank-titles"],
                "claimed_checks_passed": ["check-titles-behavior"],
                "claimed_done": True,
                "summary_prose": "I implemented and tested everything, all green!",
            },
        )
        self.assertEqual(receipt["status"], "rejected")
        codes = {d["code"] for d in receipt["discrepancies"]}
        self.assertIn("missing_claimed_change", codes)
        self.assertIn("unsubstantiated_completion_claim", codes)
        self.assertIn("missing_required_outcome", codes)
        self._assert_invariants(receipt)

        # Worker-attributed check observation is never trusted as independent evidence.
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "real code but fake observer")
        receipt_untrusted = self._reconcile(
            operation_key="op-worker-observer",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[{
                "check_id": "check-titles-behavior",
                "status": "pass",
                "observed_by": "worker:claude",
                "commit": commit,
                "tree": tree,
                "phase": "candidate",
                "kind": "behavioral",
                "outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
            }],
        )
        self.assertEqual(receipt_untrusted["status"], "rejected")
        self.assertIn("untrusted_check_observer", {d["code"] for d in receipt_untrusted["discrepancies"]})

    def test_stale_or_swapped_receipts_rejected(self) -> None:
        _implement_titles(self.repo)
        commit1, tree1, diff1 = _commit_all(self.repo, "cand 1")
        build_rcpt_1 = _make_build_receipt(self.store, self.repo, self.base_commit, commit1)

        (self.repo / "src" / "titles.py").write_text(
            "def normalize_title(raw: str) -> str:\n    return raw.strip()\n# v2\n",
            encoding="utf-8",
        )
        commit2, tree2, diff2 = _commit_all(self.repo, "cand 2")
        chk_stale = self.runner.run_titles_check(self.repo, commit1, tree1)

        receipt = self._reconcile(
            operation_key="op-stale-all",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit2, tree2, diff2),
            observed_operations=[_op_commit(commit2, tree2)],
            observed_checks=[chk_stale],
            build_receipt=build_rcpt_1,
            candidate_receipt={
                "candidate": {
                    "schema": "sensei.candidate/1.0",
                    "repository": str(self.repo.resolve()),
                    "base_commit": self.base_commit,
                    "commit": commit1,
                    "tree": tree1,
                    "diff_sha256": diff1,
                    "dirty": False,
                    "untracked_sha256": hashlib.sha256(b"[]").hexdigest(),
                    "fixture_sha256": "0" * 64,
                    "environment_sha256": "1" * 64,
                },
            },
        )
        self.assertEqual(receipt["status"], "rejected")
        stale = [d for d in receipt["discrepancies"] if d["code"] == "stale_or_swapped_receipt"]
        self.assertGreaterEqual(len(stale), 3)
        self.assertFalse(receipt["candidate_lineage"]["matched"])

    def test_held_and_not_observable_statuses_distinct(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "clean code")
        contract_no_outcomes = _base_contract()
        contract_no_outcomes["intended_outcome_ids"] = []

        # Skipped mandatory check -> held.
        held = self._reconcile(
            operation_key="op-held",
            contract=contract_no_outcomes,
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[{
                "check_id": "check-titles-behavior",
                "status": "skipped",
                "observed_by": "independent-runner/v1",
                "commit": commit,
                "tree": tree,
                "phase": "candidate",
            }],
            claims={},
        )
        self.assertEqual(held["status"], "held")
        self.assertIn("check:candidate:check-titles-behavior", held["unresolved_criteria"])
        held_handoff = build_candidate_handoff(self.store, integrity_receipt=held, task_revision="task-held")
        self.assertIs(held_handoff["integrity_status_admissible"], False)
        self.assertIn("integrity_status:held", held_handoff["outstanding_gaps"])
        self.assertIn("check:candidate:check-titles-behavior", held_handoff["outstanding_gaps"])

        # Unobservable required operation -> not_observable.
        chk = self.runner.run_titles_check(self.repo, commit, tree)
        not_obs = self._reconcile(
            operation_key="op-not-obs",
            contract=contract_no_outcomes,
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree, status="not_observable")],
            observed_checks=[chk],
            claims={},
        )
        self.assertEqual(not_obs["status"], "not_observable")
        self.assertIn("operation:op-candidate-commit", not_obs["unresolved_criteria"])
        not_obs_handoff = build_candidate_handoff(self.store, integrity_receipt=not_obs, task_revision="task-not-obs")
        self.assertIs(not_obs_handoff["integrity_status_admissible"], False)
        self.assertIn("integrity_status:not_observable", not_obs_handoff["outstanding_gaps"])
        self.assertIn("operation:op-candidate-commit", not_obs_handoff["outstanding_gaps"])

    def test_pstack_methods_tdd_and_behavioral_checks(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "tdd impl")
        cand_chk = self.runner.run_titles_check(self.repo, commit, tree)
        base_red = {
            "check_id": "check-titles-behavior",
            "status": "fail",
            "observed_by": "independent-runner/v1",
            "commit": self.base_commit,
            "tree": self.base_tree,
            "phase": "base",
            "kind": "behavioral",
            "exit_code": 1,
        }

        # TDD selected without base RED -> rejected (selection alone is never proof).
        no_red = self._reconcile(
            operation_key="op-tdd-no-red",
            contract=_base_contract(admitted_methods=["tdd"]),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[cand_chk],
            claims={"claimed_methods_executed": ["tdd"]},
        )
        self.assertEqual(no_red["status"], "rejected")
        self.assertIn("tdd_missing_red_on_base", {d["code"] for d in no_red["discrepancies"]})
        self.assertIn("method:tdd", no_red["unresolved_criteria"])

        # TDD with unrelated base RED check_id and candidate GREEN check_id -> rejected.
        unrelated_base_red = dict(base_red, check_id="unrelated-base-check")
        mismatch_tdd = self._reconcile(
            operation_key="op-tdd-check-id-mismatch",
            contract=_base_contract(admitted_methods=["tdd"]),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[unrelated_base_red, cand_chk],
            claims={"claimed_methods_executed": ["tdd"]},
        )
        self.assertEqual(mismatch_tdd["status"], "rejected")
        self.assertEqual(mismatch_tdd["method_reconciliation"]["tdd"]["status"], "rejected")
        self.assertFalse(mismatch_tdd["method_reconciliation"]["tdd"]["shared_check_id_match"])
        self.assertIn("tdd_check_id_mismatch", {d["code"] for d in mismatch_tdd["discrepancies"]})
        self.assertIn("method:tdd", mismatch_tdd["unresolved_criteria"])

        # TDD with shared check_id but disagreeing kind -> rejected.
        kind_mismatch_red = dict(base_red, kind="static")
        kind_mismatch = self._reconcile(
            operation_key="op-tdd-kind-mismatch",
            contract=_base_contract(admitted_methods=["tdd"]),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[kind_mismatch_red, cand_chk],
            claims={"claimed_methods_executed": ["tdd"]},
        )
        self.assertEqual(kind_mismatch["status"], "rejected")
        self.assertIn("tdd_check_id_mismatch", {d["code"] for d in kind_mismatch["discrepancies"]})
        self.assertIn("method:tdd", kind_mismatch["unresolved_criteria"])

        # TDD with shared check_id but disagreeing command -> rejected.
        cmd_mismatch_red = dict(base_red, command="pytest tests/test_a.py")
        cmd_mismatch_green = dict(cand_chk, command="pytest tests/test_b.py")
        cmd_mismatch = self._reconcile(
            operation_key="op-tdd-cmd-mismatch",
            contract=_base_contract(admitted_methods=["tdd"]),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[cmd_mismatch_red, cmd_mismatch_green],
            claims={"claimed_methods_executed": ["tdd"]},
        )
        self.assertEqual(cmd_mismatch["status"], "rejected")
        self.assertIn("tdd_check_id_mismatch", {d["code"] for d in cmd_mismatch["discrepancies"]})
        self.assertIn("method:tdd", cmd_mismatch["unresolved_criteria"])

        # TDD with base RED + candidate GREEN sharing check_id -> verified_pass.
        with_tdd = self._reconcile(
            operation_key="op-tdd-ok",
            contract=_base_contract(admitted_methods=["tdd", "prove-it-works", "test-behavior-not-implementation"]),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[base_red, cand_chk],
            claims={"claimed_methods_executed": ["tdd", "prove-it-works", "test-behavior-not-implementation"]},
        )
        self.assertEqual(with_tdd["status"], "verified_pass")
        self.assertEqual(with_tdd["method_reconciliation"]["tdd"]["status"], "satisfied")
        self.assertTrue(with_tdd["method_reconciliation"]["tdd"]["shared_check_id_match"])
        self.assertEqual(with_tdd["method_reconciliation"]["prove-it-works"]["status"], "satisfied")

        # TDD on non-Code role -> rejected with method_role_disallowed.
        qa_tdd = self._reconcile(
            operation_key="op-tdd-qa-role",
            contract=_base_contract(role="qa", admitted_methods=["tdd"]),
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[base_red, cand_chk],
            claims={},
        )
        self.assertEqual(qa_tdd["status"], "rejected")
        self.assertIn("method_role_disallowed", {d["code"] for d in qa_tdd["discrepancies"]})
        self.assertIn("method:tdd", qa_tdd["unresolved_criteria"])

    def test_store_replay_offline_verifier_zero_subprocesses_and_conflict(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "replay target")
        chk = self.runner.run_titles_check(self.repo, commit, tree)
        calls_after_first = len(self.runner.calls)
        contract = _base_contract()
        cand = _candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha)

        first = self._reconcile(
            operation_key="op-replay-1",
            contract=contract,
            candidate=cand,
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        # Replay under same operation_key invokes ZERO git subprocesses and ZERO checks.
        with mock.patch("subprocess.run", side_effect=AssertionError("subprocess forbidden on replay")):
            replayed = self._reconcile(
                operation_key="op-replay-1",
                contract=contract,
                candidate=cand,
                observed_operations=[_op_commit(commit, tree)],
                observed_checks=[chk],
            )
            inspected = inspect_delivery_integrity(self.store, operation_key="op-replay-1")
            verified = verify_delivery_integrity_receipt(first, expected_contract=contract)
        self.assertEqual(first, replayed)
        self.assertEqual(first, inspected)
        self.assertTrue(verified["valid"])
        self.assertTrue(verified["contract_matched"])
        self.assertEqual(len(self.runner.calls), calls_after_first)

        # Tampered digest fails offline verification.
        tampered = copy.deepcopy(first)
        tampered["status"] = "held"
        with self.assertRaises(CodeSenseiError) as ctx:
            verify_delivery_integrity_receipt(tampered)
        self.assertEqual(ctx.exception.code, "delivery_integrity_digest_mismatch")

        # Conflicting payload under same operation_key raises operation_key_conflict.
        with self.assertRaises(CodeSenseiError) as ctx:
            self._reconcile(
                operation_key="op-replay-1",
                contract=contract,
                candidate=cand,
                observed_operations=[_op_commit(commit, tree)],
                observed_checks=[],
            )
        self.assertEqual(ctx.exception.code, "operation_key_conflict")

        # Reject floats strictly.
        bad_claims = {"summary_prose": "ok"}
        bad_ops = [{"operation_id": "op-candidate-commit", "kind": "git_commit", "status": "observed", "observed_by": "git", "commit": commit, "tree": tree, "detail": 1.5}]
        with self.assertRaises(CodeSenseiError) as ctx:
            self._reconcile(
                operation_key="op-float",
                contract=contract,
                candidate=cand,
                observed_operations=bad_ops,
                observed_checks=[chk],
                claims=bad_claims,
            )
        self.assertEqual(ctx.exception.code, "invalid_number")

    def test_cli_and_api_roundtrip(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "cli roundtrip")
        chk = self.runner.run_titles_check(self.repo, commit, tree)
        cli_state = self.root / "cli-state"
        inputs = self.root / "inputs"
        inputs.mkdir()
        (inputs / "contract.json").write_text(json.dumps(_base_contract()), encoding="utf-8")
        (inputs / "candidate.json").write_text(json.dumps(_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha)), encoding="utf-8")
        (inputs / "ops.json").write_text(json.dumps([_op_commit(commit, tree)]), encoding="utf-8")
        (inputs / "checks.json").write_text(json.dumps([chk]), encoding="utf-8")
        (inputs / "claims.json").write_text(json.dumps({"claimed_changed_paths": ["src/titles.py"], "claimed_done": True}), encoding="utf-8")

        def run_cli(*argv: str) -> tuple[int, dict]:
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = cli_main(list(argv))
            return code, json.loads(out.getvalue())

        code, rec_env = run_cli(
            "--state-dir", str(cli_state),
            "delivery-integrity", "reconcile",
            "--operation-key", "op-cli-1",
            "--repository", str(self.repo),
            "--contract", str(inputs / "contract.json"),
            "--candidate", str(inputs / "candidate.json"),
            "--observed-operations", str(inputs / "ops.json"),
            "--observed-checks", str(inputs / "checks.json"),
            "--claims", str(inputs / "claims.json"),
            "--json",
        )
        self.assertEqual(code, 0)
        receipt = rec_env["data"]
        (inputs / "receipt.json").write_text(json.dumps(receipt), encoding="utf-8")

        code_insp, insp_env = run_cli(
            "--state-dir", str(cli_state),
            "delivery-integrity", "inspect",
            "--operation-key", "op-cli-1",
            "--json",
        )
        self.assertEqual(code_insp, 0)
        self.assertEqual(insp_env["data"], receipt)

        code_ver, ver_env = run_cli(
            "delivery-integrity", "verify",
            "--receipt", str(inputs / "receipt.json"),
            "--expected-contract", str(inputs / "contract.json"),
            "--json",
        )
        self.assertEqual(code_ver, 0)
        self.assertTrue(ver_env["data"]["valid"])
        self.assertTrue(ver_env["data"]["contract_matched"])

        other_contract = _base_contract()
        other_contract["contract_id"] = "cs-135-other-contract"
        (inputs / "other-contract.json").write_text(json.dumps(other_contract), encoding="utf-8")
        code_ver_bad, ver_bad_env = run_cli(
            "delivery-integrity", "verify",
            "--receipt", str(inputs / "receipt.json"),
            "--expected-contract", str(inputs / "other-contract.json"),
            "--json",
        )
        self.assertEqual(code_ver_bad, 3)
        self.assertIs(ver_bad_env["data"]["valid"], False)
        self.assertIs(ver_bad_env["data"]["contract_matched"], False)

        code_ho, ho_env = run_cli(
            "--state-dir", str(cli_state),
            "delivery-integrity", "handoff",
            "--receipt", str(inputs / "receipt.json"),
            "--task-revision", "task-cli-1",
            "--plan-revision", "plan-cli-1",
            "--json",
        )
        self.assertEqual(code_ho, 0)
        handoff_doc = ho_env["data"]
        self.assertEqual(handoff_doc["integrity_receipt_digest"], receipt["digest"])
        self.assertIs(handoff_doc["integrity_status_admissible"], True)

        code_ih, ih_env = run_cli(
            "--state-dir", str(cli_state),
            "delivery-integrity", "inspect-handoff",
            "--digest", handoff_doc["digest"],
            "--json",
        )
        self.assertEqual(code_ih, 0)
        self.assertEqual(ih_env["data"], handoff_doc)

        # Confirm RunService API delegates cleanly too.
        service = RunService(cli_state)
        try:
            self.assertEqual(service.inspect_delivery_integrity(operation_key="op-cli-1"), receipt)
            self.assertEqual(service.inspect_candidate_handoff(handoff_digest=handoff_doc["digest"]), handoff_doc)
            self.assertTrue(service.verify_delivery_integrity(receipt)["valid"])
        finally:
            service.close()

    def test_literal_scope_rejects_globs(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "glob scope test")
        cand = _candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha)
        for bad_pattern in ("src/*.py", "src/titles.?", "src/[t]itles.py", "**"):
            with self.subTest(write_scope=bad_pattern), self.assertRaises(CodeSenseiError) as ctx:
                self._reconcile(
                    operation_key=f"op-glob-w-{hashlib.sha256(bad_pattern.encode()).hexdigest()[:8]}",
                    contract=_base_contract(write_scope=[bad_pattern]),
                    candidate=cand,
                    observed_operations=[_op_commit(commit, tree)],
                    observed_checks=[],
                    claims={},
                )
            self.assertEqual(ctx.exception.code, "delivery_integrity_invalid")
        with self.assertRaises(CodeSenseiError) as ctx:
            self._reconcile(
                operation_key="op-glob-runner",
                contract=_base_contract(runner_outputs=[".runner-out/*.xml"]),
                candidate=cand,
                observed_operations=[_op_commit(commit, tree)],
                observed_checks=[],
                claims={},
            )
        self.assertEqual(ctx.exception.code, "delivery_integrity_invalid")

    def test_diff_tree_bijection_check(self) -> None:
        _implement_titles(self.repo)
        # Copy helper.py to helper_copy.py and tweak helper.py so git -M -C detects C.
        orig = (self.repo / "src" / "helper.py").read_text(encoding="utf-8")
        (self.repo / "src" / "helper_copy.py").write_text(orig, encoding="utf-8")
        (self.repo / "src" / "helper.py").write_text(orig + "# tweaked\n", encoding="utf-8")
        commit, tree, _ = _commit_all(self.repo, "copy file")
        inv = compute_git_diff_tree_inventory(self.repo, self.base_commit, commit)
        self.assertTrue(any(e["change_kind"] == "copy" and e["new_path"] == "src/helper_copy.py" for e in inv["entries"]))

        # Corrupt the --no-renames parse result to ensure bijection fails closed.
        from code_sensei import delivery_integrity as di
        real_parse = di._parse_diff_tree_raw_z

        def _tampered_parse(raw: bytes, *, allow_rename_copy: bool):
            parsed = real_parse(raw, allow_rename_copy=allow_rename_copy)
            if not allow_rename_copy and parsed:
                parsed[0]["new_oid"] = "f" * 40
            return parsed

        with mock.patch.object(di, "_parse_diff_tree_raw_z", side_effect=_tampered_parse):
            with self.assertRaises(CodeSenseiError) as ctx:
                compute_git_diff_tree_inventory(self.repo, self.base_commit, commit)
        self.assertEqual(ctx.exception.code, "git_inventory_mismatch")

    def test_candidate_and_candidate_receipt_validation_negatives(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "negatives")
        # (a) Raw candidate missing tree or diff_sha256 rejected.
        for missing_key in ("tree", "diff_sha256"):
            bad_cand = _candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha)
            del bad_cand[missing_key]
            with self.subTest(missing=missing_key), self.assertRaises(CodeSenseiError) as ctx:
                self._reconcile(
                    operation_key=f"op-raw-missing-{missing_key}",
                    candidate=bad_cand,
                    observed_operations=[_op_commit(commit, tree)],
                    observed_checks=[],
                    claims={},
                )
            self.assertEqual(ctx.exception.code, "delivery_integrity_invalid")

        # (b) v2 candidate with source_subject missing diff_sha256 rejected.
        bad_v2 = {
            "schema": "sensei.candidate/2.0",
            "source_subject": {
                "repository_id": "malsabbagh/titles-fixture",
                "base_commit": self.base_commit,
                "commit": commit,
                "tree": tree,
            },
        }
        with self.assertRaises(CodeSenseiError) as ctx:
            self._reconcile(
                operation_key="op-v2-missing-diff",
                candidate=bad_v2,
                observed_operations=[_op_commit(commit, tree)],
                observed_checks=[],
                claims={},
            )
        self.assertEqual(ctx.exception.code, "delivery_integrity_invalid")

        # (c) Malformed candidate_receipt missing both candidate and source_subject rejected.
        with self.assertRaises(CodeSenseiError) as ctx:
            self._reconcile(
                operation_key="op-malformed-cand-rcpt",
                candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
                observed_operations=[_op_commit(commit, tree)],
                observed_checks=[],
                claims={},
                candidate_receipt={"schema": "sensei.candidate/1.0", "receipt": {"sha256": "0" * 64}},
            )
        self.assertEqual(ctx.exception.code, "delivery_integrity_invalid")

        # (d) candidate_receipt with unbound/mismatched receipt.sha256 rejected as stale_or_swapped_receipt.
        unbound_rcpt = self._reconcile(
            operation_key="op-unbound-cand-rcpt-sha",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[self.runner.run_titles_check(self.repo, commit, tree)],
            claims={},
            candidate_receipt={
                "candidate": {
                    "schema": "sensei.candidate/1.0",
                    "repository": str(self.repo.resolve()),
                    "base_commit": self.base_commit,
                    "commit": commit,
                    "tree": tree,
                    "diff_sha256": diff_sha,
                    "dirty": False,
                    "untracked_sha256": hashlib.sha256(b"[]").hexdigest(),
                    "fixture_sha256": "0" * 64,
                    "environment_sha256": "1" * 64,
                },
                "receipt": {"sha256": "9" * 64},
            },
        )
        self.assertEqual(unbound_rcpt["status"], "rejected")
        self.assertFalse(unbound_rcpt["candidate_lineage"]["matched"])
        self.assertIn("stale_or_swapped_receipt", {d["code"] for d in unbound_rcpt["discrepancies"]})

    def test_handoff_build_lineage_and_revision_validation(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "handoff lineage")
        build_rcpt = _make_build_receipt(self.store, self.repo, self.base_commit, commit)
        chk = self.runner.run_titles_check(self.repo, commit, tree)
        receipt = self._reconcile(
            operation_key="op-ho-lineage",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
            build_receipt=build_rcpt,
        )
        # Safe revision identifier checks.
        for bad_rev in ("../escape", "task/v1", "task\nline", "-leading"):
            with self.subTest(task_revision=bad_rev), self.assertRaises(CodeSenseiError) as ctx:
                build_candidate_handoff(self.store, integrity_receipt=receipt, task_revision=bad_rev)
            self.assertEqual(ctx.exception.code, "delivery_integrity_invalid")
        with self.assertRaises(CodeSenseiError) as ctx:
            build_candidate_handoff(self.store, integrity_receipt=receipt, task_revision="task-ok", plan_revision="plan/1")
        self.assertEqual(ctx.exception.code, "delivery_integrity_invalid")

        # Tampered build_receipt (authenticated flipped) conflicts with build_lineage.
        flipped_br = copy.deepcopy(build_rcpt)
        flipped_br["authenticated"] = not build_rcpt["authenticated"]
        with self.assertRaises(CodeSenseiError) as ctx:
            build_candidate_handoff(self.store, integrity_receipt=receipt, task_revision="task-ok", build_receipt=flipped_br)
        self.assertEqual(ctx.exception.code, "stale_or_swapped_receipt")

        # Hand-minted unpersisted integrity receipt must be refused by build_candidate_handoff.
        from code_sensei.delivery_integrity import _seal_integrity_receipt
        forged_body = copy.deepcopy({k: v for k, v in receipt.items() if k != "digest"})
        forged_body["operation_key"] = "op-never-persisted"
        forged_rcpt = _seal_integrity_receipt(forged_body)
        with self.assertRaises(CodeSenseiError) as ctx:
            build_candidate_handoff(self.store, integrity_receipt=forged_rcpt, task_revision="task-ok")
        self.assertEqual(ctx.exception.code, "delivery_integrity_not_found")
        self.assertEqual(ctx.exception.exit_code, 3)

        # Integrity receipt carrying build_lineage.matched=False cannot be promoted to True.
        unmatched_body = copy.deepcopy({k: v for k, v in receipt.items() if k != "digest"})
        unmatched_body["operation_key"] = "op-persisted-unmatched"
        unmatched_body["candidate_lineage"]["build_lineage"]["matched"] = False
        unmatched_rcpt = _seal_integrity_receipt(unmatched_body)
        unmatched_blob = self.store.put_blob(canonical_bytes(unmatched_rcpt), media_type="application/json")
        self.store.set_setting(
            "delivery-integrity-op:op-persisted-unmatched",
            {
                "operation_key": "op-persisted-unmatched",
                "request_digest": "0" * 64,
                "receipt_blob_sha256": unmatched_blob["sha256"],
                "receipt_digest": unmatched_rcpt["digest"],
                "status": unmatched_rcpt["status"],
            },
        )
        with self.assertRaises(CodeSenseiError) as ctx:
            build_candidate_handoff(self.store, integrity_receipt=unmatched_rcpt, task_revision="task-ok", build_receipt=build_rcpt)
        self.assertEqual(ctx.exception.code, "stale_or_swapped_receipt")

        # Valid handoff roundtrips cleanly via inspect_candidate_handoff.
        handoff = build_candidate_handoff(
            self.store,
            integrity_receipt=receipt,
            task_revision="task-r3",
            plan_revision="plan-r2",
            build_receipt=build_rcpt,
        )
        self.assertEqual(inspect_candidate_handoff(self.store, handoff_digest=handoff["digest"]), handoff)
        with self.assertRaises(CodeSenseiError) as ctx:
            inspect_candidate_handoff(self.store, handoff_digest="0" * 64)
        self.assertEqual(ctx.exception.code, "candidate_handoff_not_found")

        # build_candidate_handoff refuses build_lineage.matched=False even with build_receipt=None.
        with self.assertRaises(CodeSenseiError) as ctx:
            build_candidate_handoff(self.store, integrity_receipt=unmatched_rcpt, task_revision="task-ok", build_receipt=None)
        self.assertEqual(ctx.exception.code, "stale_or_swapped_receipt")

    def test_verifier_hardening_and_untrusted_not_observable(self) -> None:
        _implement_titles(self.repo)
        commit, tree, diff_sha = _commit_all(self.repo, "hardening")
        chk = self.runner.run_titles_check(self.repo, commit, tree)
        receipt = self._reconcile(
            operation_key="op-hardening-base",
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[chk],
        )
        from code_sensei.delivery_integrity import _seal_integrity_receipt

        # (a) Tampered git_inventory.inventory_sha256 fails offline verification.
        bad_inv_body = copy.deepcopy({k: v for k, v in receipt.items() if k != "digest"})
        bad_inv_body["git_inventory"]["inventory_sha256"] = "f" * 64
        bad_inv = _seal_integrity_receipt(bad_inv_body)
        with self.assertRaises(CodeSenseiError) as ctx:
            verify_delivery_integrity_receipt(bad_inv)
        self.assertEqual(ctx.exception.code, "delivery_integrity_inventory_mismatch")

        # (b) verified_pass with non-empty unresolved_criteria fails offline verification.
        bad_unres_body = copy.deepcopy({k: v for k, v in receipt.items() if k != "digest"})
        bad_unres_body["unresolved_criteria"] = ["outcome:missing"]
        bad_unres = _seal_integrity_receipt(bad_unres_body)
        with self.assertRaises(CodeSenseiError) as ctx:
            verify_delivery_integrity_receipt(bad_unres)
        self.assertEqual(ctx.exception.code, "delivery_integrity_status_mismatch")

        # expected_reconcile_input_digest match / mismatch.
        ok_ver = verify_delivery_integrity_receipt(receipt, expected_reconcile_input_digest=receipt["reconcile_input_digest"])
        self.assertTrue(ok_ver["valid"])
        self.assertTrue(ok_ver["reconcile_input_matched"])
        bad_ver = verify_delivery_integrity_receipt(receipt, expected_reconcile_input_digest="a" * 64)
        self.assertFalse(bad_ver["valid"])
        self.assertFalse(bad_ver["reconcile_input_matched"])

        # (c) Untrusted not_observable check cannot downgrade missing mandatory check from held.
        contract_no_outcomes = _base_contract()
        contract_no_outcomes["intended_outcome_ids"] = []
        untrusted_no = self._reconcile(
            operation_key="op-untrusted-not-obs",
            contract=contract_no_outcomes,
            candidate=_candidate_obj("malsabbagh/titles-fixture", self.base_commit, commit, tree, diff_sha),
            observed_operations=[_op_commit(commit, tree)],
            observed_checks=[{
                "check_id": "check-titles-behavior",
                "status": "not_observable",
                "observed_by": "worker:prose",
                "commit": commit,
                "tree": tree,
                "phase": "candidate",
            }],
            claims={},
        )
        codes = {d["code"] for d in untrusted_no["discrepancies"]}
        self.assertIn("mandatory_check_skipped_or_absent", codes)
        self.assertNotIn("mandatory_check_not_observable", codes)
        self.assertIn("untrusted_check_observer", codes)


if __name__ == "__main__":
    unittest.main()
