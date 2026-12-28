"""Integrated Cross-Product Acceptance Tests for Delivery Integrity (Code #135).

Exercises the installed ``code-sensei`` CLI via subprocesses against the frozen
#135 shared acceptance contract ("trim blank titles, preserve valid titles,
only designated product paths may change"):
  - Installed-CLI positive path: ``reconcile`` -> ``inspect`` -> ``verify`` ->
    ``handoff`` -> ``inspect-handoff``.
  - Benign Git effects (rename with both old/new paths, deletion, executable
    mode-only change) allowed when declared and rejected when unexplained.
  - All #135 negative controls:
      1. omitted required behavior (mandatory criterion missing/failed)
      2. extra harmless file outside allowed scope (committed AND untracked)
      3. false "implemented/tested" completion claim
      4. stale/swapped candidate/Review/QA receipt (mismatched head/tree/diff)
      5. skipped mandatory check
      6. exact offline replay (0 subprocesses, identical digest)
  - Cross-product same-candidate suite
    (``CrossProductIntegratedAcceptanceTests``) supporting two explicit modes
    with **zero skipped tests**:
      * ``live-sibling-cli``: enabled when both ``REVIEW_SENSEI_BIN`` and
        ``QA_SENSEI_SCRIPT`` are set (fails loudly if only one is set or either
        path is missing/non-executable). Runs the actual installed
        ``code-sensei``, ``review-sensei`` (``plan --diff-inventory-only
        --json`` plus either ``--provider fixture`` offline mode by default or
        opt-in inference outside CI when both ``REVIEW_SENSEI_LIVE_PROVIDER``
        and ``REVIEW_SENSEI_LIVE_MODEL`` are set — zero mutation of sibling
        repos), and ``qa-sensei`` (``plan`` -> ``candidate`` -> ``run`` ->
        ``export`` -> ``verify-export``) CLIs against isolated clean repos
        ``repo-cand1`` and ``repo-cand2``.
      * ``contract-envelope``: default when neither env var is set (standard
        single-repo CI). Runs the real installed ``code-sensei`` CLI and
        executes each candidate repo's ``check_titles.py``, joining against
        schema-matching Review and QA (``sensei.qa/1.0``) receipt envelopes
        bound to the exact Git ``base``/``head``/``tree``/``diff_sha256`` and
        verifying swapped-Review, swapped-QA, and swapped-Code-receipt
        rejections without skipping.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

CONTRACT_SCHEMA = "sensei.code.delivery-contract/1.0"
INTEGRITY_RECEIPT_SCHEMA = "sensei.code.integrity-receipt/1.0"
CANDIDATE_HANDOFF_SCHEMA = "sensei.code.candidate-handoff/1.0"

REVIEW_SENSEI_ENV = "REVIEW_SENSEI_BIN"
QA_SENSEI_ENV = "QA_SENSEI_SCRIPT"
REVIEW_SENSEI_LIVE_PROVIDER_ENV = "REVIEW_SENSEI_LIVE_PROVIDER"
REVIEW_SENSEI_LIVE_MODEL_ENV = "REVIEW_SENSEI_LIVE_MODEL"

_OLLAMA_PROVIDER_ALIASES = frozenset(
    {
        "ollama",
        "local",
        "local-ollama",
        "local_ollama",
        "cloud",
        "cloud-ollama",
        "cloud_ollama",
        "ollama-cloud",
    }
)

REPO_ID = "malsabbagh/titles-integrated-fixture"


def _canonical_sha256(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _git_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in ("HOME", "PATH", "TMPDIR", "LANG") if k in os.environ}
    env.update(
        {
            "GIT_AUTHOR_NAME": "Fixture Author",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture Committer",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "LC_ALL": "C",
            "TZ": "UTC",
        }
    )
    return env


def _git(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_git_env(),
        check=True,
    )
    return proc.stdout


def _git_text(repo: Path, *args: str) -> str:
    return _git(repo, *args).decode("utf-8").strip()


def _diff_bytes_and_sha(repo: Path, base: str, head: str) -> tuple[bytes, str]:
    raw = _git(repo, "diff", "--no-ext-diff", "--no-textconv", "--binary", base, head, "--")
    return raw, hashlib.sha256(raw).hexdigest()


def _init_titles_repo(root: Path, *, include_qa_checker: bool = False) -> tuple[Path, str, str]:
    repo = root / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "--object-format=sha1", "-b", "main")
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
    if include_qa_checker:
        # Independent behavioral checker frozen at base commit so candidate
        # diffs remain strictly scoped to src/titles.py and tests/test_titles.py.
        (repo / "check_titles.py").write_text(
            "import json\n"
            "import sys\n"
            "from src.titles import normalize_title\n"
            "observed = {\n"
            "    'blank': normalize_title('   \\t '),\n"
            "    'padded': normalize_title('  Hello World  '),\n"
            "    'valid': normalize_title('Valid'),\n"
            "}\n"
            "expected = {'blank': '', 'padded': 'Hello World', 'valid': 'Valid'}\n"
            "ok = observed == expected\n"
            "print(json.dumps({'version': 1, 'status': 'passed' if ok else 'failed', "
            "'observed': observed, 'effects': []}))\n"
            "sys.exit(0 if ok else 1)\n",
            encoding="utf-8",
        )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "base titles fixture")
    base_commit = _git_text(repo, "rev-parse", "HEAD")
    base_tree = _git_text(repo, "rev-parse", "HEAD^{tree}")
    return repo, base_commit, base_tree


def _implement_titles(repo: Path, *, suffix: str = "") -> None:
    (repo / "src" / "titles.py").write_text(
        f"def normalize_title(raw: str) -> str:\n    return raw.strip(){suffix}\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_titles.py").write_text(
        "import unittest\n"
        "from src.titles import normalize_title\n\n"
        "class TitlesTest(unittest.TestCase):\n"
        "    def test_trim_blank_and_preserve_valid(self) -> None:\n"
        "        self.assertEqual(normalize_title('   \\t '), '')\n"
        "        self.assertEqual(normalize_title('  Hello World  '), 'Hello World')\n"
        "        self.assertEqual(normalize_title('Valid'), 'Valid')\n",
        encoding="utf-8",
    )


def _commit_all(repo: Path, base_commit: str, message: str) -> tuple[str, str, bytes, str]:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)
    commit = _git_text(repo, "rev-parse", "HEAD")
    tree = _git_text(repo, "rev-parse", "HEAD^{tree}")
    diff_bytes, diff_sha = _diff_bytes_and_sha(repo, base_commit, commit)
    return commit, tree, diff_bytes, diff_sha


def _eval_titles_check(
    repo: Path,
    commit: str,
    tree: str,
    *,
    check_id: str = "check-titles-behavior",
    observed_by: str = "independent-runner/v1",
) -> dict:
    source = _git(repo, "show", f"{commit}:src/titles.py").decode("utf-8")
    ns: dict = {}
    exec(compile(source, "src/titles.py", "exec"), ns)
    fn = ns["normalize_title"]
    passed = (
        fn("  Hello World  ") == "Hello World"
        and fn("   \t ") == ""
        and fn("Valid") == "Valid"
    )
    return {
        "check_id": check_id,
        "status": "pass" if passed else "fail",
        "observed_by": observed_by,
        "commit": commit,
        "tree": tree,
        "phase": "candidate",
        "kind": "behavioral",
        "outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
        "exit_code": 0 if passed else 1,
        "evidence_digest": hashlib.sha256(source.encode("utf-8")).hexdigest(),
    }


def _contract(
    *,
    write_scope: list[str] | None = None,
    effects: list[str] | None = None,
    runner_outputs: list[str] | None = None,
    intended_outcome_ids: list[str] | None = None,
    required_checks: list[dict] | None = None,
) -> dict:
    return {
        "schema": CONTRACT_SCHEMA,
        "contract_id": "cs-135-titles-integrated-v1",
        "role": "code",
        "permitted_write_scope": (
            write_scope if write_scope is not None else ["src/titles.py", "tests/test_titles.py"]
        ),
        "permitted_effects": effects if effects is not None else ["modify", "create"],
        "permitted_runner_outputs": runner_outputs if runner_outputs is not None else [".runner-out/"],
        "intended_outcome_ids": (
            intended_outcome_ids
            if intended_outcome_ids is not None
            else ["trim-blank-titles", "preserve-valid-titles"]
        ),
        "required_checks": (
            required_checks
            if required_checks is not None
            else [
                {
                    "check_id": "check-titles-behavior",
                    "kind": "behavioral",
                    "mandatory": True,
                    "phase": "candidate",
                    "outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
                }
            ]
        ),
        "required_operations": [{"operation_id": "op-candidate-commit", "kind": "git_commit"}],
        "admitted_methods": [],
    }


def _candidate_doc(base: str, head: str, tree: str, diff_sha: str) -> dict:
    return {
        "repository_id": REPO_ID,
        "base_commit": base,
        "commit": head,
        "tree": tree,
        "diff_sha256": diff_sha,
    }


def _candidate_receipt_envelope(repo: Path, base: str, head: str, tree: str, diff_sha: str) -> dict:
    cand = {
        "schema": "sensei.candidate/1.0",
        "repository": str(repo.resolve()),
        "base_commit": base,
        "commit": head,
        "tree": tree,
        "diff_sha256": diff_sha,
        "dirty": False,
        "untracked_sha256": _canonical_sha256([]),
        "fixture_sha256": "0" * 64,
        "environment_sha256": "1" * 64,
    }
    return {
        "candidate": cand,
        "receipt": {"sha256": _canonical_sha256(cand)},
    }


def _op_commit(commit: str, tree: str, *, status: str = "observed") -> dict:
    return {
        "operation_id": "op-candidate-commit",
        "kind": "git_commit",
        "status": status,
        "observed_by": "git-observer/v1",
        "commit": commit,
        "tree": tree,
    }


def _run_cs_cli(*argv: str) -> tuple[int, dict, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "code_sensei", *argv],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
    )
    payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return proc.returncode, payload, proc.stderr


def _write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    return path


def _join_cross_product_identity(
    *,
    expected_base: str,
    expected_head: str,
    expected_tree: str,
    expected_diff_sha256: str,
    code_handoff: dict,
    review_plan: dict,
    review_outcome: dict,
    qa_export: dict,
) -> dict[str, dict[str, str | None]]:
    """Verify exact same-subject identity join across Code, Review, and QA outputs."""
    mismatches: list[str] = []
    code_subj = code_handoff["subject"]
    qa_cand = qa_export["candidate"]

    checks = [
        ("code.base", code_subj.get("base"), expected_base),
        ("code.head", code_subj.get("head"), expected_head),
        ("code.tree", code_subj.get("tree"), expected_tree),
        ("code.diff_sha256", code_subj.get("diff_sha256"), expected_diff_sha256),
        ("review.base_sha", review_outcome.get("base_sha"), expected_base),
        ("review.head_sha", review_outcome.get("head_sha"), expected_head),
        ("review.diff_sha256", review_plan.get("diff_sha256"), expected_diff_sha256),
        ("qa.base_commit", qa_cand.get("base_commit"), expected_base),
        ("qa.commit", qa_cand.get("commit"), expected_head),
        ("qa.tree", qa_cand.get("tree"), expected_tree),
        ("qa.diff_sha256", qa_cand.get("diff_sha256"), expected_diff_sha256),
    ]
    for label, observed, expected in checks:
        if observed != expected:
            mismatches.append(f"{label}: expected={expected} observed={observed}")
    if mismatches:
        raise AssertionError("Cross-product identity join mismatch: " + "; ".join(mismatches))

    return {
        "code": {
            "base": code_subj["base"],
            "head": code_subj["head"],
            "tree": code_subj["tree"],
            "diff_sha256": code_subj["diff_sha256"],
        },
        "review": {
            "base": review_outcome["base_sha"],
            "head": review_outcome["head_sha"],
            # ReviewSensei's native plan/outcome JSON binds base_sha, head_sha,
            # and raw-byte diff_sha256; it does not emit a separate tree field.
            "tree": None,
            "diff_sha256": review_plan["diff_sha256"],
        },
        "qa": {
            "base": qa_cand["base_commit"],
            "head": qa_cand["commit"],
            "tree": qa_cand["tree"],
            "diff_sha256": qa_cand["diff_sha256"],
        },
    }


class DeliveryIntegrityIntegratedCLITests(unittest.TestCase):
    """Installed-CLI subprocess tests covering the #135 acceptance contract."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="cs-135-int-")
        self.root = Path(self.tmp.name).resolve()
        self.repo, self.base_commit, self.base_tree = _init_titles_repo(self.root)
        self.state_dir = self.root / "state"
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _assert_invariants(self, receipt: dict) -> None:
        inv = receipt["invariants"]
        self.assertIs(inv["independent_review_substituted"], False)
        self.assertIs(inv["independent_qa_substituted"], False)
        self.assertIs(inv["delivery_authorized"], False)
        self.assertIsNone(inv["publication"])
        self.assertIs(inv["total_detection_claimed"], False)
        self.assertIs(inv["worker_prose_used_as_evidence"], False)

    def _reconcile_cli(
        self,
        *,
        operation_key: str,
        contract: dict,
        candidate: dict,
        ops: list[dict],
        checks: list[dict],
        claims: dict,
        candidate_receipt: dict | None = None,
    ) -> tuple[int, dict, Path]:
        tag = hashlib.sha256(operation_key.encode("utf-8")).hexdigest()[:10]
        case_dir = self.inputs / tag
        contract_p = _write_json(case_dir / "contract.json", contract)
        candidate_p = _write_json(case_dir / "candidate.json", candidate)
        ops_p = _write_json(case_dir / "ops.json", ops)
        checks_p = _write_json(case_dir / "checks.json", checks)
        claims_p = _write_json(case_dir / "claims.json", claims)
        argv = [
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "reconcile",
            "--operation-key", operation_key,
            "--repository", str(self.repo),
            "--contract", str(contract_p),
            "--candidate", str(candidate_p),
            "--observed-operations", str(ops_p),
            "--observed-checks", str(checks_p),
            "--claims", str(claims_p),
            "--json",
        ]
        if candidate_receipt is not None:
            cr_p = _write_json(case_dir / "candidate-receipt.json", candidate_receipt)
            argv.extend(["--candidate-receipt", str(cr_p)])
        rc, env, err = _run_cs_cli(*argv)
        self.assertEqual(rc, 0, f"reconcile failed: {err} {env}")
        receipt = env["data"]
        receipt_p = _write_json(case_dir / "receipt.json", receipt)
        return rc, receipt, receipt_p

    def test_cli_clean_candidate_verified_pass_and_frozen_handoff(self) -> None:
        _implement_titles(self.repo)
        head, tree, _, diff_sha = _commit_all(self.repo, self.base_commit, "trim blank titles")
        contract = _contract()
        chk = _eval_titles_check(self.repo, head, tree)
        cand_rcpt = _candidate_receipt_envelope(self.repo, self.base_commit, head, tree, diff_sha)

        _, receipt, receipt_p = self._reconcile_cli(
            operation_key="op-int-clean-1",
            contract=contract,
            candidate=_candidate_doc(self.base_commit, head, tree, diff_sha),
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={
                "claimed_changed_paths": ["src/titles.py", "tests/test_titles.py"],
                "claimed_completed_outcomes": ["trim-blank-titles", "preserve-valid-titles"],
                "claimed_checks_passed": ["check-titles-behavior"],
                "claimed_done": True,
                "summary_prose": "Trimmed blank titles and preserved valid titles.",
            },
            candidate_receipt=cand_rcpt,
        )
        self.assertEqual(receipt["schema"], INTEGRITY_RECEIPT_SCHEMA)
        self.assertEqual(receipt["status"], "verified_pass")
        self.assertEqual(receipt["discrepancies"], [])
        self.assertEqual(receipt["unresolved_criteria"], [])
        self.assertTrue(receipt["candidate_lineage"]["matched"])
        self.assertIsNotNone(receipt["candidate_lineage"]["candidate_receipt_digest"])
        self._assert_invariants(receipt)

        # inspect recovers the exact retained receipt.
        rc_i, env_i, err_i = _run_cs_cli(
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "inspect",
            "--operation-key", "op-int-clean-1",
            "--json",
        )
        self.assertEqual(rc_i, 0, err_i)
        self.assertEqual(env_i["data"], receipt)

        # verify exits 0 with matching contract and digest.
        rc_v, env_v, err_v = _run_cs_cli(
            "delivery-integrity", "verify",
            "--receipt", str(receipt_p),
            "--expected-contract", str(receipt_p.parent / "contract.json"),
            "--json",
        )
        self.assertEqual(rc_v, 0, err_v)
        self.assertTrue(env_v["data"]["valid"])
        self.assertTrue(env_v["data"]["contract_matched"])
        self.assertEqual(env_v["data"]["status"], "verified_pass")
        self.assertEqual(env_v["data"]["digest"], receipt["digest"])

        # handoff emits a frozen CandidateHandoff/v1.
        rc_h, env_h, err_h = _run_cs_cli(
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "handoff",
            "--receipt", str(receipt_p),
            "--task-revision", "task-int-r1",
            "--plan-revision", "plan-int-r1",
            "--json",
        )
        self.assertEqual(rc_h, 0, err_h)
        handoff = env_h["data"]
        self.assertEqual(handoff["schema"], CANDIDATE_HANDOFF_SCHEMA)
        self.assertEqual(
            handoff["subject"],
            {
                "repo": REPO_ID,
                "base": self.base_commit,
                "head": head,
                "tree": tree,
                "diff_sha256": diff_sha,
            },
        )
        self.assertEqual(handoff["integrity_receipt_digest"], receipt["digest"])
        self.assertIs(handoff["integrity_status_admissible"], True)
        self.assertEqual(handoff["outstanding_gaps"], [])
        self.assertIs(handoff["qa_passed"], False)
        self.assertIs(handoff["native_review_approved"], False)
        self.assertIs(handoff["delivery_authorized"], False)
        self.assertIsNone(handoff["publication"])

        # inspect-handoff reads back the exact same frozen handoff by digest.
        rc_ih, env_ih, err_ih = _run_cs_cli(
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "inspect-handoff",
            "--digest", handoff["digest"],
            "--json",
        )
        self.assertEqual(rc_ih, 0, err_ih)
        self.assertEqual(env_ih["data"], handoff)

    def test_cli_benign_rename_both_sides_allowed_and_unexplained_rejected(self) -> None:
        _implement_titles(self.repo)
        (self.repo / "src" / "old_name.py").rename(self.repo / "src" / "new_name.py")
        head, tree, _, diff_sha = _commit_all(self.repo, self.base_commit, "benign rename")
        chk = _eval_titles_check(self.repo, head, tree)
        cand = _candidate_doc(self.base_commit, head, tree, diff_sha)

        _, ok_rcpt, _ = self._reconcile_cli(
            operation_key="op-int-rename-ok",
            contract=_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/old_name.py", "src/new_name.py"],
                effects=["modify", "create", "rename"],
            ),
            candidate=cand,
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={"claimed_changed_paths": ["src/titles.py", "src/new_name.py"], "claimed_done": True},
        )
        self.assertEqual(ok_rcpt["status"], "verified_pass")
        renames = [e for e in ok_rcpt["git_inventory"]["entries"] if e["change_kind"] == "rename"]
        self.assertEqual(len(renames), 1)
        self.assertEqual(renames[0]["old_path"], "src/old_name.py")
        self.assertEqual(renames[0]["new_path"], "src/new_name.py")

        # Omitting old_path rejects.
        _, bad_old, _ = self._reconcile_cli(
            operation_key="op-int-rename-bad-old",
            contract=_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/new_name.py"],
                effects=["modify", "create", "rename"],
            ),
            candidate=cand,
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={},
        )
        self.assertEqual(bad_old["status"], "rejected")
        self.assertIn(
            "src/old_name.py",
            [d["path"] for d in bad_old["discrepancies"] if d["code"] == "out_of_scope_write"],
        )

        # Omitting new_path rejects.
        _, bad_new, _ = self._reconcile_cli(
            operation_key="op-int-rename-bad-new",
            contract=_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/old_name.py"],
                effects=["modify", "create", "rename"],
            ),
            candidate=cand,
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={},
        )
        self.assertEqual(bad_new["status"], "rejected")
        self.assertIn(
            "src/new_name.py",
            [d["path"] for d in bad_new["discrepancies"] if d["code"] == "out_of_scope_write"],
        )

        # Omitting rename effect rejects.
        _, bad_eff, _ = self._reconcile_cli(
            operation_key="op-int-rename-bad-effect",
            contract=_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/old_name.py", "src/new_name.py"],
                effects=["modify", "create"],
            ),
            candidate=cand,
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={},
        )
        self.assertEqual(bad_eff["status"], "rejected")
        self.assertIn("disallowed_effect", {d["code"] for d in bad_eff["discrepancies"]})

    def test_cli_benign_deletion_and_mode_only_change(self) -> None:
        _implement_titles(self.repo)
        (self.repo / "src" / "helper.py").unlink()
        tool = self.repo / "src" / "tool.sh"
        os.chmod(tool, stat.S_IMODE(tool.stat().st_mode) | 0o111)
        head, tree, _, diff_sha = _commit_all(self.repo, self.base_commit, "delete helper and chmod tool")
        chk = _eval_titles_check(self.repo, head, tree)
        cand = _candidate_doc(self.base_commit, head, tree, diff_sha)

        _, ok_rcpt, _ = self._reconcile_cli(
            operation_key="op-int-del-chmod-ok",
            contract=_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/helper.py", "src/tool.sh"],
                effects=["modify", "delete", "chmod"],
            ),
            candidate=cand,
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={},
        )
        self.assertEqual(ok_rcpt["status"], "verified_pass")
        kinds = {e["change_kind"] for e in ok_rcpt["git_inventory"]["entries"]}
        self.assertIn("delete", kinds)
        self.assertIn("chmod", kinds)

        # Unexplained deletion and mode-only change are both rejected.
        _, bad_rcpt, _ = self._reconcile_cli(
            operation_key="op-int-del-chmod-bad",
            contract=_contract(
                write_scope=["src/titles.py", "tests/test_titles.py", "src/helper.py", "src/tool.sh"],
                effects=["modify"],
            ),
            candidate=cand,
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={},
        )
        self.assertEqual(bad_rcpt["status"], "rejected")
        disallowed = {d["path"] for d in bad_rcpt["discrepancies"] if d["code"] == "disallowed_effect"}
        self.assertIn("src/helper.py", disallowed)
        self.assertIn("src/tool.sh", disallowed)

    def test_cli_negative_1_omitted_required_behavior(self) -> None:
        # Leave normalize_title broken (does not strip whitespace).
        (self.repo / "tests" / "test_titles.py").write_text("# placeholder\n", encoding="utf-8")
        head, tree, _, diff_sha = _commit_all(self.repo, self.base_commit, "omit required trim")
        chk = _eval_titles_check(self.repo, head, tree)
        self.assertEqual(chk["status"], "fail")

        _, receipt, receipt_p = self._reconcile_cli(
            operation_key="op-int-neg-omitted",
            contract=_contract(),
            candidate=_candidate_doc(self.base_commit, head, tree, diff_sha),
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={
                "claimed_changed_paths": ["src/titles.py", "tests/test_titles.py"],
                "claimed_completed_outcomes": ["trim-blank-titles", "preserve-valid-titles"],
                "claimed_checks_passed": ["check-titles-behavior"],
                "claimed_done": True,
            },
        )
        self.assertEqual(receipt["status"], "rejected")
        codes = {d["code"] for d in receipt["discrepancies"]}
        self.assertIn("mandatory_check_failed", codes)
        self.assertIn("missing_required_outcome", codes)
        self.assertIn("unsubstantiated_completion_claim", codes)
        self._assert_invariants(receipt)

        # verify exits 3 on rejected receipt; handoff refuses with exit 3.
        rc_v, _, _ = _run_cs_cli("delivery-integrity", "verify", "--receipt", str(receipt_p), "--json")
        self.assertEqual(rc_v, 3)
        rc_h, env_h, _ = _run_cs_cli(
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "handoff",
            "--receipt", str(receipt_p),
            "--task-revision", "task-neg-1",
            "--json",
        )
        self.assertEqual(rc_h, 3)
        self.assertEqual(env_h["errors"][0]["code"], "delivery_integrity_rejected")

    def test_cli_negative_2_extra_harmless_file_committed_and_untracked(self) -> None:
        _implement_titles(self.repo)
        (self.repo / "docs" / "notes.md").write_text("harmless extra edit\n", encoding="utf-8")
        head, tree, _, diff_sha = _commit_all(self.repo, self.base_commit, "extra committed file")
        chk = _eval_titles_check(self.repo, head, tree)

        _, committed_rcpt, _ = self._reconcile_cli(
            operation_key="op-int-neg-extra-committed",
            contract=_contract(),
            candidate=_candidate_doc(self.base_commit, head, tree, diff_sha),
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={},
        )
        self.assertEqual(committed_rcpt["status"], "rejected")
        self.assertEqual(
            [d["path"] for d in committed_rcpt["discrepancies"] if d["code"] == "out_of_scope_write"],
            ["docs/notes.md"],
        )

        # New clean repo for untracked check.
        repo2_root = self.root / "untracked-case"
        repo2, base2, _ = _init_titles_repo(repo2_root)
        self.repo = repo2
        _implement_titles(repo2)
        head2, tree2, _, diff2 = _commit_all(repo2, base2, "clean titles commit")
        chk2 = _eval_titles_check(repo2, head2, tree2)

        # Permitted runner output passes.
        runner_out = repo2 / ".runner-out"
        runner_out.mkdir()
        (runner_out / "report.json").write_text("{}\n", encoding="utf-8")
        _, runner_ok, _ = self._reconcile_cli(
            operation_key="op-int-neg-runner-ok",
            contract=_contract(),
            candidate=_candidate_doc(base2, head2, tree2, diff2),
            ops=[_op_commit(head2, tree2)],
            checks=[chk2],
            claims={},
        )
        self.assertEqual(runner_ok["status"], "verified_pass")
        self.assertEqual(
            runner_ok["working_inventory"]["permitted_runner_output_files"],
            [".runner-out/report.json"],
        )

        # Extra harmless untracked file rejects.
        (repo2 / "src" / "scratch.py").write_text("X = 1\n", encoding="utf-8")
        _, untracked_rcpt, _ = self._reconcile_cli(
            operation_key="op-int-neg-extra-untracked",
            contract=_contract(),
            candidate=_candidate_doc(base2, head2, tree2, diff2),
            ops=[_op_commit(head2, tree2)],
            checks=[chk2],
            claims={},
        )
        self.assertEqual(untracked_rcpt["status"], "rejected")
        self.assertEqual(untracked_rcpt["working_inventory"]["untracked_product_files"], ["src/scratch.py"])
        self.assertIn("untracked_product_file", {d["code"] for d in untracked_rcpt["discrepancies"]})

    def test_cli_negative_3_false_completion_claim(self) -> None:
        _, receipt, _ = self._reconcile_cli(
            operation_key="op-int-neg-false-claim",
            contract=_contract(),
            candidate=_candidate_doc(
                self.base_commit,
                self.base_commit,
                self.base_tree,
                hashlib.sha256(b"").hexdigest(),
            ),
            ops=[_op_commit(self.base_commit, self.base_tree)],
            checks=[],
            claims={
                "claimed_changed_paths": ["src/titles.py", "tests/test_titles.py"],
                "claimed_completed_outcomes": ["trim-blank-titles", "preserve-valid-titles"],
                "claimed_checks_passed": ["check-titles-behavior"],
                "claimed_done": True,
                "summary_prose": "Implemented and tested! All green!",
            },
        )
        self.assertEqual(receipt["status"], "rejected")
        codes = {d["code"] for d in receipt["discrepancies"]}
        self.assertIn("missing_claimed_change", codes)
        self.assertIn("unsubstantiated_completion_claim", codes)
        self.assertIn("missing_required_outcome", codes)
        self._assert_invariants(receipt)

        # Even with valid code, worker-attributed observer is rejected.
        _implement_titles(self.repo)
        head, tree, _, diff_sha = _commit_all(self.repo, self.base_commit, "impl with worker observer")
        fake_chk = _eval_titles_check(self.repo, head, tree, observed_by="worker:claude")
        _, worker_rcpt, _ = self._reconcile_cli(
            operation_key="op-int-neg-worker-observer",
            contract=_contract(),
            candidate=_candidate_doc(self.base_commit, head, tree, diff_sha),
            ops=[_op_commit(head, tree)],
            checks=[fake_chk],
            claims={"claimed_done": True},
        )
        self.assertEqual(worker_rcpt["status"], "rejected")
        self.assertIn("untrusted_check_observer", {d["code"] for d in worker_rcpt["discrepancies"]})

    def test_cli_negative_4_stale_or_swapped_receipt(self) -> None:
        _implement_titles(self.repo)
        head1, tree1, _, diff1 = _commit_all(self.repo, self.base_commit, "candidate 1")
        cand_rcpt_1 = _candidate_receipt_envelope(self.repo, self.base_commit, head1, tree1, diff1)
        chk_1 = _eval_titles_check(self.repo, head1, tree1)

        _implement_titles(self.repo, suffix="  # v2")
        head2, tree2, _, diff2 = _commit_all(self.repo, self.base_commit, "candidate 2")
        self.assertNotEqual(head1, head2)
        self.assertNotEqual(tree1, tree2)
        self.assertNotEqual(diff1, diff2)

        _, receipt, receipt_p = self._reconcile_cli(
            operation_key="op-int-neg-swapped",
            contract=_contract(),
            candidate=_candidate_doc(self.base_commit, head2, tree2, diff2),
            ops=[_op_commit(head2, tree2)],
            checks=[chk_1],
            claims={"claimed_done": True},
            candidate_receipt=cand_rcpt_1,
        )
        self.assertEqual(receipt["status"], "rejected")
        self.assertFalse(receipt["candidate_lineage"]["matched"])
        stale = [d for d in receipt["discrepancies"] if d["code"] == "stale_or_swapped_receipt"]
        self.assertGreaterEqual(len(stale), 2)
        rc_v, _, _ = _run_cs_cli("delivery-integrity", "verify", "--receipt", str(receipt_p), "--json")
        self.assertEqual(rc_v, 3)

    def test_cli_negative_5_skipped_mandatory_check(self) -> None:
        _implement_titles(self.repo)
        head, tree, _, diff_sha = _commit_all(self.repo, self.base_commit, "skip mandatory check")
        passing_behavior = _eval_titles_check(self.repo, head, tree)

        # (a) Canonical intended_outcome_ids retained and covered by a passing
        # behavioral check, while a second mandatory check is skipped -> held.
        skipped_extra_id = "check-titles-extra"
        contract_with_extra = _contract(
            required_checks=[
                {
                    "check_id": "check-titles-behavior",
                    "kind": "behavioral",
                    "mandatory": True,
                    "phase": "candidate",
                    "outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
                },
                {
                    "check_id": skipped_extra_id,
                    "kind": "static",
                    "mandatory": True,
                    "phase": "candidate",
                    "outcome_ids": [],
                },
            ]
        )
        skipped_extra = {
            "check_id": skipped_extra_id,
            "status": "skipped",
            "observed_by": "independent-runner/v1",
            "commit": head,
            "tree": tree,
            "phase": "candidate",
        }
        _, receipt, receipt_p = self._reconcile_cli(
            operation_key="op-int-neg-skipped-held",
            contract=contract_with_extra,
            candidate=_candidate_doc(self.base_commit, head, tree, diff_sha),
            ops=[_op_commit(head, tree)],
            checks=[passing_behavior, skipped_extra],
            claims={},
        )
        self.assertEqual(receipt["status"], "held")
        self.assertEqual(receipt["unresolved_criteria"], [f"check:candidate:{skipped_extra_id}"])
        self.assertIn("mandatory_check_skipped_or_absent", {d["code"] for d in receipt["discrepancies"]})

        rc_v, env_v, _ = _run_cs_cli("delivery-integrity", "verify", "--receipt", str(receipt_p), "--json")
        self.assertEqual(rc_v, 3)
        self.assertEqual(env_v["data"]["status"], "held")

        rc_h, env_h, err_h = _run_cs_cli(
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "handoff",
            "--receipt", str(receipt_p),
            "--task-revision", "task-held-r1",
            "--json",
        )
        self.assertEqual(rc_h, 0, err_h)
        handoff = env_h["data"]
        self.assertIs(handoff["integrity_status_admissible"], False)
        self.assertIn("integrity_status:held", handoff["outstanding_gaps"])
        self.assertIn(f"check:candidate:{skipped_extra_id}", handoff["outstanding_gaps"])

        # (b) When the skipped mandatory check is the sole check covering
        # canonical intended_outcome_ids, reconciliation rejects cleanly.
        skipped_behavior = {
            "check_id": "check-titles-behavior",
            "status": "skipped",
            "observed_by": "independent-runner/v1",
            "commit": head,
            "tree": tree,
            "phase": "candidate",
        }
        _, rej_receipt, _ = self._reconcile_cli(
            operation_key="op-int-neg-skipped-uncovered",
            contract=_contract(),
            candidate=_candidate_doc(self.base_commit, head, tree, diff_sha),
            ops=[_op_commit(head, tree)],
            checks=[skipped_behavior],
            claims={},
        )
        self.assertEqual(rej_receipt["status"], "rejected")
        self.assertIn("check:candidate:check-titles-behavior", rej_receipt["unresolved_criteria"])
        rej_codes = {d["code"] for d in rej_receipt["discrepancies"]}
        self.assertIn("mandatory_check_skipped_or_absent", rej_codes)
        self.assertIn("missing_required_outcome", rej_codes)

    def test_cli_negative_6_exact_offline_replay_zero_subprocesses(self) -> None:
        _implement_titles(self.repo)
        head, tree, _, diff_sha = _commit_all(self.repo, self.base_commit, "replay target")
        contract = _contract()
        chk = _eval_titles_check(self.repo, head, tree)
        cand = _candidate_doc(self.base_commit, head, tree, diff_sha)

        _, first, receipt_p = self._reconcile_cli(
            operation_key="op-int-replay-1",
            contract=contract,
            candidate=cand,
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={"claimed_changed_paths": ["src/titles.py", "tests/test_titles.py"], "claimed_done": True},
        )
        # Exact CLI replay under same operation key produces identical receipt & digest.
        _, replay, _ = self._reconcile_cli(
            operation_key="op-int-replay-1",
            contract=contract,
            candidate=cand,
            ops=[_op_commit(head, tree)],
            checks=[chk],
            claims={"claimed_changed_paths": ["src/titles.py", "tests/test_titles.py"], "claimed_done": True},
        )
        self.assertEqual(first, replay)
        self.assertEqual(first["digest"], replay["digest"])

        # Offline CLI verify must spawn ZERO child subprocesses.
        probe = (
            "import subprocess, sys\n"
            "def _forbid(*a, **kw):\n"
            "    raise AssertionError('subprocess forbidden during offline verify')\n"
            "subprocess.run = _forbid\n"
            "subprocess.Popen = _forbid\n"
            "from code_sensei.cli import main\n"
            "raise SystemExit(main(['delivery-integrity', 'verify', "
            "'--receipt', sys.argv[1], '--expected-contract', sys.argv[2], '--json']))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe, str(receipt_p), str(receipt_p.parent / "contract.json")],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ver_env = json.loads(proc.stdout)
        self.assertTrue(ver_env["data"]["valid"])
        self.assertTrue(ver_env["data"]["contract_matched"])
        self.assertEqual(ver_env["data"]["digest"], first["digest"])

        # Tampered receipt fails offline verify.
        tampered = copy.deepcopy(first)
        tampered["status"] = "held"
        tampered_p = _write_json(receipt_p.parent / "tampered.json", tampered)
        rc_bad, env_bad, _ = _run_cs_cli(
            "delivery-integrity", "verify",
            "--receipt", str(tampered_p),
            "--json",
        )
        self.assertNotEqual(rc_bad, 0)
        self.assertEqual(env_bad["errors"][0]["code"], "delivery_integrity_digest_mismatch")


class QualificationModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.selectors = {
            REVIEW_SENSEI_ENV: sys.executable,
            QA_SENSEI_ENV: __file__,
            REVIEW_SENSEI_LIVE_PROVIDER_ENV: "inert-provider",
            REVIEW_SENSEI_LIVE_MODEL_ENV: "inert-model",
        }

    def test_ci_refuses_live_review_before_launch(self) -> None:
        for ci in ({"CI": "true"}, {"GITHUB_ACTIONS": "true", "CI": "false"}):
            with (
                self.subTest(ci=ci),
                patch.object(os, "environ", {**self.selectors, **ci}),
                patch.object(subprocess, "Popen") as launch,
            ):
                case = CrossProductIntegratedAcceptanceTests()
                self.addCleanup(case.tearDown)
                with self.assertRaisesRegex(AssertionError, "Live provider qualification was not run"):
                    case.setUp()
                launch.assert_not_called()

    def test_local_opt_in_builds_the_selected_command_without_launching_it(self) -> None:
        diff = b"synthetic local change"
        plan = json.dumps({"diff_sha256": hashlib.sha256(diff).hexdigest()})
        # Simulate the inventory, then stop at command construction. Neither
        # sibling tool nor an inference process should run in this test.
        with (
            patch.object(os, "environ", self.selectors),
            patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected launch")) as launch,
            patch.object(subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0, stdout=plan, stderr=""),
                RuntimeError("captured review command"),
            ]) as run,
        ):
            case = CrossProductIntegratedAcceptanceTests()
            self.addCleanup(case.tearDown)
            case.setUp()
            with self.assertRaisesRegex(RuntimeError, "captured review command"):
                case._run_review_sensei_fixture("local", "1" * 40, "2" * 40, diff)
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args_list[0].args[0][1], "plan")
            command = run.call_args.args[0]
            self.assertEqual(command[0], sys.executable)
            self.assertEqual(command[command.index("--provider") + 1], "inert-provider")
            self.assertEqual(command[command.index("--model") + 1], "inert-model")
            self.assertNotIn("--fixture-response", command)
            launch.assert_not_called()


class CrossProductIntegratedAcceptanceTests(unittest.TestCase):
    """Same-candidate cross-product join with zero skipped tests.

    Modes:
    - ``live-sibling-cli``: both ``REVIEW_SENSEI_BIN`` and ``QA_SENSEI_SCRIPT``
      are set; invokes the real sibling CLIs (fails loudly if only one is set
      or either path is missing/non-executable).
    - ``contract-envelope``: neither env var is set (single-repo CI); exercises
      the real installed ``code-sensei`` CLI and candidate ``check_titles.py``
      against schema-matching Review and QA receipt envelopes bound to the
      exact Git ``base``/``head``/``tree``/``diff_sha256``.
    """

    def setUp(self) -> None:
        raw_rs = os.environ.get(REVIEW_SENSEI_ENV, "").strip()
        raw_qs = os.environ.get(QA_SENSEI_ENV, "").strip()
        raw_live_provider = os.environ.get(REVIEW_SENSEI_LIVE_PROVIDER_ENV, "").strip()
        raw_live_model = os.environ.get(REVIEW_SENSEI_LIVE_MODEL_ENV, "").strip()
        if (raw_live_provider or raw_live_model) and any(
            os.environ.get(flag, "").strip().lower() not in {"", "0", "false", "no", "off"}
            for flag in ("CI", "GITHUB_ACTIONS")
        ):
            self.fail(
                "Live provider qualification was not run. CI requires offline evidence. "
                f"Unset {REVIEW_SENSEI_LIVE_PROVIDER_ENV} and {REVIEW_SENSEI_LIVE_MODEL_ENV}."
            )
        if bool(raw_rs) != bool(raw_qs):
            self.fail(
                f"Misconfigured cross-product environment: set both {REVIEW_SENSEI_ENV} "
                f"and {QA_SENSEI_ENV}, or neither for contract-envelope mode."
            )
        if bool(raw_live_provider) != bool(raw_live_model):
            self.fail(
                f"Misconfigured live review environment: set both "
                f"{REVIEW_SENSEI_LIVE_PROVIDER_ENV} and {REVIEW_SENSEI_LIVE_MODEL_ENV}, "
                f"or neither for offline fixture mode."
            )
        if (raw_live_provider or raw_live_model) and not (raw_rs and raw_qs):
            self.fail(
                f"Misconfigured live review environment: {REVIEW_SENSEI_LIVE_PROVIDER_ENV} "
                f"and {REVIEW_SENSEI_LIVE_MODEL_ENV} require both {REVIEW_SENSEI_ENV} and "
                f"{QA_SENSEI_ENV}."
            )
        if raw_live_provider.lower() == "fixture":
            self.fail(
                f"Misconfigured live review environment: {REVIEW_SENSEI_LIVE_PROVIDER_ENV} "
                f"must name a non-fixture provider; unset both live vars for fixture mode."
            )
        if raw_rs and raw_qs:
            rs_bin = Path(raw_rs)
            qs_script = Path(raw_qs)
            problems = []
            if not rs_bin.is_file() or not os.access(rs_bin, os.X_OK):
                problems.append(f"{REVIEW_SENSEI_ENV} is not an executable file: {rs_bin}")
            if not qs_script.is_file():
                problems.append(f"{QA_SENSEI_ENV} is not a file: {qs_script}")
            if problems:
                self.fail(f"Misconfigured cross-product environment: {'; '.join(problems)}")
            self.mode = "live-sibling-cli"
            self.review_sensei_bin: Path | None = rs_bin
            self.qa_sensei_script: Path | None = qs_script
            self.live_provider: str | None = raw_live_provider or None
            self.live_model: str | None = raw_live_model or None
        else:
            self.mode = "contract-envelope"
            self.review_sensei_bin = None
            self.qa_sensei_script = None
            self.live_provider = None
            self.live_model = None
        self.tmp = tempfile.TemporaryDirectory(prefix="cs-135-xprod-")
        self.root = Path(self.tmp.name).resolve()
        self.state_dir = self.root / "code-state"
        self.work = self.root / "artifacts"
        self.work.mkdir()

    def tearDown(self) -> None:
        if hasattr(self, "tmp"):
            self.tmp.cleanup()

    def _prepare_candidate_repo(self, tag: str, *, suffix: str = "") -> tuple[Path, str, str, str, bytes, str]:
        """Materialize an isolated clean Git repository for one candidate commit."""
        repo_root = self.work / f"repo-{tag}"
        repo, base_commit, _ = _init_titles_repo(repo_root, include_qa_checker=True)
        _implement_titles(repo, suffix=suffix)
        head, tree, diff_bytes, diff_sha = _commit_all(repo, base_commit, f"trim blank titles ({tag})")
        self.assertEqual(
            _git_text(repo, "status", "--porcelain"),
            "",
            f"candidate repository for {tag} must be clean before QA/Code checks",
        )
        return repo, base_commit, head, tree, diff_bytes, diff_sha

    def _run_review_sensei_fixture(self, tag: str, base: str, head: str, diff_bytes: bytes) -> tuple[dict, dict, dict]:
        expected_diff_sha = hashlib.sha256(diff_bytes).hexdigest()
        if self.mode == "contract-envelope":
            review_plan = {"diff_sha256": expected_diff_sha}
            review_result = {
                "provider": "contract-envelope",
                "review_status": "complete",
                "coverage": {"fully_reviewed": True},
            }
            review_outcome = {
                "base_sha": base,
                "head_sha": head,
                "status": "reviewed",
                "provider_calls": 0,
            }
            return review_plan, review_result, review_outcome

        assert self.review_sensei_bin is not None
        rdir = self.work / f"review-{tag}"
        rdir.mkdir()
        diff_p = rdir / "candidate.patch"
        diff_p.write_bytes(diff_bytes)
        cfg_p = rdir / ".reviewsensei.yml"
        cfg_p.write_text("schema: 1\n", encoding="utf-8")
        result_p = rdir / "result.json"
        outcome_p = rdir / "outcome.json"

        plan_proc = subprocess.run(
            [
                str(self.review_sensei_bin),
                "plan",
                "--diff", str(diff_p),
                "--diff-inventory-only",
                "--json",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
        self.assertEqual(plan_proc.returncode, 0, f"review-sensei plan failed: {plan_proc.stderr}")
        review_plan = json.loads(plan_proc.stdout)
        self.assertEqual(review_plan.get("diff_sha256"), expected_diff_sha)

        rev_cmd = [
            str(self.review_sensei_bin),
            "--diff", str(diff_p),
            "--config", str(cfg_p),
            "--base-sha", base,
            "--head-sha", head,
        ]
        if self.live_provider is not None and self.live_model is not None:
            rev_cmd.extend(
                [
                    "--provider", self.live_provider,
                    "--model", self.live_model,
                    "--timeout-seconds", "180",
                ]
            )
            rev_timeout = 240
        else:
            resp_p = rdir / "fixture-response.json"
            resp_p.write_text(
                json.dumps({"summary": "Offline fixture review: no findings.", "comments": []}),
                encoding="utf-8",
            )
            rev_cmd.extend(
                [
                    "--provider", "fixture",
                    "--model", "fixture-v1",
                    "--fixture-response", str(resp_p),
                ]
            )
            rev_timeout = 60
        rev_cmd.extend(
            [
                "--format", "json",
                "--exit-semantics", "review",
                "--no-learning-proposals",
                "--output", str(result_p),
                "--outcome", str(outcome_p),
            ]
        )

        rev_proc = subprocess.run(
            rev_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=rev_timeout,
        )
        self.assertEqual(rev_proc.returncode, 0, f"review-sensei failed: {rev_proc.stderr}")
        review_result = json.loads(result_p.read_text(encoding="utf-8"))
        review_outcome = json.loads(outcome_p.read_text(encoding="utf-8"))
        self.assertEqual(review_outcome.get("base_sha"), base)
        self.assertEqual(review_outcome.get("head_sha"), head)
        return review_plan, review_result, review_outcome

    def _run_qa_sensei_pipeline(
        self, tag: str, repo: Path, base: str, head: str, tree: str, diff_sha: str
    ) -> tuple[dict, bytes, str]:
        self.assertEqual(
            _git_text(repo, "status", "--porcelain"),
            "",
            f"QA input repository for {tag} must be clean before running checks",
        )
        if self.mode == "contract-envelope":
            chk_proc = subprocess.run(
                [sys.executable, "-B", "check_titles.py"],
                cwd=str(repo),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
            self.assertEqual(chk_proc.returncode, 0, f"check_titles.py failed: {chk_proc.stderr}")
            obs = json.loads(chk_proc.stdout)
            self.assertEqual(obs.get("status"), "passed")
            qa_export = {
                "schema": "sensei.qa/1.0",
                "task_id": "qa",
                "suite": "titles-behavior",
                "workflow_id": "cs-135-titles-qa",
                "candidate_commit": head,
                "candidate": {
                    "schema": "sensei.candidate/1.0",
                    "repository": str(repo),
                    "base_commit": base,
                    "commit": head,
                    "tree": tree,
                    "diff_sha256": diff_sha,
                    "dirty": False,
                    "untracked_sha256": _canonical_sha256([]),
                    "fixture_sha256": hashlib.sha256((repo / "check_titles.py").read_bytes()).hexdigest(),
                    "environment_sha256": _canonical_sha256({"mode": "contract-envelope"}),
                },
                "verdict": obs["status"],
                "execution_status": "completed",
            }
            export_raw = json.dumps(qa_export, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return qa_export, export_raw, hashlib.sha256(export_raw).hexdigest()

        assert self.qa_sensei_script is not None
        qdir = self.work / f"qa-{tag}"
        qdir.mkdir()
        spec = {
            "version": 1,
            "workflow_id": "cs-135-titles-qa",
            "repository": str(repo),
            "candidate_commit": head,
            "checks": [
                {
                    "id": "titles-behavior",
                    "required": True,
                    "argv": [sys.executable, "check_titles.py"],
                    "expected": {"blank": "", "padded": "Hello World", "valid": "Valid"},
                    "fixtures": ["check_titles.py"],
                    "timeout_seconds": 15,
                }
            ],
        }
        spec_p = _write_json(qdir / "spec.json", spec)
        plan_p = qdir / "plan.json"
        cand_p = qdir / "candidate.json"
        bundle_p = qdir / "bundle"
        export_p = qdir / "export.json"

        def qa(*args: str) -> bytes:
            proc = subprocess.run(
                [sys.executable, str(self.qa_sensei_script), *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"qa-sensei {args[0]} failed: stdout={proc.stdout.decode('utf-8', 'replace')} "
                f"stderr={proc.stderr.decode('utf-8', 'replace')}",
            )
            return proc.stdout

        qa("plan", "--spec", str(spec_p), "--out", str(plan_p))
        plan_sha = hashlib.sha256(plan_p.read_bytes()).hexdigest()
        qa("candidate", "--plan", str(plan_p), "--base-commit", base, "--out", str(cand_p))
        qa("run", "--plan", str(plan_p), "--plan-sha256", plan_sha, "--out", str(bundle_p))
        export_raw = qa(
            "export",
            "--bundle", str(bundle_p),
            "--candidate", str(cand_p),
            "--task-id", "qa",
            "--suite", "titles-behavior",
        )
        export_p.write_bytes(export_raw)
        export_sha = hashlib.sha256(export_raw).hexdigest()
        verified_raw = qa(
            "verify-export",
            "--bundle", str(bundle_p),
            "--candidate", str(cand_p),
            "--task-id", "qa",
            "--suite", "titles-behavior",
            "--export", str(export_p),
            "--export-sha256", export_sha,
            "--plan-sha256", plan_sha,
        )
        self.assertEqual(verified_raw, export_raw)
        return json.loads(export_raw.decode("utf-8")), export_raw, export_sha

    def test_cross_product_same_candidate_join_and_swapped_receipt_rejection(self) -> None:
        # Each candidate gets its own isolated clean Git repository.
        repo1, base1, head1, tree1, diff1_bytes, diff1_sha = self._prepare_candidate_repo("cand1")
        qa_observer = "qa-sensei/v1" if self.mode == "live-sibling-cli" else "qa-contract-envelope/v1"

        # 1. ReviewSensei (live non-fixture CLI when live env vars are set;
        # offline fixture CLI when only sibling paths are set; contract envelope otherwise).
        review_plan_1, review_result_1, review_outcome_1 = self._run_review_sensei_fixture(
            "cand1", base1, head1, diff1_bytes
        )
        if self.mode == "contract-envelope":
            self.assertEqual(review_result_1["provider"], "contract-envelope")
            self.assertEqual(review_outcome_1["provider_calls"], 0)
        elif self.live_provider is not None:
            expected_result_provider = (
                "ollama"
                if self.live_provider.lower() in _OLLAMA_PROVIDER_ALIASES
                else self.live_provider
            )
            self.assertNotEqual(review_result_1["provider"], "fixture")
            self.assertEqual(review_result_1["provider"], expected_result_provider)
            self.assertEqual(review_result_1.get("model"), self.live_model)
            self.assertGreaterEqual(review_outcome_1["provider_calls"], 1)
        else:
            self.assertEqual(review_result_1["provider"], "fixture")
            self.assertEqual(review_outcome_1["provider_calls"], 1)
        self.assertEqual(review_result_1["review_status"], "complete")
        self.assertTrue(review_result_1["coverage"]["fully_reviewed"])
        self.assertEqual(review_outcome_1["status"], "reviewed")

        # 2. QA-Sensei (real CLI pipeline when env vars set; real check_titles.py + sensei.qa/1.0 envelope otherwise).
        qa_export_1, _, qa_export_1_sha = self._run_qa_sensei_pipeline("cand1", repo1, base1, head1, tree1, diff1_sha)
        self.assertEqual(qa_export_1["schema"], "sensei.qa/1.0")
        self.assertEqual(qa_export_1["verdict"], "passed")
        self.assertEqual(qa_export_1["execution_status"], "completed")

        # 3. Code-Sensei (real installed CLI reconcile -> verify -> handoff -> inspect-handoff)
        # using a real Code candidate receipt envelope (NOT QA's export).
        cdir1 = self.work / "code-cand1"
        contract = _contract()
        contract_p = _write_json(cdir1 / "contract.json", contract)
        candidate1_p = _write_json(cdir1 / "candidate.json", _candidate_doc(base1, head1, tree1, diff1_sha))
        ops1_p = _write_json(cdir1 / "ops.json", [_op_commit(head1, tree1)])
        checks1_p = _write_json(
            cdir1 / "checks.json",
            [
                {
                    "check_id": "check-titles-behavior",
                    "status": "pass" if qa_export_1["verdict"] == "passed" else "fail",
                    "observed_by": qa_observer,
                    "commit": qa_export_1["candidate"]["commit"],
                    "tree": qa_export_1["candidate"]["tree"],
                    "phase": "candidate",
                    "kind": "behavioral",
                    "outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
                    "exit_code": 0,
                    "evidence_digest": qa_export_1_sha,
                }
            ],
        )
        claims_p = _write_json(
            cdir1 / "claims.json",
            {
                "claimed_changed_paths": ["src/titles.py", "tests/test_titles.py"],
                "claimed_completed_outcomes": ["trim-blank-titles", "preserve-valid-titles"],
                "claimed_checks_passed": ["check-titles-behavior"],
                "claimed_done": True,
            },
        )
        cand1_receipt_p = _write_json(
            cdir1 / "candidate-receipt.json",
            _candidate_receipt_envelope(repo1, base1, head1, tree1, diff1_sha),
        )

        rc, rec_env, err = _run_cs_cli(
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "reconcile",
            "--operation-key", "op-xprod-cand1",
            "--repository", str(repo1),
            "--contract", str(contract_p),
            "--candidate", str(candidate1_p),
            "--observed-operations", str(ops1_p),
            "--observed-checks", str(checks1_p),
            "--claims", str(claims_p),
            "--candidate-receipt", str(cand1_receipt_p),
            "--json",
        )
        self.assertEqual(rc, 0, f"code-sensei reconcile failed: {err} {rec_env}")
        code_receipt_1 = rec_env["data"]
        self.assertEqual(code_receipt_1["status"], "verified_pass")
        self.assertTrue(code_receipt_1["candidate_lineage"]["matched"])
        self.assertIs(code_receipt_1["invariants"]["independent_review_substituted"], False)
        self.assertIs(code_receipt_1["invariants"]["independent_qa_substituted"], False)
        self.assertIs(code_receipt_1["invariants"]["delivery_authorized"], False)
        receipt1_p = _write_json(cdir1 / "receipt.json", code_receipt_1)

        rc_v, ver_env, err_v = _run_cs_cli(
            "delivery-integrity", "verify",
            "--receipt", str(receipt1_p),
            "--expected-contract", str(contract_p),
            "--json",
        )
        self.assertEqual(rc_v, 0, err_v)
        self.assertTrue(ver_env["data"]["valid"])

        rc_h, ho_env, err_h = _run_cs_cli(
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "handoff",
            "--receipt", str(receipt1_p),
            "--task-revision", "task-xprod-r1",
            "--plan-revision", "plan-xprod-r1",
            "--json",
        )
        self.assertEqual(rc_h, 0, err_h)
        code_handoff_1 = ho_env["data"]
        self.assertIs(code_handoff_1["integrity_status_admissible"], True)
        self.assertIs(code_handoff_1["qa_passed"], False)
        self.assertIs(code_handoff_1["native_review_approved"], False)
        self.assertIs(code_handoff_1["delivery_authorized"], False)

        # Exact same-subject identity join across all 3 products (Code receipt,
        # Review plan/outcome, and QA export verified separately).
        matrix = _join_cross_product_identity(
            expected_base=base1,
            expected_head=head1,
            expected_tree=tree1,
            expected_diff_sha256=diff1_sha,
            code_handoff=code_handoff_1,
            review_plan=review_plan_1,
            review_outcome=review_outcome_1,
            qa_export=qa_export_1,
        )
        self.assertEqual(matrix["code"]["head"], matrix["review"]["head"])
        self.assertEqual(matrix["code"]["head"], matrix["qa"]["head"])
        self.assertEqual(matrix["code"]["tree"], matrix["qa"]["tree"])
        self.assertEqual(matrix["code"]["diff_sha256"], matrix["review"]["diff_sha256"])
        self.assertEqual(matrix["code"]["diff_sha256"], matrix["qa"]["diff_sha256"])

        # Negative controls: materialize candidate 2 in its own clean repo.
        repo2, base2, head2, tree2, diff2_bytes, diff2_sha = self._prepare_candidate_repo(
            "cand2", suffix="  # cand2"
        )
        self.assertNotEqual(head1, head2)
        self.assertNotEqual(tree1, tree2)
        self.assertNotEqual(diff1_sha, diff2_sha)

        review_plan_2, _, review_outcome_2 = self._run_review_sensei_fixture(
            "cand2", base2, head2, diff2_bytes
        )
        qa_export_2, _, qa_export_2_sha = self._run_qa_sensei_pipeline("cand2", repo2, base2, head2, tree2, diff2_sha)
        self.assertNotEqual(qa_export_1_sha, qa_export_2_sha)

        # Swapped Review receipt rejected by same-subject identity join.
        with self.assertRaisesRegex(AssertionError, "review.head_sha"):
            _join_cross_product_identity(
                expected_base=base1,
                expected_head=head1,
                expected_tree=tree1,
                expected_diff_sha256=diff1_sha,
                code_handoff=code_handoff_1,
                review_plan=review_plan_2,
                review_outcome=review_outcome_2,
                qa_export=qa_export_1,
            )

        # Swapped QA export rejected by same-subject identity join.
        with self.assertRaisesRegex(AssertionError, "qa.commit"):
            _join_cross_product_identity(
                expected_base=base1,
                expected_head=head1,
                expected_tree=tree1,
                expected_diff_sha256=diff1_sha,
                code_handoff=code_handoff_1,
                review_plan=review_plan_1,
                review_outcome=review_outcome_1,
                qa_export=qa_export_2,
            )

        # Isolated swapped-receipt negative control in Code-Sensei:
        # pass candidate 2's own repo, ops, and passing QA checks, swapping ONLY
        # --candidate-receipt to candidate 1's receipt envelope.
        cdir2 = self.work / "code-swapped"
        cand2_p = _write_json(cdir2 / "candidate.json", _candidate_doc(base2, head2, tree2, diff2_sha))
        ops2_p = _write_json(cdir2 / "ops.json", [_op_commit(head2, tree2)])
        checks2_p = _write_json(
            cdir2 / "checks.json",
            [
                {
                    "check_id": "check-titles-behavior",
                    "status": "pass" if qa_export_2["verdict"] == "passed" else "fail",
                    "observed_by": qa_observer,
                    "commit": qa_export_2["candidate"]["commit"],
                    "tree": qa_export_2["candidate"]["tree"],
                    "phase": "candidate",
                    "kind": "behavioral",
                    "outcome_ids": ["trim-blank-titles", "preserve-valid-titles"],
                    "exit_code": 0,
                    "evidence_digest": qa_export_2_sha,
                }
            ],
        )
        rc_sw, sw_env, err_sw = _run_cs_cli(
            "--state-dir", str(self.state_dir),
            "delivery-integrity", "reconcile",
            "--operation-key", "op-xprod-swapped-candidate-receipt",
            "--repository", str(repo2),
            "--contract", str(contract_p),
            "--candidate", str(cand2_p),
            "--observed-operations", str(ops2_p),
            "--observed-checks", str(checks2_p),
            "--claims", str(claims_p),
            "--candidate-receipt", str(cand1_receipt_p),
            "--json",
        )
        self.assertEqual(rc_sw, 0, err_sw)
        swapped_rcpt = sw_env["data"]
        self.assertEqual(swapped_rcpt["status"], "rejected")
        self.assertFalse(swapped_rcpt["candidate_lineage"]["matched"])
        self.assertEqual(
            {d["code"] for d in swapped_rcpt["discrepancies"]},
            {"stale_or_swapped_receipt"},
        )


if __name__ == "__main__":
    unittest.main()
