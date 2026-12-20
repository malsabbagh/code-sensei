"""Acceptance tests for Code #101 requirement-driven handoff without preselected hashes."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from code_sensei.errors import CodeSenseiError
from code_sensei.requirement_handoff import (
    POLICY_SCHEMA,
    PROFILE_SCHEMA,
    admit_requirement_handoff,
    freeze_requirement_handoff,
    read_requirement_handoff,
    requirement_policy,
    settle_requirement_handoff,
)
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "GIT_AUTHOR_NAME": "Req Test",
            "GIT_AUTHOR_EMAIL": "req@example.invalid",
            "GIT_COMMITTER_NAME": "Req Test",
            "GIT_COMMITTER_EMAIL": "req@example.invalid",
            "GIT_AUTHOR_DATE": "2026-12-20T00:00:00+00:00",
            "GIT_COMMITTER_DATE": "2026-12-20T00:00:00+00:00",
        },
    ).stdout.strip()


def _init_repo(root: Path, name: str = "repo") -> tuple[Path, str]:
    repo = root / name
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "store.py").write_text("class Store:\n    pass\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base O")
    return repo, _git(repo, "rev-parse", "HEAD")


def _commit_file(repo: Path, rel: str, content: str, msg: str = "impl") -> tuple[str, str, str]:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _git(repo, "add", rel)
    _git(repo, "commit", "-m", msg)
    commit = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", f"{commit}^{{tree}}")
    diff = subprocess.run(
        ["git", "-C", str(repo), "diff", "--no-ext-diff", "--no-textconv", "--binary", "HEAD~1", commit, "--"],
        capture_output=True, check=True,
    ).stdout
    return commit, tree, _sha(diff)


def _model_profile(*, provider: str = "local-fixture", model: str = "fixture-v1") -> dict:
    return {"provider": provider, "model": model, "tool_profile": "editor/1", "route_mode": "deterministic_local"}


def _admit_req(repo: Path, base: str, *, run_id: str, op_key: str, story_id: str = "S1") -> dict:
    return {
        "run_id": run_id,
        "operation_key": op_key,
        "workflow_id": "wf-notes-81",
        "story_id": story_id,
        "story_revision": 1,
        "task_id": f"task-{story_id}",
        "handoff_id": f"H-{story_id}",
        "repository": str(repo.resolve()),
        "base_commit": base,
        "allowed_paths": ["src/store.py", "src/sqlite_store.py"],
        "criteria": ["C-store"],
        "permitted_effects": ["write_allowed_paths", "local_test"],
        "developer_checks": ["CHK-store-unit"],
        "policy_sha256": "a" * 64,
        "authority_refs": ["auth:behavior:1", "auth:impl:1"],
        "model_profile": _model_profile(),
        "limits": {"max_submissions": 1},
        "evidence_mode": "fixture",
    }


def _freeze_req(run_id: str, op_key: str, commit: str, tree: str, proposal_seed: str, *, passed: bool = True, profile: dict | None = None) -> dict:
    return {
        "run_id": run_id,
        "operation_key": op_key,
        "commit": commit,
        "proposal_sha256": _sha(proposal_seed.encode("utf-8")),
        "model_profile": profile or _model_profile(),
        "developer_check_results": [{
            "check_id": "CHK-store-unit",
            "passed": passed,
            "evidence_sha256": _sha(f"chk:{run_id}:{commit}".encode("utf-8")),
            "run_id": run_id,
            "commit": commit,
            "tree": tree,
        }],
    }


def _settle_req(frozen: dict, *, target: str | None = None, coverage_complete: bool = True, blocking: int = 0, paths: list[str] | None = None) -> dict:
    return {
        "run_id": frozen["run_id"],
        "operation_key": frozen["operation_key"],
        "frozen_sha256": frozen["frozen_sha256"],
        "base_commit": frozen["base_commit"],
        "commit": frozen["commit"],
        "diff_sha256": frozen["diff_sha256"],
        "story_id": frozen["story_id"],
        "review": {
            "review_receipt_sha256": "1" * 64,
            "result_sha256": "2" * 64,
            "outcome_sha256": "3" * 64,
            "settlement_target": target if target is not None else f"journal:{frozen['story_id']}:review_candidate",
            "coverage_complete": coverage_complete,
            "unresolved_blocking_findings": blocking,
            "verdict": "approved",
            "covered_paths": paths if paths is not None else list(frozen["changed_paths"]),
            "covered_hunks": 1,
        },
    }


class RequirementHandoffTests(unittest.TestCase):
    def test_two_different_valid_implementations_and_cross_swap_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo1, base1 = _init_repo(root, "repo1")
            repo2, base2 = _init_repo(root, "repo2")
            c1, t1, _ = _commit_file(repo1, "src/sqlite_store.py", "def save(x):\n    return ('impl1', x)\n")
            c2, t2, _ = _commit_file(repo2, "src/sqlite_store.py", "def save(x):\n    return ('impl2', str(x))\n")
            r1, r2 = str(uuid.uuid4()), str(uuid.uuid4())
            s1, s2 = Store(root / "s1"), Store(root / "s2")
            try:
                a1 = admit_requirement_handoff(s1, _admit_req(repo1, base1, run_id=r1, op_key="op-1"))
                a2 = admit_requirement_handoff(s2, _admit_req(repo2, base2, run_id=r2, op_key="op-2"))
                self.assertEqual(a1["state"], "admitted")
                self.assertFalse(a1["preselected_hashes"])
                self.assertEqual(a1["submissions"], 0)

                f1 = freeze_requirement_handoff(s1, _freeze_req(r1, "op-1", c1, t1, "proposal-1"))
                f2 = freeze_requirement_handoff(s2, _freeze_req(r2, "op-2", c2, t2, "proposal-2"))
                self.assertEqual((f1["state"], f1["submissions"], f1["publication"]), ("candidate_observed", 1, None))
                self.assertNotEqual(f1["observed_postimages"], f2["observed_postimages"])
                self.assertNotEqual(f1["proposal_sha256"], f1["diff_sha256"])

                # Swapped candidate/review/run_id between r1 and r2 must be refused.
                with self.assertRaises(CodeSenseiError):
                    settle_requirement_handoff(s1, _settle_req(f2))
                bad_target = _settle_req(f1)
                bad_target["review"]["settlement_target"] = "journal:F-save:review_candidate"
                with self.assertRaises(CodeSenseiError) as scope_err:
                    settle_requirement_handoff(s1, bad_target)
                self.assertEqual(scope_err.exception.code, "review_scope_mismatch")

                # Partial Review refused.
                with self.assertRaises(CodeSenseiError):
                    settle_requirement_handoff(s1, _settle_req(f1, coverage_complete=False))

                # Both settle independently; exact replay returns original decision with zero inference.
                st1 = settle_requirement_handoff(s1, _settle_req(f1))
                st2 = settle_requirement_handoff(s2, _settle_req(f2))
                self.assertTrue(st1["independently_accepted"] and st2["independently_accepted"])
                rep = settle_requirement_handoff(s1, _settle_req(f1))
                self.assertTrue(rep["replayed"])
                self.assertEqual(rep["frozen_sha256"], f1["frozen_sha256"])
                self.assertEqual(a2["submissions"], 0)
            finally:
                s1.close()
                s2.close()

            # Restart recovery reads back exact accepted state without rebuilding.
            reopened = Store(root / "s1")
            try:
                rec = read_requirement_handoff(reopened, run_id=r1)
                self.assertEqual((rec["state"], rec["submissions"]), ("accepted", 1))
            finally:
                reopened.close()

    def test_refusal_matrix_and_zero_dispatch_admission(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            try:
                # Preselected hashes / answer patch refused at admission with 0 dispatches.
                for forbidden_key in ("expectations", "answer_patch", "expected_hashes"):
                    req = _admit_req(repo, base, run_id=str(uuid.uuid4()), op_key=f"op-{forbidden_key}")
                    req[forbidden_key] = {"x": "1"}
                    with self.assertRaises(CodeSenseiError) as err:
                        admit_requirement_handoff(store, req)
                    self.assertEqual(err.exception.code, "preselected_hashes_forbidden")

                # Stale base refused at admission.
                with self.assertRaises(CodeSenseiError) as err:
                    admit_requirement_handoff(store, _admit_req(repo, "0" * 40, run_id=str(uuid.uuid4()), op_key="op-stale"))
                self.assertEqual(err.exception.code, "stale_base")

                # Unauthorized edit outside allowed_paths refused at freeze.
                r_unauth = str(uuid.uuid4())
                admit_requirement_handoff(store, _admit_req(repo, base, run_id=r_unauth, op_key="op-unauth"))
                c_unauth, t_unauth, _ = _commit_file(repo, "other/file.py", "X = 1\n")
                with self.assertRaises(CodeSenseiError) as err:
                    freeze_requirement_handoff(store, _freeze_req(r_unauth, "op-unauth", c_unauth, t_unauth, "p-unauth"))
                self.assertEqual(err.exception.code, "unauthorized_edit")

                # Reset to base and test failing developer check + changed model profile + deletion.
                _git(repo, "reset", "--hard", base)
                c_ok, t_ok, _ = _commit_file(repo, "src/store.py", "class Store:\n    v = 2\n")
                r_chk = str(uuid.uuid4())
                admit_requirement_handoff(store, _admit_req(repo, base, run_id=r_chk, op_key="op-chk"))
                with self.assertRaises(CodeSenseiError) as err:
                    freeze_requirement_handoff(store, _freeze_req(r_chk, "op-chk", c_ok, t_ok, "p-chk", passed=False))
                self.assertEqual(err.exception.code, "developer_check_failed")
                with self.assertRaises(CodeSenseiError) as err:
                    freeze_requirement_handoff(store, _freeze_req(r_chk, "op-chk", c_ok, t_ok, "p-chk", profile=_model_profile(model="other")))
                self.assertEqual(err.exception.code, "model_profile_changed")

                _git(repo, "reset", "--hard", base)
                _git(repo, "rm", "src/store.py")
                _git(repo, "commit", "-m", "delete disallowed")
                c_del = _git(repo, "rev-parse", "HEAD")
                t_del = _git(repo, "rev-parse", f"{c_del}^{{tree}}")
                r_del = str(uuid.uuid4())
                admit_requirement_handoff(store, _admit_req(repo, base, run_id=r_del, op_key="op-del"))
                with self.assertRaises(CodeSenseiError) as err:
                    freeze_requirement_handoff(store, _freeze_req(r_del, "op-del", c_del, t_del, "p-del"))
                self.assertEqual(err.exception.code, "unsupported_file_operation")
            finally:
                store.close()

    def test_cli_policy_and_round_trip(self) -> None:
        pol = requirement_policy()
        self.assertEqual((pol["schema"], pol["profile"], pol["preselected_hashes"]), (POLICY_SCHEMA, PROFILE_SCHEMA, False))
        p_out = subprocess.run([sys.executable, "-m", "code_sensei", "requirement-handoff-policy", "--json"], capture_output=True, text=True, check=False)
        self.assertEqual(p_out.returncode, 0, p_out.stderr or p_out.stdout)
        self.assertFalse(json.loads(p_out.stdout)["data"]["preselected_hashes"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            commit, tree, _ = _commit_file(repo, "src/sqlite_store.py", "OK = True\n")
            run_id = str(uuid.uuid4())
            state = root / "state"
            admit_p = root / "admit.json"
            freeze_p = root / "freeze.json"
            admit_p.write_bytes(canonical_bytes(_admit_req(repo, base, run_id=run_id, op_key="op-cli-101")))
            freeze_p.write_bytes(canonical_bytes(_freeze_req(run_id, "op-cli-101", commit, tree, "p-cli")))

            r1 = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "requirement-handoff", "admit", "--request", str(admit_p), "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(r1.returncode, 0, r1.stderr or r1.stdout)
            r2 = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "requirement-handoff", "freeze", "--request", str(freeze_p), "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(r2.returncode, 0, r2.stderr or r2.stdout)
            r3 = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "requirement-handoff", "read", "--run-id", run_id, "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(r3.returncode, 0, r3.stderr or r3.stdout)
            self.assertEqual(json.loads(r3.stdout)["data"]["state"], "candidate_observed")


if __name__ == "__main__":
    unittest.main()
