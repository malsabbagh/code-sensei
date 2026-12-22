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
from unittest.mock import patch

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
from code_sensei.validation import canonical_bytes, digest, seal
from helpers import ServiceFixture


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


def _unowned_legacy_review(store: Store, frozen: dict) -> tuple[str, str, str]:
    """The old receipt-only fixture was never output from the released reviewer."""
    result_bytes = canonical_bytes({
        "summary": "ok",
        "commit": frozen["commit"],
        "diff_sha256": frozen["diff_sha256"],
    })
    outcome_bytes = canonical_bytes({"exit_code": 0})
    result_sha = store.put_blob(result_bytes, media_type="application/json")["sha256"]
    outcome_sha = store.put_blob(outcome_bytes, media_type="application/json")["sha256"]
    receipt = {
        "schema": "sensei.review/1.0",
        "request_sha256": "a" * 64,
        "candidate": {
            "base_sha": frozen["base_commit"],
            "merge_base_sha": frozen["base_commit"],
            "head_sha": frozen["commit"],
            "diff_sha256": frozen["diff_sha256"],
        },
        "policy_sha256": frozen["policy_sha256"],
        "inventory_sha256": "b" * 64,
        "result_sha256": result_sha,
        "outcome_sha256": outcome_sha,
        "exit_code": 0,
        "coverage_complete": True,
        "covered_paths": list(frozen["changed_paths"]),
        "covered_hunks": 1,
        "findings": [],
        "verification": {
            "status": "verified",
            "decisions_sha256": "c" * 64,
            "unresolved_blocking": 0,
        },
        "verdict": "approved",
        "obligations": [],
        "publication_status": "not_requested",
        "effect_certainty": "none",
        "recovery_state": "none",
    }
    receipt_sha = store.put_blob(canonical_bytes(receipt), media_type="application/json")["sha256"]
    return receipt_sha, result_sha, outcome_sha


def _settle_req(
    frozen: dict,
    *,
    receipt_sha: str = "1" * 64,
    result_sha: str = "2" * 64,
    outcome_sha: str = "3" * 64,
    target: str | None = None,
    coverage_complete: bool = True,
    blocking: int = 0,
    paths: list[str] | None = None,
    covered_hunks: int = 1,
) -> dict:
    return {
        "run_id": frozen["run_id"],
        "operation_key": frozen["operation_key"],
        "frozen_sha256": frozen["frozen_sha256"],
        "base_commit": frozen["base_commit"],
        "commit": frozen["commit"],
        "diff_sha256": frozen["diff_sha256"],
        "story_id": frozen["story_id"],
        "review": {
            "review_receipt_sha256": receipt_sha,
            "result_sha256": result_sha,
            "outcome_sha256": outcome_sha,
            "settlement_target": target if target is not None else f"journal:{frozen['story_id']}:review_candidate",
            "coverage_complete": coverage_complete,
            "unresolved_blocking_findings": blocking,
            "verdict": "approved",
            "covered_paths": paths if paths is not None else list(frozen["changed_paths"]),
            "covered_hunks": covered_hunks,
        },
    }


class OwnedReviewTests(ServiceFixture, unittest.TestCase):
    """Exercise settlement offline. The released CLI has separate tests in test_review_preflight."""

    def _fixture_review(self, diff, subject, *, expected_config_digest, qualification, **kwargs):
        from code_sensei.integrations.review_install import RELEASE, WHEEL_SHA256
        from code_sensei.integrations.reviewsensei import ReviewReceipt, diff_inventory
        from test_live_handoff_and_projections import _make_envelope_bundle

        paths, hunks = diff_inventory(diff)
        inventory = {"schema_version": "1.0", "diff_sha256": _sha(diff), "paths": paths,
                     "hunks": [{"index": i, "path": path} for i, path in hunks]}
        self.bundle = _make_envelope_bundle(base_sha=subject["base_commit"], head_sha=subject["candidate_commit"],
            raw_diff=diff, inventory=inventory, provider="fixture", model="fixture-v1", mode="fixture",
            policy_sha256=self.policy)
        originals = (self.bundle["result_bytes"], self.bundle["outcome_bytes"], canonical_bytes(inventory))
        artifacts = tuple({"sha256": _sha(raw), "bytes": len(raw), "redaction_version": "private-v1",
                           "media_type": "application/json"} for raw in originals)
        return ReviewReceipt(invocation_id=str(uuid.uuid4()), executable_sha256=_sha(self.executable.read_bytes()),
            version=RELEASE, wheel_sha256=WHEEL_SHA256, provider="fixture", config_digest=expected_config_digest,
            subject=subject, qualification=qualification, result=json.loads(originals[0]), outcome=json.loads(originals[1]),
            duration_ms=1, output_bytes=sum(map(len, originals)), artifacts=artifacts, originals=originals)

    def test_only_current_matching_verifier_acceptance_can_settle(self):
        from code_sensei.integrations.reviewsensei import ReviewSenseiAdapter
        from code_sensei.requirement_handoff import _owned_review, _verify_retained_review

        key = "offline-story"
        store = self.service._store
        spec = self.spec()
        config = Path(__file__).parent / "fixtures/reviewsensei/approved.yml"
        spec["review"]["config_digest"] = _sha(config.read_bytes())
        spec["extensions"]["code-sensei:requirement-story"] = {
            "workflow_id": "wf-notes-81", "story_id": "S1", "handoff_id": "H-S1", "operation_key": key}
        run, spec = self.submit(seal("task-spec", spec))
        rid = run["run_id"]
        self.policy = digest(spec["review"])
        admit_requirement_handoff(store, _admit_req(self.repo, self.base, run_id=rid, op_key=key) | {
            "task_id": spec["task_id"], "policy_sha256": self.policy, "criteria": ["addition"],
            "allowed_paths": ["arithmetic.py"], "developer_checks": ["unit"]})
        self.start(run)
        blocked = self.wait(rid)
        self.assertIn("required_review_missing", {b["code"] for b in blocked["blockers"]})

        # Only the external reviewer is simulated. The core runs the check and issues its own decision.
        with (patch("code_sensei.workflow.installed_review"),
              patch.object(ReviewSenseiAdapter, "review", side_effect=self._fixture_review)):
            self.service.configure_review(config, executable=self.executable, fixture_response=config.with_name("clean.json"))
            accepted = self.service.verify(rid, operation_key="fixture-review", expected_revision=blocked["revision"])
        self.assertEqual(accepted["state"], "accepted", accepted["blockers"])
        decision = store.detail("acceptances", accepted["acceptance_id"])
        records = [store.detail("evidence", eid) for eid in decision["evidence_ids"]]
        check, = (row for row in records if row["type"] == "command")
        candidate = accepted["candidate"]
        freeze = _freeze_req(rid, key, candidate["commit"], candidate["tree"], "offline-proposal")
        freeze["developer_check_results"][0].update(check_id="unit", evidence_sha256=check["artifacts"][0]["sha256"])
        frozen = freeze_requirement_handoff(store, freeze)
        envelope = self.bundle["request_envelope"]
        envelope["task_context_sha256"] = spec["digest"]
        self.bundle["result_envelope"]["request_sha256"] = _sha(canonical_bytes(envelope))
        result = canonical_bytes(self.bundle["result_envelope"])
        imported = self.service.import_review_envelope(**self.bundle, import_key=key, allow_legacy_fixture=True,
            request_envelope_bytes=canonical_bytes(envelope), result_envelope_bytes=result)
        request = _settle_req(frozen, receipt_sha=_sha(result), result_sha=imported["result_sha256"],
            outcome_sha=imported["outcome_sha256"], covered_hunks=imported["covered_hunks"])
        request["review"]["import_key"] = key

        for field, value, expected in (
            ("tree", "0" * 40, "review_subject_mismatch"),
            ("diff_sha256", "0" * 64, "review_subject_mismatch"),
            ("policy_sha256", "0" * 64, "review_policy_mismatch"),
        ):
            with self.subTest(frozen_field=field):
                with self.assertRaises(CodeSenseiError) as changed_subject:
                    _verify_retained_review(store, frozen | {field: value}, request["review"],
                                            request["review"]["settlement_target"])
                self.assertEqual(changed_subject.exception.code, expected)

        # A fresh verification keeps older run history outside the current acceptance.
        self.assertLess(set(decision["evidence_ids"]), set(accepted["evidence_ids"]))
        without_check = [eid for eid in accepted["evidence_ids"] if eid != check["evidence_id"]]
        for field, value in (("acceptance_id", None), ("evidence_ids", without_check)):
            with self.subTest(field=field), patch.object(store, "run", return_value=accepted | {field: value}):
                with self.assertRaises(CodeSenseiError) as missing:
                    settle_requirement_handoff(store, request)
                self.assertEqual(missing.exception.code, "review_producer_unobserved")

        detail = store.detail
        expanded = sorted([*decision["evidence_ids"], str(uuid.uuid4())])
        unrelated = seal("acceptance", decision | {"evidence_ids": expanded, "evidence_set_digest": digest(expanded)})

        def expanded_decision(table, identity):
            if table == "acceptances" and identity == decision["acceptance_id"]:
                return unrelated
            if table == "evidence":
                self.assertIn(identity, accepted["evidence_ids"])
            return detail(table, identity)

        with patch.object(store, "detail", side_effect=expanded_decision):
            with self.assertRaises(CodeSenseiError) as unowned:
                settle_requirement_handoff(store, request)
            self.assertEqual(unowned.exception.code, "review_producer_unobserved")

        attempt = detail("attempts", check["attempt_id"])
        other_workspace = attempt["workspace"] | {"repository_identity": "0" * 64}

        def different_checkout(table, identity):
            if table == "attempts" and identity == attempt["attempt_id"]:
                return attempt | {"workspace": other_workspace}
            return detail(table, identity)

        with patch.object(store, "detail", side_effect=different_checkout):
            with self.assertRaises(CodeSenseiError) as replaced:
                settle_requirement_handoff(store, request)
            self.assertEqual(replaced.exception.code, "review_subject_mismatch")

        for kind, field, value, expected in (
            ("acceptance", "acceptance_id", str(uuid.uuid4()), "review_producer_unobserved"),
            ("acceptance", "evidence_set_digest", "0" * 64, "review_producer_unobserved"),
            ("acceptance", "qualification", "production", "review_producer_unobserved"),
            ("acceptance", "spec_digest", "0" * 64, "review_subject_mismatch"),
            ("acceptance", "policy_digest", "0" * 64, "review_policy_mismatch"),
            ("evidence", "evidence_id", str(uuid.uuid4()), "review_producer_unobserved"),
            ("evidence", "run_id", str(uuid.uuid4()), "review_producer_unobserved"),
            ("evidence", "attempt_id", str(uuid.uuid4()), "review_producer_unobserved"),
            ("evidence", "spec_digest", "0" * 64, "review_producer_unobserved"),
        ):
            table, identity = ("acceptances", decision["acceptance_id"]) if kind == "acceptance" else (
                "evidence", check["evidence_id"])
            changed = seal(kind, detail(table, identity) | {field: value})

            def read(name, key, *, target=(table, identity), replacement=changed):
                return replacement if (name, key) == target else detail(name, key)

            with self.subTest(kind=kind, field=field), patch.object(store, "detail", side_effect=read):
                with self.assertRaises(CodeSenseiError) as refused:
                    settle_requirement_handoff(store, request)
                self.assertEqual(refused.exception.code, expected)

        # A valid import receipt cannot authorize settlement without all five retained files.
        diff_file = store.blob_root / imported["diff_sha256"]
        saved = diff_file.rename(self.root / "offline-diff")
        try:
            with self.assertRaises(CodeSenseiError) as lost:
                settle_requirement_handoff(store, request)
            self.assertEqual(lost.exception.code, "review_evidence_missing")
        finally:
            saved.rename(diff_file)

        raw = {"result": self.bundle["result_bytes"], "outcome": self.bundle["outcome_bytes"]}
        for field in ("criteria", "allowed_paths", "developer_checks"):
            with self.subTest(field=field):
                with self.assertRaises(CodeSenseiError) as scope:
                    _owned_review(store, frozen | {field: ["other"]}, raw, envelope)
                self.assertEqual(scope.exception.code, "review_scope_mismatch")
        self.assertEqual(read_requirement_handoff(store, run_id=rid)["state"], "candidate_observed")
        settled = settle_requirement_handoff(store, request)
        self.assertEqual((settled["state"], settled["independently_accepted"], settled["replayed"]),
                         ("accepted", True, False))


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

                # Partial Review and unbound review dicts refused.
                with self.assertRaises(CodeSenseiError):
                    settle_requirement_handoff(s1, _settle_req(f1, coverage_complete=False))
                with self.assertRaises(CodeSenseiError) as unbound_err:
                    settle_requirement_handoff(s1, _settle_req(f1))
                self.assertEqual(unbound_err.exception.code, "review_import_unobserved")

                # Duplicate covered_paths refused.
                dup_paths = list(f1["changed_paths"]) + list(f1["changed_paths"])
                with self.assertRaises(CodeSenseiError) as dup_err:
                    settle_requirement_handoff(s1, _settle_req(f1, paths=dup_paths))
                self.assertEqual(dup_err.exception.code, "review_coverage_mismatch")

                # Historical hand-built blobs have neither a validated originals link nor an owned Review.
                # Both legitimate candidates remain frozen; neither can self-issue independent approval.
                for st, fr in ((s1, f1), (s2, f2)):
                    envelope, result, outcome = _unowned_legacy_review(st, fr)
                    with self.assertRaises(CodeSenseiError) as unowned:
                        settle_requirement_handoff(st, _settle_req(fr, receipt_sha=envelope,
                            result_sha=result, outcome_sha=outcome))
                    self.assertEqual(unowned.exception.code, "review_import_unobserved")
                    self.assertFalse(read_requirement_handoff(st, run_id=fr["run_id"])["independently_accepted"])
                self.assertEqual(a2["submissions"], 0)
            finally:
                s1.close()
                s2.close()

            # Restart does not turn a missing verified source into acceptance.
            reopened = Store(root / "s1")
            try:
                rec = read_requirement_handoff(reopened, run_id=r1)
                self.assertEqual((rec["state"], rec["submissions"]), ("candidate_observed", 1))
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

                # Overbroad '.' in allowed_paths and unknown limits keys refused at admission.
                dot_req = _admit_req(repo, base, run_id=str(uuid.uuid4()), op_key="op-dot")
                dot_req["allowed_paths"] = ["."]
                with self.assertRaises(CodeSenseiError) as err:
                    admit_requirement_handoff(store, dot_req)
                self.assertEqual(err.exception.code, "requirement_handoff_invalid")

                extra_lim = _admit_req(repo, base, run_id=str(uuid.uuid4()), op_key="op-lim")
                extra_lim["limits"] = {"max_submissions": 1, "timeout_seconds": 999}
                with self.assertRaises(CodeSenseiError) as err:
                    admit_requirement_handoff(store, extra_lim)
                self.assertEqual(err.exception.code, "requirement_handoff_invalid")

                # Reset to base and test failing developer check consumes the attempt budget durably.
                _git(repo, "reset", "--hard", base)
                c_ok, t_ok, _ = _commit_file(repo, "src/store.py", "class Store:\n    v = 2\n")
                r_chk = str(uuid.uuid4())
                admit_requirement_handoff(store, _admit_req(repo, base, run_id=r_chk, op_key="op-chk"))
                with self.assertRaises(CodeSenseiError) as err:
                    freeze_requirement_handoff(store, _freeze_req(r_chk, "op-chk", c_ok, t_ok, "p-chk", passed=False))
                self.assertEqual(err.exception.code, "developer_check_failed")
                self.assertEqual(read_requirement_handoff(store, run_id=r_chk)["submissions"], 1)

                # Retrying freeze against a different commit under the same attempt budget must be refused.
                c_alt, t_alt, _ = _commit_file(repo, "src/store.py", "class Store:\n    v = 3\n", msg="retry alt")
                with self.assertRaises(CodeSenseiError) as err:
                    freeze_requirement_handoff(store, _freeze_req(r_chk, "op-chk", c_alt, t_alt, "p-alt", passed=True))
                self.assertEqual(err.exception.code, "submission_limit_exceeded")

                # Changed model_profile refused cleanly on its own run.
                r_prof = str(uuid.uuid4())
                admit_requirement_handoff(store, _admit_req(repo, base, run_id=r_prof, op_key="op-prof"))
                with self.assertRaises(CodeSenseiError) as err:
                    freeze_requirement_handoff(store, _freeze_req(r_prof, "op-prof", c_ok, t_ok, "p-prof", profile=_model_profile(model="other")))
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
