"""A frozen Git candidate must contain the exact configured proposal."""
import hashlib
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import test_local_provider_runtime as runtime_controls
from taskalong import local_provider_runtime as owner
from taskalong.errors import TaskAlongError
from taskalong.validation import canonical_bytes
from taskalong.workspace import git


@unittest.skipUnless(os.name == "posix", "POSIX configured-owner fixture")
class CandidateReceiptTests(unittest.TestCase):
    def setUp(self):
        self.base = runtime_controls.ProviderOwnerTests()
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.repo = self.base.repo
        self.service = self.base.service
        self.base.configure("antigravity")
        with patch.object(owner, "_process", side_effect=self.base.process):
            self.native_run = self.service.run_provider("antigravity", request=self.base.request(),
                                                        operation_key="inventory-fix")
        self.base.git("apply", "--index", self.native_run["proposal_path"])
        self.base.git("commit", "-m", "Apply fixture proposal after inspection")

    def shared(self, base_commit=None):
        base_commit = base_commit or self.base.base
        head = self.base.git("rev-parse", "HEAD")
        diff = git(self.repo, "diff", "--no-ext-diff", "--no-textconv", "--binary", base_commit, head, "--", binary=True)
        return {"schema": "sensei.candidate/1.0", "repository": str(self.repo), "base_commit": base_commit,
                "commit": head, "tree": self.base.git("rev-parse", "HEAD^{tree}"),
                "diff_sha256": hashlib.sha256(diff).hexdigest(), "dirty": False,
                "untracked_sha256": hashlib.sha256(b"[]").hexdigest(),
                "fixture_sha256": "a" * 64, "environment_sha256": "b" * 64}

    def receipt(self, **kwargs):
        return self.service.candidate_receipt(repository=self.repo, candidate=kwargs.pop("candidate", self.shared()),
                                              **kwargs)

    def test_native_result_and_hashes_round_trip_without_claiming_review_or_app_approval(self):
        with patch.object(owner, "run", side_effect=AssertionError("replayed provider")):
            result = self.receipt(run_id=self.native_run["run_id"])
            self.assertEqual(self.receipt(run_id=self.native_run["run_id"]), result)
        self.assertEqual(result["candidate"], self.shared())
        self.assertEqual(result["state"], "candidate_observed")
        self.assertEqual(result["implementation"]["owned_descendant_cessation"], "unknown")
        self.assertEqual(result["implementation"]["reported_model"], "synthetic-model")
        self.assertEqual(self.service._store.get_blob(result["implementation"]["native_event"]["sha256"]),
                         canonical_bytes(self.native_run))
        self.assertEqual(result["local_review"], {"status": "not_observed"})
        self.assertEqual(result["native_app_approval"], "not_observed")
        self.assertFalse(result["independently_accepted"])
        reference = self.receipt()
        self.assertEqual(reference["state"], "blocked")
        self.assertIsNone(reference["implementation"])

    def test_extra_or_different_committed_bytes_cannot_be_attributed(self):
        (self.repo / "new.py").write_text("answer = 43\n")
        self.base.git("commit", "-am", "Different candidate")
        with self.assertRaises(TaskAlongError) as caught:
            self.receipt(run_id=self.native_run["run_id"])
        self.assertEqual(caught.exception.code, "candidate_proposal_mismatch")
        (self.repo / "other.txt").write_text("extra\n")
        self.base.git("add", "other.txt")
        self.base.git("commit", "-m", "Wider candidate")
        with self.assertRaises(TaskAlongError) as caught:
            self.receipt(run_id=self.native_run["run_id"])
        self.assertEqual(caught.exception.code, "candidate_proposal_mismatch")

    def test_changed_patch_and_dirty_worktree_refuse(self):
        candidate = self.shared()
        self.base.git("update-index", "--assume-unchanged", "new.py")
        (self.repo / "new.py").write_text("different\n")
        with self.assertRaises(TaskAlongError):
            self.receipt(candidate=candidate, run_id=self.native_run["run_id"])
        (self.repo / "new.py").write_text("answer = 42\n")
        patch_file = Path(self.native_run["proposal_path"])
        patch_file.chmod(0o600)
        patch_file.write_bytes(b"changed bytes\n")
        with self.assertRaises(TaskAlongError):
            self.receipt(candidate=candidate, run_id=self.native_run["run_id"])
        with patch.object(owner, "run") as called, self.assertRaises(TaskAlongError):
            self.service.run_provider("antigravity", request=self.base.request(), operation_key="inventory-fix")
        called.assert_not_called()

    def test_non_utf8_tracked_and_deleted_names_refuse(self):
        # An index-only fixture works on filesystems that require UTF-8 names.
        name = b"label-\xff.txt"
        blob = self.base.git("rev-parse", "HEAD:reference.txt")
        self.base.git("update-index", "--add", "--cacheinfo", "100644", blob, name)
        self.base.git("update-index", "--skip-worktree", "--", name)
        (self.repo / "new.py").write_text("answer = 0\n")
        self.base.git("add", "new.py")
        self.base.git("commit", "-m", "Fixture with an index-only Git path")
        base = self.base.git("rev-parse", "HEAD")
        with self.assertRaises(TaskAlongError) as invalid:
            self.receipt()
        self.assertEqual((invalid.exception.code, invalid.exception.exit_code), ("unsupported_git_path", 3))

        with patch.object(owner, "_process", side_effect=self.base.process):
            run = self.service.run_provider("antigravity", request=self.base.request(base_commit=base))
        self.base.git("apply", "--index", run["proposal_path"])
        self.base.git("update-index", "--force-remove", "--", name)
        self.base.git("commit", "-m", "Apply the fixture proposal and remove the extra path")
        with self.assertRaises(TaskAlongError) as mismatch:
            self.receipt(candidate=self.shared(base), run_id=run["run_id"])
        self.assertEqual((mismatch.exception.code, mismatch.exception.exit_code), ("candidate_proposal_mismatch", 3))

    def test_missing_pinned_base_is_a_candidate_mismatch(self):
        with self.assertRaises(TaskAlongError) as mismatch:
            self.receipt(candidate=self.shared() | {"base_commit": "0" * 40})
        self.assertEqual((mismatch.exception.code, mismatch.exception.exit_code), ("candidate_source_mismatch", 3))

    def test_completed_key_survives_candidate_commit_and_rejects_changed_request(self):
        with patch.object(owner, "run") as called:
            recovered = self.service.run_provider("antigravity", request=self.base.request(), operation_key="inventory-fix")
            self.assertEqual(recovered, self.native_run)
            with self.assertRaises(TaskAlongError) as conflict:
                self.service.run_provider("antigravity", request=self.base.request(task="Different request."),
                                          operation_key="inventory-fix")
            self.assertEqual(conflict.exception.code, "operation_key_conflict")
        called.assert_not_called()
        self.assertEqual(self.base.claims(), 1)

    def test_key_reserved_before_registration_remains_held(self):
        request = self.base.request(base_commit=self.base.git("rev-parse", "HEAD"), task="Another request.")
        with patch.object(owner, "run", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.service.run_provider("antigravity", request=request, operation_key="interrupted")
        with patch.object(owner, "run") as called:
            held = self.service.run_provider("antigravity", request=request, operation_key="interrupted")
            self.assertEqual(held["native_state"], "unknown")
            self.assertEqual(held["blockers"][0]["code"], "provider_operation_unresolved")
            self.assertFalse(held["automatic_retry_allowed"])
        called.assert_not_called()
        self.assertEqual(self.base.claims(), 1)

    def test_local_review_reopens_originals_and_keeps_app_approval_separate(self):
        from taskalong.store import Store
        from taskalong.trial_control import register_trial_document
        from taskalong.trial_review import TrialReviewEvidence, observe_review
        from taskalong.candidate_receipt import receipt
        from test_antigravity_store import upgrade_through
        from test_trial_contracts import reviewer_schema_bytes
        from test_trial_review import generated_review

        candidate = self.shared()
        profile, _, result, outcome, process = generated_review()
        subject = {"run_id": self.native_run["run_id"], "spec_digest": self.native_run["request_digest"],
                   "base_commit": candidate["base_commit"], "candidate_commit": candidate["commit"],
                   "candidate_tree": candidate["tree"], "diff_sha256": candidate["diff_sha256"]}
        outcome.update(base_sha=subject["base_commit"], head_sha=subject["candidate_commit"])
        coverage = result["coverage"]
        coverage["enumerated_paths"] = ["new.py"]
        for entry in coverage["files"] + coverage["hunks"]:
            entry["path"] = "new.py"
        originals = {"result": canonical_bytes(result), "outcome": canonical_bytes(outcome),
                     "process": canonical_bytes(process.to_dict()), "stdout": b"", "stderr": b"",
                     "diff": git(self.repo, "diff", "--no-ext-diff", "--no-textconv", "--binary",
                                 subject["base_commit"], subject["candidate_commit"], "--", binary=True)}
        schemas = reviewer_schema_bytes()
        blobs = {hashlib.sha256(data).hexdigest(): data for data in originals.values()}
        refs = {name: {"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
                for name, data in originals.items()}
        review = observe_review(profile, subject=subject, originals=refs, evidence=TrialReviewEvidence.from_blobs(blobs),
                                schemas=schemas)
        root = self.service._store.root
        self.service.close()
        with Store.maintenance(root) as store:
            upgrade_through(store, self.base.root, 8)
            for data in (*blobs.values(), *schemas.values()):
                store.put_blob(data)
            for doc in (profile, review):
                register_trial_document(store, doc, operation_key=doc.digest)
            bound = receipt(store, repository=self.repo, candidate=candidate, run_id=subject["run_id"],
                            local_review_digest=review.digest)
            self.assertTrue(bound["local_review"]["observation_complete"])
            self.assertEqual(bound["local_review"]["observed"]["review_status"], "complete")
            self.assertEqual(bound["local_review"]["assessment"]["installation_qualification"], "unknown")
            self.assertEqual(bound["native_app_approval"], "not_observed")
            self.assertFalse(bound["independently_accepted"])
