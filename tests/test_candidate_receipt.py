"""A frozen Git candidate must contain the exact configured proposal."""
import hashlib
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import test_local_provider_runtime as runtime_controls
from code_sensei import local_provider_runtime as owner
from code_sensei.errors import CodeSenseiError
from code_sensei.provider_evidence import retained_proposal
from code_sensei.validation import canonical_bytes, digest
from code_sensei.workspace import git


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
        with self.assertRaises(CodeSenseiError) as caught:
            self.receipt(run_id=self.native_run["run_id"])
        self.assertEqual(caught.exception.code, "candidate_proposal_mismatch")
        (self.repo / "other.txt").write_text("extra\n")
        self.base.git("add", "other.txt")
        self.base.git("commit", "-m", "Wider candidate")
        with self.assertRaises(CodeSenseiError) as caught:
            self.receipt(run_id=self.native_run["run_id"])
        self.assertEqual(caught.exception.code, "candidate_proposal_mismatch")

    def test_local_review_requires_a_native_run_but_a_reference_candidate_does_not(self):
        with self.assertRaises(CodeSenseiError) as caught:
            self.receipt(local_review_digest="c" * 64)
        self.assertEqual((caught.exception.code, caught.exception.exit_code), ("candidate_review_mismatch", 3))
        self.assertEqual(self.receipt()["reason_codes"], ["implementation_run_not_observed"])

    def test_retained_claim_requires_the_exact_consumed_intent_and_plan(self):
        store, record = self.service._store, self.native_run
        key = "configured-provider-claim:" + record["intent_digest"]
        claim = store.setting(key)
        for changed in ({}, {"format": claim["format"]}, claim | {"plan_digest": "0" * 64},
                        claim | {"intent_digest": "0" * 64}, claim | {"reserved_controller_submissions": True}):
            with self.subTest(changed=changed):
                store.set_setting(key, changed)
                with self.assertRaises(CodeSenseiError) as caught:
                    retained_proposal(store, record["run_id"])
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("provider_claim_mismatch", "uncertain"))

    def test_inline_response_must_exist_fit_its_budget_and_bind_to_the_plan(self):
        store, record = self.service._store, self.native_run
        observed = record["observation"]
        inline = observed["structured_result"]
        for change, code in (
            ({k: v for k, v in observed.items() if k != "structured_result"}, "provider_result_incomplete"),
            (observed | {"structured_result": inline | {"bundle_digest": "0" * 64}}, "provider_artifact_invalid"),
            (observed | {"structured_result": inline | {"changes": {"new.py": "a" * 65536 + "\n"}}},
             "provider_artifact_invalid"),
            (observed | {"requested_model": "other-fixture-model"}, "provider_result_mismatch"),
            (observed | {"protocol_errors": ["fixture_warning"]}, "provider_result_mismatch"),
        ):
            # Publish an ordinary-shaped synthetic owner event; no provider is invoked.
            record = owner._event(store, record, Path(record["output"]), "proposal_ready", observation=change)
            with self.subTest(code=code), self.assertRaises(CodeSenseiError) as caught:
                retained_proposal(store, record["run_id"])
            self.assertEqual(caught.exception.code, code)

    def test_native_event_handle_is_exact_and_missing_original_is_a_store_error(self):
        store, record = self.service._store, self.native_run
        with patch.object(store, "setting", wraps=store.setting) as reading:
            _, _, _, original = retained_proposal(store, record["run_id"])
        # Do not use one SQLite event's bytes with another read's observation.
        self.assertEqual(sum(c.args == ("provider-run:" + record["run_id"],) for c in reading.call_args_list), 1)
        handle = original["native_event"]
        for incomplete in ({}, handle | {"bytes": handle["bytes"] + 1}, handle | {"sha256": "0" * 64},
                           handle | {"redaction_version": "1"}):
            with self.subTest(incomplete=incomplete), self.assertRaises(CodeSenseiError) as caught:
                retained_proposal(store, record["run_id"], native_event=incomplete)
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("provider_event_mismatch", "uncertain"))
        with patch.object(store, "get_blob", side_effect=CodeSenseiError("blob_missing", "Fixture missing.", exit_code=70)):
            with self.assertRaises(CodeSenseiError) as caught:
                retained_proposal(store, record["run_id"], native_event=handle)
        self.assertEqual((caught.exception.code, caught.exception.exit_code), ("blob_missing", 70))

    def test_referenced_postimage_above_input_limit_and_exact_deletion(self):
        from code_sensei.local_provider_contract import ProviderLimits
        from code_sensei.local_provider_tasks import MAX_FILE_BYTES

        text = "x" * MAX_FILE_BYTES + "\n"
        base = self.base.git("rev-parse", "HEAD")
        self.base.configure("codex", format="configured-provider-profile/4", native_roots={},
                            limits=ProviderLimits(max_proposal_bytes=524288).to_dict())
        request = self.base.request(base_commit=base, writable_paths=["large.txt", "reference.txt"], read_paths=[])

        def process(config, prepared, invocation, **kwargs):
            result = self.base.process(config, prepared, invocation, **kwargs)
            Path(prepared["result_file"]).write_bytes(canonical_bytes({
                "bundle_digest": prepared["bundle_digest"], "changes": {"large.txt": text, "reference.txt": None}}))
            return result

        with patch.object(owner, "_process", side_effect=process):
            run = self.service.run_provider("codex", request=request, output=str(self.base.root / "custom-output"))
        self.assertIn("structured_result_reference", run["observation"])
        self.base.git("apply", "--index", run["proposal_path"])
        self.base.git("commit", "-m", "Apply a bounded large fixture and a deletion")
        candidate = self.shared(base)
        self.assertEqual(self.receipt(candidate=candidate, run_id=run["run_id"])["state"], "candidate_observed")
        # Git does not track read/write permission bits or ignored leftovers.
        (self.repo / "large.txt").chmod(0o600)
        with self.assertRaises(CodeSenseiError) as mode:
            self.receipt(candidate=candidate, run_id=run["run_id"])
        self.assertEqual(mode.exception.code, "candidate_proposal_mismatch")
        (self.repo / "large.txt").chmod(0o644)
        (self.repo / ".git" / "info" / "exclude").write_text("/reference.txt\n")
        (self.repo / "reference.txt").write_text("Local leftover.\n")
        with self.assertRaises(CodeSenseiError) as absent:
            self.receipt(candidate=candidate, run_id=run["run_id"])
        self.assertEqual(absent.exception.code, "candidate_proposal_mismatch")

    def test_changed_patch_and_dirty_worktree_refuse(self):
        candidate = self.shared()
        self.base.git("update-index", "--assume-unchanged", "new.py")
        (self.repo / "new.py").write_text("different\n")
        with self.assertRaises(CodeSenseiError):
            self.receipt(candidate=candidate, run_id=self.native_run["run_id"])
        (self.repo / "new.py").write_text("answer = 42\n")
        patch_file = Path(self.native_run["proposal_path"])
        patch_file.chmod(0o600)
        patch_file.write_bytes(b"changed bytes\n")
        with self.assertRaises(CodeSenseiError):
            self.receipt(candidate=candidate, run_id=self.native_run["run_id"])
        with patch.object(owner, "run") as called, self.assertRaises(CodeSenseiError):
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
        with self.assertRaises(CodeSenseiError) as invalid:
            self.receipt()
        self.assertEqual((invalid.exception.code, invalid.exception.exit_code), ("unsupported_git_path", 3))

        with patch.object(owner, "_process", side_effect=self.base.process):
            run = self.service.run_provider("antigravity", request=self.base.request(base_commit=base))
        self.base.git("apply", "--index", run["proposal_path"])
        self.base.git("update-index", "--force-remove", "--", name)
        self.base.git("commit", "-m", "Apply the fixture proposal and remove the extra path")
        with self.assertRaises(CodeSenseiError) as mismatch:
            self.receipt(candidate=self.shared(base), run_id=run["run_id"])
        self.assertEqual((mismatch.exception.code, mismatch.exception.exit_code), ("candidate_proposal_mismatch", 3))

    def test_missing_pinned_base_is_a_candidate_mismatch(self):
        with self.assertRaises(CodeSenseiError) as mismatch:
            self.receipt(candidate=self.shared() | {"base_commit": "0" * 40})
        self.assertEqual((mismatch.exception.code, mismatch.exception.exit_code), ("candidate_source_mismatch", 3))

    def test_completed_key_survives_candidate_commit_and_rejects_changed_request(self):
        with patch.object(owner, "run") as called:
            recovered = self.service.run_provider("antigravity", request=self.base.request(), operation_key="inventory-fix")
            self.assertEqual(recovered, self.native_run)
            self.assertEqual(self.service.provider_operation("antigravity", request=self.base.request(),
                                                             operation_key="inventory-fix"), recovered)
            with self.assertRaises(CodeSenseiError) as conflict:
                self.service.run_provider("antigravity", request=self.base.request(task="Different request."),
                                          operation_key="inventory-fix")
            self.assertEqual(conflict.exception.code, "operation_key_conflict")
        called.assert_not_called()
        self.assertEqual(self.base.claims(), 1)

    def test_lookup_refuses_resealed_conflicts_without_submitting_or_recording(self):
        store = self.service._store
        name = "configured-provider-operation:inventory-fix"
        original = store.setting(name)
        for delta in ({"operation_key": "different"}, {"deadline_ms": True}, {"run_id": "other"},
                      {"configuration_digest": "a" * 64}, {"plan_digest": "b" * 64}, {"extra": 0}):
            with self.subTest(field=next(iter(delta))):
                row = original | delta
                row["digest"] = digest(row)
                store.set_setting(name, row)
                with (patch.object(owner, "run", side_effect=AssertionError("new provider work")),
                      patch.object(store, "put_blob", side_effect=AssertionError("new evidence")),
                      self.assertRaises(CodeSenseiError) as conflict):
                    self.service.provider_operation("antigravity", request=self.base.request(),
                                                    operation_key="inventory-fix")
                self.assertEqual(conflict.exception.code, "provider_history_conflict")
                self.assertEqual(conflict.exception.effect_outcome, "uncertain")
                self.assertEqual(store.setting(name), row)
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
        from code_sensei.store import Store
        from code_sensei.trial_control import register_trial_document
        from code_sensei.trial_review import TrialReviewEvidence, observe_review
        from code_sensei.candidate_receipt import receipt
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


@unittest.skipUnless(os.name == "posix", "POSIX Muse receipt fixture")
class MuseCandidateReceiptTests(unittest.TestCase):
    def test_saved_muse_proposal_is_bound_without_redispatch_and_tampering_refuses(self):
        import test_muse_experimental as muse_controls
        from code_sensei import supervised_pilot

        fixture = muse_controls.ExperimentalMuseTests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        repo = fixture.root / "product"
        repo.mkdir()
        def g(*args):
            return git(repo, *args)
        g("init")
        g("config", "user.name", "Receipt Fixture")
        g("config", "user.email", "fixture@example.invalid")
        g("config", "commit.gpgsign", "false")
        g("commit", "--allow-empty", "-m", "Earlier unrelated base")
        earlier_base = g("rev-parse", "HEAD")
        (repo / "greeting.txt").write_text("hello\n")
        g("add", "greeting.txt")
        g("commit", "-m", "Base")
        base = g("rev-parse", "HEAD")
        fixture.bundle = fixture.root / "bound-bundle"
        supervised_pilot.prepare(muse_controls.request() | {"base_commit": base}, output=str(fixture.bundle))
        _, fixture.manifest = supervised_pilot._bundle(str(fixture.bundle))
        fixture.configure()
        run = fixture.run_fixture()
        g("apply", "--index", run["proposal_path"])
        g("commit", "-m", "Apply exact proposal")
        def shared(selected_base=base):
            head = g("rev-parse", "HEAD")
            diff = git(repo, "diff", "--no-ext-diff", "--no-textconv", "--binary", selected_base, head, "--", binary=True)
            return {"schema": "sensei.candidate/1.0", "repository": str(repo), "base_commit": selected_base,
                    "commit": head, "tree": g("rev-parse", "HEAD^{tree}"), "diff_sha256": hashlib.sha256(diff).hexdigest(),
                    "dirty": False, "untracked_sha256": hashlib.sha256(b"[]").hexdigest(),
                    "fixture_sha256": "a" * 64, "environment_sha256": "b" * 64}
        def receipt(selected_base=base):
            return fixture.service.candidate_receipt(repository=repo, candidate=shared(selected_base), run_id=run["run_id"])
        result = receipt()
        self.assertEqual(receipt(), result)
        self.assertEqual(len(fixture.calls), 1)
        self.assertEqual(result["implementation"]["qualification"], "experimental_proposal")
        self.assertFalse(result["independently_accepted"])
        for field, wrong in (("tree", "0" * 40), ("diff_sha256", "0" * 64),
                             ("commit", earlier_base), ("repository", str(fixture.root))):
            with self.subTest(candidate_field=field), self.assertRaises(CodeSenseiError) as caught:
                fixture.service.candidate_receipt(repository=repo, candidate=shared() | {field: wrong},
                                                  run_id=run["run_id"])
            self.assertEqual(caught.exception.code, "candidate_source_mismatch")
        key = "provider-run:" + run["run_id"]
        changed = run | {"execution": run["execution"] | {"reported_effort": "changed"}}
        changed["digest"] = digest({k: v for k, v in changed.items() if k != "digest"})
        # Even a resealed setting must equal the original full terminal event.
        fixture.service._store.set_setting(key, changed)
        try:
            with self.assertRaises(CodeSenseiError) as caught:
                receipt()
            self.assertEqual(caught.exception.code, "muse_candidate_claim_mismatch")
        finally:
            fixture.service._store.set_setting(key, run)
        with self.assertRaises(CodeSenseiError) as caught:
            receipt(earlier_base)
        self.assertEqual(caught.exception.code, "candidate_proposal_mismatch")

        (repo / "extra.txt").write_text("out of scope\n")
        g("add", "extra.txt")
        g("commit", "-m", "Broaden candidate")
        try:
            with self.assertRaises(CodeSenseiError) as caught:
                receipt()
            self.assertEqual(caught.exception.code, "candidate_proposal_mismatch")
        finally:
            g("reset", "--hard", "HEAD^")

        changed = run | {"proposal_digest": "0" * 64}
        changed["digest"] = digest({k: v for k, v in changed.items() if k != "digest"})
        terminal = Path(run["output"]) / "events" / f"{run['revision']:04d}.json"
        original = terminal.read_bytes()
        terminal.chmod(0o600)
        terminal.write_bytes(canonical_bytes(changed))
        terminal.chmod(0o400)
        fixture.service._store.set_setting(key, changed)
        try:
            with self.assertRaises(CodeSenseiError) as caught:
                receipt()
            self.assertEqual(caught.exception.code, "muse_candidate_proposal_mismatch")
        finally:
            fixture.service._store.set_setting(key, run)
            terminal.chmod(0o600)
            terminal.write_bytes(original)
            terminal.chmod(0o400)

        for field in ("output", "bundle", "execution", "revision"):
            defective = {k: v for k, v in run.items() if k not in {field, "digest"}}
            defective["digest"] = digest(defective)
            fixture.service._store.set_setting(key, defective)
            try:
                with self.subTest(malformed=field), self.assertRaises(CodeSenseiError) as caught:
                    receipt()
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("muse_candidate_run_incomplete", "uncertain"))
            finally:
                fixture.service._store.set_setting(key, run)

        for replacement in (None, canonical_bytes(changed)):
            backup = terminal.with_suffix(".backup")
            terminal.rename(backup)
            try:
                if replacement is not None:
                    terminal.write_bytes(replacement)
                    terminal.chmod(0o400)
                with self.subTest(terminal_exists=replacement is not None), self.assertRaises(CodeSenseiError) as caught:
                    receipt()
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                 ("muse_candidate_claim_mismatch", "uncertain"))
            finally:
                if terminal.exists():
                    terminal.unlink()
                backup.rename(terminal)

        claim_key = "provider-claim:muse:" + run["bundle_digest"]
        claim = fixture.service._store.setting(claim_key)
        fixture.service._store.set_setting(claim_key, claim | {"run_id": "other"})
        try:
            with self.assertRaises(CodeSenseiError) as caught:
                receipt()
            self.assertEqual(caught.exception.code, "muse_candidate_claim_mismatch")
        finally:
            fixture.service._store.set_setting(claim_key, claim)

        (repo / "greeting.txt").write_text("different length and content\n")
        g("commit", "-am", "Unapproved postimage")
        try:
            with self.assertRaises(CodeSenseiError) as caught:
                receipt()
            self.assertEqual(caught.exception.code, "candidate_proposal_mismatch")
        finally:
            g("reset", "--hard", "HEAD^")

        g("update-index", "--chmod=+x", "greeting.txt")
        (repo / "greeting.txt").chmod(0o755)
        g("commit", "-m", "Unapproved mode change")
        with self.assertRaisesRegex(CodeSenseiError, "retained evidence") as caught:
            receipt()
        self.assertEqual(caught.exception.code, "candidate_proposal_mismatch")
        g("reset", "--hard", "HEAD^")
        patch_file = Path(run["proposal_path"])
        patch_file.chmod(0o600)
        original_patch = patch_file.read_bytes()
        different_proposal = original_patch.replace(b"+hello world\n", b"+hello from another proposal\n")
        self.assertNotEqual(different_proposal, original_patch)
        patch_file.write_bytes(different_proposal)
        patch_file.chmod(0o400)
        with self.assertRaises(CodeSenseiError) as caught:
            receipt()
        self.assertEqual(caught.exception.code, "muse_candidate_proposal_mismatch")


    def test_retained_muse_deletion_requires_the_file_to_be_absent(self):
        import json
        import test_muse_experimental as muse_controls
        from code_sensei import supervised_pilot

        fixture = muse_controls.ExperimentalMuseTests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        repo = fixture.root / "delete-product"
        repo.mkdir()
        def g(*args, **kwargs):
            return git(repo, *args, **kwargs)
        g("init")
        g("config", "user.name", "Receipt Fixture")
        g("config", "user.email", "fixture@example.invalid")
        g("config", "commit.gpgsign", "false")
        original = repo / "greeting.txt"
        original.write_text("hello\n")
        (repo / ".gitignore").write_text("greeting.txt\n")
        g("add", ".gitignore")
        g("add", "-f", "greeting.txt")
        g("commit", "-m", "Tracked base")
        base = g("rev-parse", "HEAD")
        fixture.bundle = fixture.root / "delete-bundle"
        supervised_pilot.prepare(muse_controls.request() | {"base_commit": base, "task": "Replace the greeting file.",
                                 "files": {"greeting.txt": "hello\n", "created.txt": None}},
                                 output=str(fixture.bundle))
        _, fixture.manifest = supervised_pilot._bundle(str(fixture.bundle))
        fixture.configure()
        process = fixture.process
        def deletion(argv, **options):
            result = process(argv, **options)
            session = argv[argv.index("--session-id") + 1]
            result.stdout = muse_controls.native_output(session, json.dumps({
                "bundle_digest": fixture.manifest["digest"], "changes": {"greeting.txt": None, "created.txt": "replacement\n"}}))
            return result
        with patch.object(fixture, "process", side_effect=deletion):
            run = fixture.run_fixture()
        g("apply", "--index", run["proposal_path"])
        g("commit", "-m", "Apply deletion")
        head = g("rev-parse", "HEAD")
        diff = g("diff", "--no-ext-diff", "--no-textconv", "--binary", base, head, "--", binary=True)
        candidate = {"schema": "sensei.candidate/1.0", "repository": str(repo), "base_commit": base,
                     "commit": head, "tree": g("rev-parse", "HEAD^{tree}"), "diff_sha256": hashlib.sha256(diff).hexdigest(),
                     "dirty": False, "untracked_sha256": hashlib.sha256(b"[]").hexdigest(),
                     "fixture_sha256": "a" * 64, "environment_sha256": "b" * 64}
        self.assertFalse(original.exists())
        self.assertEqual(fixture.service.candidate_receipt(repository=repo, candidate=candidate,
                         run_id=run["run_id"])["state"], "candidate_observed")
        original.write_text("ignored physical leftover\n")
        with self.assertRaises(CodeSenseiError):
            fixture.service.candidate_receipt(repository=repo, candidate=candidate, run_id=run["run_id"])
        original.unlink()
        created = repo / "created.txt"
        created.chmod(0o755)
        g("update-index", "--chmod=+x", "created.txt")
        g("commit", "-m", "Unapproved executable addition")
        head = g("rev-parse", "HEAD")
        diff = g("diff", "--no-ext-diff", "--no-textconv", "--binary", base, head, "--", binary=True)
        executable_candidate = candidate | {"commit": head, "tree": g("rev-parse", "HEAD^{tree}"),
                                             "diff_sha256": hashlib.sha256(diff).hexdigest()}
        with self.assertRaises(CodeSenseiError) as caught:
            fixture.service.candidate_receipt(repository=repo, candidate=executable_candidate, run_id=run["run_id"])
        self.assertEqual(caught.exception.code, "muse_executable_add_unsupported")
