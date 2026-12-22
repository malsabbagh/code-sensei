"""The public core must reject a changed review installation before dispatch."""
from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

from code_sensei.contracts import TaskSpec
from code_sensei.errors import CodeSenseiError
from code_sensei.integrations.review_install import WHEEL_SHA256, installed_review
from code_sensei.validation import canonical_bytes, resource_path, schema, schema_registry, seal
from helpers import ServiceFixture


class ReviewPreflightTests(ServiceFixture, unittest.TestCase):
    def test_historical_contract_can_be_read_but_never_submitted_for_new_work(self):
        for contract in ("0.8.8/v1", "0.9.4/v1"):
            spec = self.spec()
            spec["review"]["contract"] = contract
            archived = seal("task-spec", spec)
            self.assertEqual(TaskSpec.from_dict(archived).to_dict(), archived)
            with self.subTest(contract=contract), self.assertRaises(CodeSenseiError) as error:
                self.service.submit(archived, operation_key="old-policy")
            self.assertEqual(error.exception.code, "review_contract_unsupported")
            self.assertEqual(self.invocations(), [])

    def test_widened_validation_does_not_change_the_historical_schema(self):
        with resource_path("schemas/v1/task-spec.schema.json") as path:
            frozen = json.loads(path.read_bytes())
        current = self.spec()
        archived = self.spec()
        archived["review"]["contract"] = "0.8.8/v1"
        for spec in (current, seal("task-spec", archived), current):
            self.assertEqual(TaskSpec.from_dict(spec).to_dict(), spec)
            self.assertEqual(schema("task-spec"), frozen)
            self.assertEqual(schema_registry().contents(frozen["$id"]), frozen)

    def test_prior_submission_is_read_only_not_a_new_policy_admission(self):
        self._check_prior_submission("0.8.8/v1")

    def test_previous_published_contract_is_read_only_on_replay(self):
        self._check_prior_submission("0.9.4/v1")

    def _check_prior_submission(self, contract):
        spec = self.spec()
        spec["review"]["contract"] = contract
        archived = seal("task-spec", spec)
        # Seed the exact historical operation directly, before the new gate.
        prior = self.service._store.create_run(archived, "historical")
        self.run_ids.append(prior["run_id"])
        self.service.authorize(prior["run_id"], decision_digest=archived["digest"],
                               scope=["execute", "verify", "commit_candidate"], qualification="synthetic")
        before = self.service.inspect(prior["run_id"])
        self.assertEqual(self.service.submit(archived, operation_key="historical"), prior)
        with self.assertRaises(CodeSenseiError) as conflict:
            self.service.submit(self.spec(), operation_key="historical")
        self.assertEqual(conflict.exception.code, "operation_key_conflict")
        for action in (lambda: self.service.submit(archived, operation_key="new"), lambda: self.start(before)):
            with self.assertRaises(CodeSenseiError) as error:
                action()
            self.assertEqual(error.exception.code, "review_contract_unsupported")
        self.assertEqual(self.service.inspect(prior["run_id"]), before)
        self.assertEqual(self.invocations(), [])

    def test_configured_review_persists_sealed_receipt_then_all_originals(self):
        executable = os.environ.get("CODE_SENSEI_REVIEW_EXECUTABLE") or shutil.which("review-sensei")
        if not executable:
            self.skipTest("released reviewer is required in full qualification")
        fixtures = Path(__file__).parent / "fixtures/reviewsensei"
        config = self.service.configure_review(fixtures / "approved.yml", fixture_response=fixtures / "clean.json",
                                               executable=executable)
        spec = self.spec()
        spec["review"]["config_digest"] = config["config_digest"]
        run, _ = self.submit(seal("task-spec", spec))
        self.start(run)
        accepted = self.wait(run["run_id"])
        self.assertEqual(accepted["state"], "accepted", accepted["blockers"])
        store = self.service._store
        records = [store.detail("evidence", key) for key in accepted["evidence_ids"]]
        review, = (record for record in records if record["type"] == "review")
        payload = review["extensions"]["code-sensei:review"]
        self.assertEqual(payload["wheel_sha256"], WHEEL_SHA256)
        self.assertEqual(review["artifacts"][1:], payload["artifacts"])
        receipt, result, outcome, inventory = (store.get_blob(ref["sha256"]) for ref in review["artifacts"])
        self.assertEqual(receipt, canonical_bytes(payload))
        self.assertEqual(json.loads(result)["review_status"], "complete")
        self.assertEqual(json.loads(outcome)["head_sha"], accepted["candidate"]["commit"])
        self.assertEqual(json.loads(inventory)["diff_sha256"], accepted["candidate"]["diff_sha256"])

    def test_requirement_joins_actual_released_review_bytes_to_the_same_owned_fixture_run(self):
        self._qualify_requirement_review()

    def test_same_owned_native_fixture_review_cannot_settle_another_story(self):
        self._qualify_requirement_review(admitted_story="other-story")

    def test_same_git_objects_in_another_worktree_do_not_replace_registered_checkout(self):
        self._qualify_requirement_review(alternate_checkout=True)

    def _qualify_requirement_review(self, *, admitted_story="S1", alternate_checkout=False):
        from copy import deepcopy
        from code_sensei.api import RunService
        from code_sensei.requirement_handoff import admit_requirement_handoff, freeze_requirement_handoff, settle_requirement_handoff
        from code_sensei.validation import digest
        from code_sensei.workspace import git
        from test_live_handoff_and_projections import _make_envelope_bundle
        from test_requirement_handoff import _admit_req, _freeze_req, _settle_req

        executable = os.environ.get("CODE_SENSEI_REVIEW_EXECUTABLE") or shutil.which("review-sensei")
        if not executable:
            self.skipTest("released reviewer is required in full qualification")
        fixtures = Path(__file__).parent / "fixtures/reviewsensei"
        config = self.service.configure_review(fixtures / "approved.yml", fixture_response=fixtures / "clean.json",
                                               executable=executable)
        spec = self.spec()
        spec["review"]["config_digest"] = config["config_digest"]
        key = "arithmetic.story"
        spec["extensions"]["code-sensei:requirement-story"] = {
            "workflow_id": "wf-notes-81", "story_id": "S1", "handoff_id": "H-S1", "operation_key": key}
        run, spec = self.submit(seal("task-spec", spec))
        rid = run["run_id"]
        repo = self.repo
        if alternate_checkout:
            repo = self.root / "other-checkout"
            git(self.repo, "worktree", "add", "--detach", str(repo), self.base)
        admit = _admit_req(repo, self.base, run_id=rid, op_key=key, story_id=admitted_story) | {
            "task_id": spec["task_id"], "policy_sha256": digest(spec["review"]),
            "criteria": ["addition"], "allowed_paths": ["arithmetic.py"], "developer_checks": ["unit"]}
        store = self.service._store
        admit_requirement_handoff(store, admit)
        self.start(run)
        accepted = self.wait(rid)
        self.assertEqual(accepted["state"], "accepted", accepted["blockers"])
        candidate = accepted["candidate"]
        records = [store.detail("evidence", eid) for eid in accepted["evidence_ids"]]
        review, = (r for r in records if r["type"] == "review")
        check, = (r for r in records if r["type"] == "command")
        _, result, outcome, inventory = (store.get_blob(ref["sha256"]) for ref in review["artifacts"])
        self.assertNotIn("commit", json.loads(result))  # Neither the test nor the importer rewrites released output.
        frozen_input = _freeze_req(rid, key, candidate["commit"], candidate["tree"], "arithmetic-proposal")
        frozen_input["developer_check_results"][0].update(check_id="unit", evidence_sha256=check["artifacts"][0]["sha256"])
        frozen = freeze_requirement_handoff(store, frozen_input)
        diff = git(self.repo, "diff", "--no-ext-diff", "--no-textconv", "--binary", self.base, candidate["commit"],
                   "--", binary=True)
        bundle = _make_envelope_bundle(base_sha=self.base, head_sha=candidate["commit"], raw_diff=diff,
            inventory=json.loads(inventory), provider="fixture", model="fixture-v1", mode="fixture",
            policy_sha256=frozen["policy_sha256"])
        # This thin transport wrapper is a fixture, NOT the authenticated source. Keep every native byte unchanged.
        def sha(raw):
            return hashlib.sha256(raw).hexdigest()
        stages = list(json.loads(outcome)["stage_summary"])
        self.assertEqual(stages, ["Default Review Stage"])  # Ordinary, not a typed-stage producer.
        bundle["request_envelope"]["qualified_route"]["stage"] = stages[0]
        bundle["request_envelope"]["task_context_sha256"] = spec["digest"]
        bundle["result_envelope"]["request_sha256"] = sha(canonical_bytes(bundle["request_envelope"]))
        bundle.update(result_bytes=result, outcome_bytes=outcome, allow_legacy_fixture=True)
        bundle["result_envelope"].update(result_sha256=sha(result), outcome_sha256=sha(outcome))

        def cli(*arguments, expected_error=None):
            process = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(self.state),
                "--json", *arguments], check=False, capture_output=True, timeout=30)
            if expected_error:
                self.assertNotEqual(process.returncode, 0)
                self.assertEqual(json.loads(process.stdout)["errors"][0]["code"], expected_error)
                return
            self.assertEqual(process.returncode, 0, process.stdout.decode() + process.stderr.decode())
            return json.loads(process.stdout)["data"]

        def bind(service, values, import_key, *, via_cli=False, cli_error=None):
            rq = (json.dumps(values["request_envelope"], indent=2) + "\n").encode()
            re = (json.dumps(values["result_envelope"], indent=4) + "\n").encode()
            if via_cli or cli_error:
                args = ["review-envelope-import", "--import-key", import_key, "--allow-legacy-fixture",
                        "--wheel-sha256", WHEEL_SHA256]
                for flag, raw in (("request", rq), ("result", re), ("outcome-bytes", values["outcome_bytes"]),
                                  ("result-bytes", values["result_bytes"]), ("diff", diff)):
                    path = self.root / (flag + ".input")
                    path.write_bytes(raw)
                    args.extend(["--" + flag, str(path)])
                imported = cli(*args, expected_error=cli_error)
                if cli_error:
                    return
            else:
                imported = service.import_review_envelope(**values, import_key=import_key,
                    request_envelope_bytes=rq, result_envelope_bytes=re)
            req = _settle_req(frozen, receipt_sha=sha(re), result_sha=imported["result_sha256"],
                outcome_sha=imported["outcome_sha256"], covered_hunks=imported["covered_hunks"])
            req["review"]["import_key"] = import_key
            return req

        if admitted_story != "S1" or alternate_checkout:
            # Actor and Git objects are genuine. Only the prospective story or registered checkout differs.
            with self.assertRaises(CodeSenseiError) as scope:
                settle_requirement_handoff(store, bind(self.service, bundle, "other-story"))
            self.assertEqual(scope.exception.code, "review_subject_mismatch" if alternate_checkout else "review_scope_mismatch")
            self.assertEqual(self.service.requirement_handoff("read", run_id=rid)["state"], "candidate_observed")
            return

        # Copying the same capture to another State does not copy its observed verifier invocation.
        with RunService(self.root / "without-verifier") as empty:
            admit_requirement_handoff(empty._store, admit)
            freeze_requirement_handoff(empty._store, frozen_input)
            with self.assertRaises(CodeSenseiError) as unowned:
                settle_requirement_handoff(empty._store, bind(empty, bundle, "copied"))
            self.assertEqual(unowned.exception.code, "review_producer_unobserved")

        # Two schema-valid reports for this very diff need not be the same review. Native capture decides.
        other = deepcopy(bundle)
        other["result_bytes"] = canonical_bytes(json.loads(result) | {"summary": "A different ordinary report."})
        other["result_envelope"]["result_sha256"] = sha(other["result_bytes"])
        with self.assertRaises(CodeSenseiError) as swapped:
            settle_requirement_handoff(store, bind(self.service, other, "separate-report"))
        self.assertEqual(swapped.exception.code, "review_evidence_mismatch")

        for label, expected in (("different-context", "review_scope_mismatch"),
                                ("different-stage", "review_provider_mismatch"),
                                ("external-publication", "review_effect_unconfirmed")):
            unrelated = deepcopy(bundle)
            if label != "external-publication":
                if label == "different-stage":
                    unrelated["request_envelope"]["qualified_route"]["stage"] = "another review stage"
                else:
                    unrelated["request_envelope"]["task_context_sha256"] = "9" * 64
                unrelated["result_envelope"]["request_sha256"] = sha(canonical_bytes(unrelated["request_envelope"]))
            else:
                unrelated["result_envelope"].update(publication_status="published", effect_certainty="confirmed")
            with self.subTest(label=label), self.assertRaises(CodeSenseiError) as refusal:
                settle_requirement_handoff(store, bind(self.service, unrelated, label))
            self.assertEqual(refusal.exception.code, expected)

        # The pinned native schema forbids even the correct top-level commit in a result.
        for field, change, expected in (
            ("result", {"commit": candidate["commit"]}, "review_schema_invalid"),
            ("outcome", {"head_sha": self.base}, "review_subject_mismatch"),
        ):
            unrelated = deepcopy(bundle)
            raw = canonical_bytes(json.loads(unrelated[field + "_bytes"]) | change)
            unrelated[field + "_bytes"] = raw
            unrelated["result_envelope"][field + "_sha256"] = sha(raw)
            with self.subTest(field=field), self.assertRaises(CodeSenseiError) as invalid:
                bind(self.service, unrelated, "invalid-" + field)
            self.assertEqual(invalid.exception.code, expected)
            if field == "result":
                bind(self.service, unrelated, "invalid-cli-result", cli_error=expected)

        for label, changes, expected in (
            ("nonzero", {"exit_code": 1}, "review_not_complete"),
            ("unverified", {"verification": bundle["result_envelope"]["verification"] | {"status": "incomplete"}},
             "review_not_complete"),
            ("unknown-effect", {"effect_certainty": "unknown"}, "review_effect_unconfirmed"),
            ("contradiction", {"publication_status": "published", "effect_certainty": "none"}, "review_evidence_mismatch"),
        ):
            unrelated = deepcopy(bundle)
            unrelated["result_envelope"].update(changes)
            with self.subTest(label=label):
                with self.assertRaises(CodeSenseiError) as invalid:
                    bind(self.service, unrelated, label)
                self.assertEqual(invalid.exception.code, expected)

        not_review = deepcopy(bundle)
        not_review["result_envelope"]["schema"] = "other/1"
        with self.assertRaises(CodeSenseiError) as other_schema:
            bind(self.service, not_review, "unknown-schema")
        self.assertEqual(other_schema.exception.code, "review_schema_invalid")
        request = bind(self.service, bundle, "real-fixture-bytes", via_cli=True)
        for field, value, expected in (("covered_paths", ["other.txt"], "review_coverage_mismatch"),
                ("covered_hunks", request["review"]["covered_hunks"] + 1, "review_coverage_mismatch"),
                ("coverage_complete", False, "review_not_approved"), ("verdict", "changes_requested", "review_not_approved")):
            mixed = deepcopy(request)
            mixed["review"][field] = value
            with self.subTest(field=field), self.assertRaises(CodeSenseiError) as changed_review:
                settle_requirement_handoff(store, mixed)
            self.assertEqual(changed_review.exception.code, expected)

        # Even if the same keyed import exists, a settlement cannot replace any selected raw file.
        for field in ("review_receipt_sha256", "result_sha256", "outcome_sha256"):
            mixed = deepcopy(request)
            mixed["review"][field] = "9" * 64
            with self.subTest(field=field), self.assertRaises(CodeSenseiError) as mismatch:
                settle_requirement_handoff(store, mixed)
            self.assertEqual(mismatch.exception.code, "review_evidence_mismatch")
        stale = deepcopy(request)
        stale["commit"] = self.base
        with self.assertRaises(CodeSenseiError) as stale_err:
            settle_requirement_handoff(store, stale)
        self.assertEqual(stale_err.exception.code, "requirement_handoff_conflict")
        request_file = self.root / "settle.json"
        request_file.write_bytes(canonical_bytes(request))
        settled = cli("requirement-handoff", "settle", "--request", str(request_file))
        self.assertEqual((settled["state"], settled["evidence_mode"], settled["publication"]),
                         ("accepted", "fixture", None))
        with RunService(self.state) as reopened:
            # The CLI subprocess opened a separate RunService; the detached reviewer has a
            # separate invocation identity but reviewed the SAME durable TaskRun and subject.
            owned = reopened.inspect(rid)
            decision = reopened._store.detail("acceptances", owned["acceptance_id"])
            self.assertEqual((owned["run_id"], decision["run_id"], review["run_id"]), (rid, rid, rid))
            self.assertTrue(review["producer"]["invocation_id"])
            self.assertNotEqual(review["producer"]["invocation_id"], rid)
            self.assertTrue(settle_requirement_handoff(reopened._store, request)["replayed"])
        self.assertEqual(store.get_blob(sha(result)), result)
        self.assertEqual(store.get_blob(sha(outcome)), outcome)

    def _copy_review(self, *, suffix=b""):
        # Use a disposable copy of actual installed bytes, not a fake reviewer.
        executable = os.environ.get("CODE_SENSEI_REVIEW_EXECUTABLE") or shutil.which("review-sensei")
        if not executable:
            self.skipTest("released reviewer is required in full qualification")
        source = Path(executable)
        python = os.environ.get("CODE_SENSEI_REVIEW_PYTHON", sys.executable)
        installation = installed_review(executable, python, hashlib.sha256(source.read_bytes()).hexdigest())
        old_site = installation.package.parent
        site = self.root / "copy" / "lib" / old_site.parent.name / "site-packages"
        site.mkdir(parents=True)
        dist = "review_sensei-0.9.5.dist-info"
        for name in ("review_sensei", dist):
            shutil.copytree(old_site / name, site / name, ignore=shutil.ignore_patterns("__pycache__"))
        binary_dir = self.root / "copy" / "bin"
        binary_dir.mkdir()
        (binary_dir / "python").symlink_to(python)
        script = binary_dir / "review-sensei"
        raw = b"#!" + os.fsencode(binary_dir / "python") + b"\n" + source.read_bytes().split(b"\n", 1)[1] + suffix
        script.write_bytes(raw)
        script.chmod(0o700)
        record = site / dist / "RECORD"
        with record.open(newline="", encoding="utf-8") as file:
            rows = list(csv.reader(file))
        signature = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
        for row in rows:
            if row[0] == "../../../bin/review-sensei":
                row[1:] = ["sha256=" + signature, str(len(raw))]
        with record.open("w", newline="", encoding="utf-8") as file:
            csv.writer(file).writerows(rows)
        return site, script

    def test_regenerating_record_cannot_authorize_a_different_entry_point(self):
        # The launcher is installed by pip rather than stored in the wheel.
        # Its local RECORD can agree with an unrelated script: check both.
        _, script = self._copy_review(suffix=b"# altered launcher\n")
        fixtures = Path(__file__).parent / "fixtures/reviewsensei"
        with patch("code_sensei.integrations.reviewsensei.run_bounded") as reviewer:
            with self.assertRaises(CodeSenseiError) as error:
                self.service.configure_review(fixtures / "approved.yml",
                    fixture_response=fixtures / "clean.json", executable=script)
            self.assertEqual(error.exception.code, "review_artifact_mismatch")
            self.assertEqual(error.exception.effect_outcome, "not_sent")
            reviewer.assert_not_called()
        self.assertEqual(self.invocations(), [])

    def test_review_changes_leave_no_attempt_or_review_reservation(self):
        site, script = self._copy_review()
        fixtures = Path(__file__).parent / "fixtures/reviewsensei"

        def configure():
            return self.service.configure_review(fixtures / "approved.yml",
                fixture_response=fixtures / "clean.json", executable=script)

        spec = self.spec()
        spec["review"]["config_digest"] = configure()["config_digest"]
        before, _ = self.submit(seal("task-spec", spec))
        package = site / "review_sensei"
        origin = site / "review_sensei-0.9.5.dist-info" / "direct_url.json"
        wrong_archive = json.loads(origin.read_bytes())
        wrong_archive["archive_info"] = {"hashes": {"sha256": "0" * 64}, "hash": "sha256=" + "0" * 64}
        for name, path, replacement, expected in (
            ("archive", origin, json.dumps(wrong_archive).encode(), "review_artifact_mismatch"),
            ("operation", package / "diff_inventory.py", None, "review_inventory_unavailable"),
            ("schema", package / "schemas/diff-inventory.schema.json", None, "review_inventory_unavailable"),
            ("typed", package / "cli/review_evidence.py", None, "review_artifact_mismatch"),
            ("same-version", package / "cli/__init__.py", b"# Different bytes\n", "review_artifact_mismatch"),
            ("launcher", script, script.read_bytes() + b"# changed\n", "review_artifact_mismatch"),
        ):
            with self.subTest(name=name), patch("code_sensei.integrations.reviewsensei.run_bounded") as reviewer:
                original = path.read_bytes()
                if replacement is None:
                    path.unlink()
                else:
                    path.write_bytes(replacement)
                try:
                    for action in (configure, lambda: self.start(before, key="start-" + name)):
                        with self.assertRaises(CodeSenseiError) as error:
                            action()
                        self.assertEqual(error.exception.code, expected)
                        self.assertEqual(error.exception.effect_outcome, "not_sent")
                    reviewer.assert_not_called()
                    self.assertEqual(self.service.inspect(before["run_id"]), before)
                    self.assertEqual(self.invocations(), [])
                finally:
                    path.write_bytes(original)
