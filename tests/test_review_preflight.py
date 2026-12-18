"""The public core must reject a changed review installation before dispatch."""
from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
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
