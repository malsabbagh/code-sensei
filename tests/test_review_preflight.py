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
from code_sensei.integrations.review_install import installed_review
from code_sensei.validation import seal
from helpers import ServiceFixture


class ReviewPreflightTests(ServiceFixture, unittest.TestCase):
    def test_historical_contract_can_be_read_but_never_submitted_for_new_work(self):
        spec = self.spec()
        spec["review"]["contract"] = "0.8.8/v1"
        archived = seal("task-spec", spec)
        self.assertEqual(TaskSpec.from_dict(archived).to_dict(), archived)
        with self.assertRaises(CodeSenseiError) as error:
            self.service.submit(archived, operation_key="old-policy")
        self.assertEqual(error.exception.code, "review_contract_unsupported")
        self.assertEqual(self.invocations(), [])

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
        dist = "review_sensei-0.9.4.dist-info"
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
        origin = site / "review_sensei-0.9.4.dist-info" / "direct_url.json"
        wrong_archive = json.loads(origin.read_bytes())
        wrong_archive["archive_info"] = {"hashes": {"sha256": "0" * 64}, "hash": "sha256=" + "0" * 64}
        for name, path, replacement, expected in (
            ("archive", origin, json.dumps(wrong_archive).encode(), "review_artifact_mismatch"),
            ("operation", package / "diff_inventory.py", None, "review_inventory_unavailable"),
            ("schema", package / "schemas/diff-inventory.schema.json", None, "review_inventory_unavailable"),
            ("same-version", package / "cli.py", b"# Different bytes\n", "review_artifact_mismatch"),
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
