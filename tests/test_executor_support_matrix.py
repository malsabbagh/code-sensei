"""Consistency and negative-gate tests for the executor support matrix and campaign report."""
from __future__ import annotations

import copy
import re
import unittest
from pathlib import Path

from code_sensei.executors.codex_protocol import CodexEventDecoder
from code_sensei.executors.registry import _CONTRACTS
from code_sensei.handoff_preparation import CampaignError, prepare, validate_manifest
from code_sensei.local_provider_adapters import PROVIDERS
from test_handoff_campaign import fixture
from test_qualification import NOW

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs/executor-support-matrix.md"
REPORT = ROOT / "docs/handoff-campaign-report.md"


class ExecutorSupportMatrixTests(unittest.TestCase):
    def test_matrix_covers_every_driver_and_provider(self):
        text = MATRIX.read_text(encoding="utf-8")
        expected_drivers = {"codex", "claude-code", "ollama", "muse", "cursor", "antigravity"}
        for driver in expected_drivers:
            with self.subTest(driver=driver):
                self.assertIn(f"`{driver}`", text)
        for provider in PROVIDERS:
            with self.subTest(provider=provider):
                self.assertIn(f"`{provider}`", text)
        projections = {key[1] for key in _CONTRACTS}
        for projection in projections:
            with self.subTest(projection=projection):
                self.assertIn(f"`{projection}`", text)

    def test_public_docs_are_redacted_and_preserve_safety_invariants(self):
        for path in (MATRIX, REPORT):
            text = path.read_text(encoding="utf-8")
            with self.subTest(doc=path.name):
                self.assertNotIn("/Users/", text)
                self.assertIsNone(re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text))
                self.assertIn("delivery_authorized: false", text.replace('"', "").replace(": ", ": "))
                self.assertIn("publication: null", text.replace('"', "").replace(": ", ": "))
                self.assertIn("fabricated_passes: 0", text.replace('"', "").replace(": ", ": "))
        report = REPORT.read_text(encoding="utf-8")
        self.assertIn("darwin", report)
        self.assertIn("linux/aarch64", report)
        self.assertIn("unknown_on_darwin", report)
        self.assertIn("campaign_producer_model_unobservable", report)

    def test_negative_campaign_blockers_prevent_dispatch(self):
        manifest, blobs = fixture()

        tampered = dict(blobs)
        sha = manifest["handoff_artifact"]["sha256"]
        tampered[sha] = tampered[sha] + b"X"
        result = prepare(manifest, blobs=tampered, now=NOW,
                         approved_destinations=frozenset({"destination-a", "destination-b"}))
        self.assertFalse(result["execution_admitted"])
        self.assertEqual(result["controller_submissions"], 0)
        self.assertIn("artifact_tampered", {item["code"] for item in result["issues"]})

        unauth = prepare(manifest, blobs=blobs, now=NOW, approved_destinations=frozenset({"destination-a"}))
        self.assertFalse(unauth["execution_admitted"])
        self.assertEqual(unauth["controller_submissions"], 0)
        self.assertIn("destination_not_authorized", {item["code"] for item in unauth["issues"]})

        for field in ("cross_harness_resume", "native_resume"):
            with self.subTest(field=field):
                bad = copy.deepcopy(manifest)
                bad["cleanup"][field] = "supported"
                with self.assertRaises(CampaignError) as caught:
                    validate_manifest(bad)
                self.assertEqual(caught.exception.code, "campaign_manifest_invalid")
                self.assertEqual(caught.exception.field, "cleanup")

        decoder = CodexEventDecoder(mode="native_resume", thread_id="thread-expected")
        decoder.consume(b'{"type":"thread.started","thread_id":"thread-other"}')
        self.assertEqual(decoder.error_code, "native_resume_thread_mismatch")


if __name__ == "__main__":
    unittest.main()
