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
from code_sensei.validation import canonical_bytes, loads
from test_handoff_campaign import fixture
from test_qualification import NOW

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs/executor-support-matrix.md"
REPORT = ROOT / "docs/handoff-campaign-report.md"
# Match local paths at token boundaries without flagging relative links, URL paths or model names.
LOCAL_PATH = re.compile(
    r"file:/|~[\w.-]*/|\\\\|\b[A-Z]:[\\/]|(?<![\w./-])/(?!/)(?=\S)|(?<!:)//(?=\S)", re.IGNORECASE
)


class ExecutorSupportMatrixTests(unittest.TestCase):
    def test_matrix_covers_every_driver_and_provider(self):
        text = MATRIX.read_text(encoding="utf-8")
        table = text.split("## Drivers and routes\n", 1)[1].split("\n## ", 1)[0]
        # Each row names its own projections, configured owner (if any) and handoff limit.
        expected = {
            "codex": ({"codex-v1", "codex-v1-fixture/1"}, "codex", "campaign_producer_model_unobservable"),
            "claude-code": ({"claude-print-fixture/1"}, "claude-code", "M9"),
            "ollama": ({"claude-ollama-fixture/1"}, "claude-code", "campaign_route_unsupported"),
            "muse": ({"muse-plain-fixture/1", "muse-production-plain/1"}, None, "campaign_harness_unsupported"),
            "cursor": ({"cursor-print-fixture/1"}, None, "campaign_harness_unsupported"),
            "antigravity": ({"antigravity-headless-fixture/1"}, "antigravity", "campaign_harness_unsupported"),
        }
        self.assertEqual({owner for _, owner, _ in expected.values() if owner}, PROVIDERS)
        self.assertEqual(set().union(*(row[0] for row in expected.values())), {key[1] for key in _CONTRACTS})
        rows = {}
        for line in table.strip().splitlines()[2:]:
            self.assertTrue(line.startswith("|") and line.endswith("|"))
            cells = [cell.strip() for cell in line[1:-1].split("|")]
            self.assertEqual(len(cells), 6)
            self.assertTrue(all(cells))
            name, contract, route, _, disposition, _ = cells
            self.assertRegex(name, r"^`[a-z-]+`$")
            driver = name.strip("`")
            self.assertNotIn(driver, rows)
            rows[driver] = (contract, route, disposition)
        self.assertEqual(rows.keys(), expected.keys())
        for driver, (projections, owner, limit) in expected.items():
            with self.subTest(driver=driver):
                contract, route, disposition = rows[driver]
                for projection in projections:
                    self.assertIn(f"`{projection}`", contract)
                if owner:
                    self.assertIn(f"`{owner}`", route)
                self.assertIn(limit, disposition)

    def test_local_path_detection(self):
        for sample in ("/Users/sample", "/home/sample", "/root/data", "/var/log", "/private/tmp",
                       "/tmp/example", "~/work", "file:///path", r"\\host\share", r"C:\Users\sample",
                       "path:/Users/sample", "//host/share"):
            with self.subTest(sample=sample):
                self.assertRegex(f"`{sample}`", LOCAL_PATH)
        for sample in ("../tests/example.py", "https://example.org/page", "linux/aarch64", "$HOME/.config"):
            with self.subTest(sample=sample):
                self.assertNotRegex(sample, LOCAL_PATH)

    def test_public_docs_are_redacted(self):
        for path in (MATRIX, REPORT):
            text = path.read_text(encoding="utf-8")
            with self.subTest(doc=path.name):
                self.assertFalse(LOCAL_PATH.search(text), "Local path in public document")
                self.assertFalse(re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text), "Email address")

    def test_public_docs_preserve_safety_invariants(self):
        safety = {
            "delivery_authorized": False,
            "publication": None,
            "fabricated_passes": 0,
            "production_dispatch_allowed": False,
            "remote_settlement": "unknown",
            "remote_cancellation": "unknown",
        }
        for path in (MATRIX, REPORT):
            text = path.read_text(encoding="utf-8")
            with self.subTest(doc=path.name):
                sections = re.split(r"^## Safety and authority invariants$", text, flags=re.MULTILINE)
                self.assertEqual(len(sections), 2, "Expected one safety section")
                section = sections[1].split("\n## ", 1)[0].strip()
                self.assertEqual(section.count("```"), 2, "Expected one fenced safety block")
                block = re.match(r"```json\n(.*?)\n```$", section, re.DOTALL | re.MULTILINE)
                self.assertIsNotNone(block, "Safety section must begin with a JSON block")
                expected = safety
                if path == REPORT:
                    expected = safety | {"public_repos_touched": False, "raw_provider_transcripts_committed": False}
                # Strict decoding rejects duplicate keys. Canonical JSON distinguishes false from 0.
                self.assertEqual(canonical_bytes(loads(block.group(1))), canonical_bytes(expected))

    def test_report_records_campaign_limits(self):
        report = REPORT.read_text(encoding="utf-8")
        self.assertIn("darwin", report)
        self.assertIn("linux/aarch64", report)
        self.assertIn("unknown_on_darwin", report)
        self.assertIn("campaign_producer_model_unobservable", report)
        self.assertIn("test_real_closed_gate_driver_callbacks_pass_predetermined_repetitions", report)
        self.assertIn("ModuleNotFoundError: No module named 'jsonschema'", report)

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
