"""Muse wire compatibility fixtures without a provider process."""
import json
import unittest

from code_sensei.muse_experimental import _session_records


class MuseWireCompatibilityTest(unittest.TestCase):
    def test_retained_session_accepts_existing_cr_and_crlf_separators(self):
        session = "synthetic-session"
        expected = [
            {"schema_version": 1, "stream": {"kind": "session", "id": session}, "sequence": sequence,
             "payload_type": "fixture", "payload": {"run_stream": {"kind": "run", "id": "fixture-run"}}}
            for sequence in (1, 2, 3)
        ]
        raw = [json.dumps(row).encode() for row in expected]

        records, run = _session_records(raw[0] + b"\r" + raw[1] + b"\r\n" + raw[2] + b"\n", session)

        self.assertEqual(records, expected)
        self.assertEqual(run, "fixture-run")
