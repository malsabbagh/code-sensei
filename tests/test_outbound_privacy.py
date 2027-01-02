"""G3 regression tests for unified production/qualification outbound privacy verification."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from code_sensei import staged_api
from code_sensei.errors import CodeSenseiError
from code_sensei.outbound_privacy import outbound_privacy, verify_packet
from code_sensei.session_sharing import SessionOwnershipRegistry, SharingLedger, SharingPolicy, export_selected
from code_sensei.staged_runner import _verify_stage_receipt_sanitizer_refs, replay_staged_workflow, run_staged_workflow
from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA_V2
from code_sensei.store import Store
from test_sensei_core_3 import EMAIL, HTTP_CREDENTIALS, IDENTIFIER, MODELS, SPLIT, _HTTP
from test_session_sharing import _NOW, _grant
from test_staged_runner import _init_repo, _task


class PrivacyError(Exception):
    """Test double matching Sensei Core's PrivacyError contract (characters, nodes, depth)."""


class _CoreCompatiblePrivacySession:
    """Faithful in-process Core PrivacySession double enforcing exact 65,536-char & 4,096-node limits."""

    MAX_CHARS = 65536
    MAX_NODES = 4096
    MAX_DEPTH = 32
    STRUCTURED_KEYS = frozenset({"password", "authorization", "client_secret", "email", "secret", "api_key"})
    EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w.-]{1,190}\.[a-z]{2,63}\b", re.IGNORECASE)

    def __init__(self, *, canaries: tuple[str, ...] = (EMAIL, IDENTIFIER)):
        self.canaries = canaries
        self.calls: list[dict] = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.closed = True

    def _alias(self, value: str) -> str:
        return "[SENSEI-MASK]"

    def _walk(self, value, *, state: dict, emit: bool, depth: int = 0):
        state["nodes"] -= 1
        if state["nodes"] < 0 or depth > self.MAX_DEPTH:
            raise PrivacyError("input_capacity")
        if type(value) is str:
            # Core counts Unicode characters (len(str)), NOT UTF-8 bytes!
            state["chars"] -= len(value)
            if state["chars"] < 0:
                raise PrivacyError("input_capacity")
            found = any(c in value for c in self.canaries) or bool(self.EMAIL_RE.search(value))
            if found:
                state["dirty"] = True
                if emit:
                    out = value
                    for c in self.canaries:
                        out = out.replace(c, self._alias(c))
                    out = self.EMAIL_RE.sub(self._alias, out)
                    return out
            return value
        if type(value) is list:
            if len(value) > state["nodes"]:
                raise PrivacyError("input_capacity")
            items = [self._walk(item, state=state, emit=emit, depth=depth + 1) for item in value]
            return items if emit else value
        if type(value) is dict:
            if len(value) * 2 > state["nodes"]:
                raise PrivacyError("input_capacity")
            if {"email_local", "email_domain"} <= value.keys():
                state["dirty"] = True
                if emit:
                    projected = {k: self._walk(v, state=state, emit=True, depth=depth + 1) for k, v in value.items()}
                    projected["email_local"] = "[SENSEI-MASK]"
                    projected["email_domain"] = "[SENSEI-MASK]"
                    return projected
            out = {}
            for k, v in value.items():
                self._walk(k, state=state, emit=emit, depth=depth + 1)
                if k.casefold().replace("-", "_") in self.STRUCTURED_KEYS and v not in (None, ""):
                    state["dirty"] = True
                new_v = self._walk(v, state=state, emit=emit, depth=depth + 1)
                if emit:
                    out[k] = "[SENSEI-MASK]" if (k.casefold().replace("-", "_") in self.STRUCTURED_KEYS and v not in (None, "")) else new_v
            return out if emit else value
        return value

    def sanitize(self, packet, *, native_action="continue"):
        if self.closed:
            raise PrivacyError("session_unavailable")
        state = {"chars": self.MAX_CHARS, "nodes": self.MAX_NODES, "dirty": False}
        return self._walk(packet, state=state, emit=True)

    def require_clean(self, packet, *, policy=None, native_action="continue"):
        if self.closed:
            raise PrivacyError("session_unavailable")
        self.calls.append(packet)
        state = {"chars": self.MAX_CHARS, "nodes": self.MAX_NODES, "dirty": False}
        self._walk(packet, state=state, emit=False)
        if state["dirty"]:
            raise PrivacyError("clean_value_required")


class OutboundPrivacyG3Tests(unittest.TestCase):
    def _run_four_stage_feasible(self, session, require_clean):
        seen = []

        def answer(body):
            packet = json.loads(body["input"].split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
            stage = packet["stage"]
            seen.append(stage)
            if stage == "ImplementationPlanner":
                return {
                    "summary": "Fix addition",
                    "scope_summary": ["src/calc.py"],
                    "risks": [],
                    "steps": [{
                        "step_id": "fix-add",
                        "description": "Add the operands",
                        "order": 1,
                        "target_paths": ["src/calc.py"],
                        "verification_checks": ["unit-calc"],
                    }],
                }
            if stage == "Coder":
                first = seen.count("Coder") == 1
                operator = "-" if first else "+"
                source = f"def add(a: int, b: int) -> int:\n    return a {operator} b\n"
                return {
                    "summary": "Fix addition",
                    "changes": [{"path": "src/calc.py", "content": source}],
                    "claimed_steps": ["fix-add"],
                    "claimed_outcomes": ["ac-add-sum"],
                    "claimed_effects": ["modify"],
                    "claimed_checks": [],
                    "unresolved_work": [],
                }
            return {"summary": "No blocking findings", "clean": True, "findings": []}

        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs-g3-")))
        repo, base = _init_repo(root, with_secret=True)
        store = self.enterContext(Store(root / "state"))
        task = _task()
        task["goal"] += f" Reference {IDENTIFIER}."
        route = {
            "provider": "openai",
            "model": MODELS["openai"],
            "profile_id": staged_api.API_ROUTES["openai"].profile,
            "qualified": True,
            "route_mode": "live_provider",
            "capabilities": ["plan", "edit", "review"],
        }
        config = {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route}
        run_id = str(uuid.uuid4())
        peer = _HTTP(answer)
        with (
            mock.patch.dict(os.environ, HTTP_CREDENTIALS),
            mock.patch.object(staged_api, "run_bounded", side_effect=peer.run),
            outbound_privacy(session, require_clean=require_clean),
        ):
            result = run_staged_workflow(
                store,
                repository=repo,
                base_commit=base,
                config=config,
                task=task,
                run_id=run_id,
                operation_key="g3-feasible",
                max_repairs=1,
            )
            replayed = replay_staged_workflow(store, run_id=run_id)
        return store, run_id, result, replayed, seen, peer

    def test_four_stage_feasible_report_succeeds_via_ordinary_single_require_clean(self):
        session = _CoreCompatiblePrivacySession()
        store, run_id, result, replayed, seen, peer = self._run_four_stage_feasible(
            session, session.require_clean,
        )
        self.assertEqual(seen, ["ImplementationPlanner", "Coder", "SelfReviewer", "Coder", "SelfReviewer"])
        self.assertTrue(result["verified_pass"])
        self.assertEqual(result["repairs_performed"], 1)
        self.assertTrue(replayed["replayed"])
        self.assertEqual(replayed["handoff"]["digest"], result["handoff"]["digest"])

        # Every recorded stage receipt uses compact validated digest reference instead of duplicating full report.
        for stage_name in ("ImplementationPlanner", "Coder", "SelfReviewer"):
            receipt = result["stage_receipts"][stage_name]["active_receipt"]
            meta = receipt["sanitizer"]
            self.assertIn("report_sha256", meta)
            self.assertNotIn("report", meta)
            blob = json.loads(store.get_blob(meta["report_sha256"]))
            self.assertEqual(blob["redaction_count"], meta["redaction_count"])
            self.assertEqual(len(blob["covered_paths"]), meta["covered_path_count"])

        # The complete final report was verified in ONE ordinary require_clean(result) call!
        full_report_calls = [c for c in session.calls if isinstance(c, dict) and c.get("run_id") == run_id]
        self.assertEqual(len(full_report_calls), 2, "Expected 1 call on run + 1 call on replay")
        self.assertEqual(full_report_calls[0]["schema"], result["schema"])
        self.assertLess(len(json.dumps(result)), 65536)

        # Also verify export_selected passes cleanly through the same verifier.
        ledger = SharingLedger(ledger_path=store.root.parent / "ledger.json")
        raw = json.dumps({"summary": "clean export", "handoff": result["handoff"]["digest"]}).encode("utf-8")
        grant = _grant(raw)
        export_session = _CoreCompatiblePrivacySession()
        with outbound_privacy(export_session, require_clean=export_session.require_clean):
            exported = export_selected(
                policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                grant=grant,
                payloads={"art-1": raw},
                target_cli_name="claude-code",
                target_cli_version="2.0.0",
                requested_destination="dest-alpha",
                requested_owner="owner-alice",
                worker_id="worker-1",
                ownership=SessionOwnershipRegistry(),
                ledger=ledger,
                now_utc=_NOW,
                sanitize_and_continue=True,
            )
        self.assertEqual(len(exported["items"]), 1)

    def test_altered_or_absent_referenced_sanitizer_blob_holds_before_readback(self):
        session = _CoreCompatiblePrivacySession()
        store, run_id, result, _replayed, _seen, _peer = self._run_four_stage_feasible(
            session, session.require_clean,
        )
        ref_sha = result["stage_receipts"]["Coder"]["active_receipt"]["sanitizer"]["report_sha256"]
        blob_path = store.blob_root / ref_sha
        original_bytes = blob_path.read_bytes()

        # 1) Altered blob on disk -> refuses fail-closed before replay releases report.
        blob_path.chmod(0o600)
        blob_path.write_bytes(b'{"tampered":true}')
        with (
            outbound_privacy(_CoreCompatiblePrivacySession(), require_clean=_CoreCompatiblePrivacySession().require_clean),
            self.assertRaises(CodeSenseiError) as altered,
        ):
            replay_staged_workflow(store, run_id=run_id)
        self.assertEqual(altered.exception.code, "staged_workflow_corrupt")

        # 2) Absent blob on disk -> refuses fail-closed before replay releases report.
        blob_path.unlink()
        with (
            outbound_privacy(_CoreCompatiblePrivacySession(), require_clean=_CoreCompatiblePrivacySession().require_clean),
            self.assertRaises(CodeSenseiError) as absent,
        ):
            replay_staged_workflow(store, run_id=run_id)
        self.assertEqual(absent.exception.code, "staged_workflow_corrupt")

        # 3) Restoring exact blob bytes restores clean replay; legacy inline receipt remains compatible.
        blob_path.write_bytes(original_bytes)
        blob_path.chmod(0o400)
        replay_sess = _CoreCompatiblePrivacySession()
        with outbound_privacy(replay_sess, require_clean=replay_sess.require_clean):
            ok = replay_staged_workflow(store, run_id=run_id)
        self.assertTrue(ok["replayed"])

        legacy_stages = copy.deepcopy(result["stage_receipts"])
        legacy_stages["Coder"]["active_receipt"]["sanitizer"] = {
            "applied": True, "id": "local", "version": "1.0", "report": result["sanitization"],
        }
        legacy_stages["Coder"]["receipts"][-1]["sanitizer"] = {
            "applied": True, "id": "local", "version": "1.0", "report": result["sanitization"],
        }
        _verify_stage_receipt_sanitizer_refs(store, legacy_stages)

    def test_character_vs_byte_distinction_and_over_limit_single_string_refused(self):
        # 30,000 3-byte UTF-8 characters = 90,000 bytes, ONLY 30,000 characters (<= 65,536 chars)!
        multibyte_under = "日" * 30000
        self.assertEqual(len(multibyte_under), 30000)
        self.assertEqual(len(multibyte_under.encode("utf-8")), 90000)
        sess = _CoreCompatiblePrivacySession()
        with outbound_privacy(sess, require_clean=sess.require_clean):
            seal = verify_packet({"text": multibyte_under}, channel="report", destination="local-review")
            self.assertIsNotNone(seal)
        self.assertEqual(len(sess.calls), 1, "30,000 multibyte chars must pass in one ordinary call")

        # 65,537 ASCII characters -> OVER 65,536-char limit -> MUST refuse (never split strings!).
        for label, oversized in (
            ("ascii_over_chars", "a" * 65537),
            ("multibyte_over_chars", "é" * 65537),
        ):
            with self.subTest(label=label):
                sess2 = _CoreCompatiblePrivacySession()
                with outbound_privacy(sess2, require_clean=sess2.require_clean):
                    with self.assertRaises(CodeSenseiError) as caught:
                        verify_packet({"text": oversized}, channel="report", destination="local-review")
                self.assertEqual(caught.exception.code, "outbound_privacy_capacity")

    def test_over_limit_packet_fails_closed_without_fragment_splitting_and_catches_canaries(self):
        # RS-303005: Any packet exceeding Core's 65,536-char limit MUST fail closed with
        # outbound_privacy_capacity in ONE call (never split/re-seal fragments).
        over_limit_structured = {
            "part_a": "a" * 25000,
            "part_b": "b" * 25000,
            "part_c": "c" * 25000,
        }
        sess = _CoreCompatiblePrivacySession()
        with outbound_privacy(sess, require_clean=sess.require_clean):
            with self.assertRaises(CodeSenseiError) as caught:
                verify_packet(over_limit_structured, channel="report", destination="local-review")
        self.assertEqual(caught.exception.code, "outbound_privacy_capacity")
        self.assertEqual(len(sess.calls), 1, "Must fail closed on first input_capacity without fragment retries")

        # 1) Split email across sibling keys inside bounded dict -> CAUGHT!
        with outbound_privacy(_CoreCompatiblePrivacySession(), require_clean=_CoreCompatiblePrivacySession().require_clean):
            with self.assertRaises(CodeSenseiError) as caught:
                verify_packet({"note": "ok", **SPLIT}, channel="report", destination="local-review")
        self.assertEqual(caught.exception.code, "outbound_privacy_unavailable")

        # 2) Sensitive structured key inside bounded dict -> CAUGHT!
        with outbound_privacy(_CoreCompatiblePrivacySession(), require_clean=_CoreCompatiblePrivacySession().require_clean):
            with self.assertRaises(CodeSenseiError) as caught:
                verify_packet({"note": "ok", "password": {"sub": "value"}}, channel="report", destination="local-review")
        self.assertEqual(caught.exception.code, "outbound_privacy_unavailable")

        # 3) Canary at adjacent sibling field boundary inside bounded dict -> CAUGHT in one whole-packet check!
        base_sess = _CoreCompatiblePrivacySession()

        def boundary_aware_clean(packet, *, policy=None, native_action="continue"):
            base_sess.require_clean(packet, policy=policy, native_action=native_action)
            joined = json.dumps(packet, sort_keys=True)
            if "BOUNDARY_LEFT" in joined and "BOUNDARY_RIGHT" in joined:
                raise PrivacyError("clean_value_required")

        with outbound_privacy(base_sess, require_clean=boundary_aware_clean):
            with self.assertRaises(CodeSenseiError) as caught:
                verify_packet(
                    {"k1": "abcBOUNDARY_LEFT", "k2": "BOUNDARY_RIGHTxyz"},
                    channel="report", destination="local-review",
                )
        self.assertEqual(caught.exception.code, "outbound_privacy_unavailable")
        self.assertEqual(len(base_sess.calls), 1)

        # 4) Unavailable verifier -> refuses fail-closed.
        def broken(_packet, *, policy=None, native_action="continue"):
            raise PrivacyError("session_unavailable")

        with outbound_privacy(_CoreCompatiblePrivacySession(), require_clean=broken):
            with self.assertRaises(CodeSenseiError) as caught:
                verify_packet({"ok": "value"}, channel="report", destination="local-review")
        self.assertEqual(caught.exception.code, "outbound_privacy_unavailable")

    def test_real_sensei_core_privacy_session_when_installed(self):
        if importlib.util.find_spec("sensei_core") is None:
            return
        from sensei_core.privacy.session import PrivacySession

        real_session = PrivacySession()
        _store, _run_id, result, replayed, _seen, _peer = self._run_four_stage_feasible(
            real_session, real_session.require_clean,
        )
        self.assertTrue(result["verified_pass"])
        self.assertTrue(replayed["replayed"])

        # Multibyte chars <= 65,536 chars pass real Core PrivacySession; >65,536 chars fails closed!
        check_session = PrivacySession()
        with outbound_privacy(check_session, require_clean=check_session.require_clean):
            seal = verify_packet({"text": "日" * 30000}, channel="report", destination="local-review")
            self.assertIsNotNone(seal)
            with self.assertRaises(CodeSenseiError) as over:
                verify_packet({"text": "a" * 65537}, channel="report", destination="local-review")
            self.assertEqual(over.exception.code, "outbound_privacy_capacity")
            with self.assertRaises(CodeSenseiError) as over_struct:
                verify_packet({"a": "x" * 35000, "b": "y" * 35000}, channel="report", destination="local-review")
            self.assertEqual(over_struct.exception.code, "outbound_privacy_capacity")
            with self.assertRaises(CodeSenseiError) as split_caught:
                verify_packet({"note": "ok", **SPLIT}, channel="report", destination="local-review")
            self.assertEqual(split_caught.exception.code, "outbound_privacy_unavailable")


if __name__ == "__main__":
    unittest.main()
