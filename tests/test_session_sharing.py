"""Tests for opt-in session and artifact sharing, ownership, expiry, and revocation."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import os
from threading import Event
import unittest
from unittest.mock import Mock, patch

from code_sensei.errors import CodeSenseiError
from code_sensei.outbound_privacy import outbound_privacy
from code_sensei.session_sharing import (
    RETRACTION_DISCLOSURE,
    SelectedContent,
    SessionOwnershipRegistry,
    SessionShareGrant,
    SharingLedger,
    SharingPolicy,
    SourceIdentity,
    export_selected,
)
from code_sensei.validation import stage_wire_bytes

_NOW = datetime(2026, 12, 21, 8, 0, 0, tzinfo=timezone.utc)
_CREATED = "2026-12-21T07:00:00Z"
_EXPIRES = "2026-12-22T07:00:00Z"
_PAST = "2026-12-21T07:30:00Z"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source(cli: str = "codex", version: str = "1.2.0", session_id: str = "sess-1") -> SourceIdentity:
    return SourceIdentity(
        cli_name=cli,
        cli_version=version,
        session_id=session_id,
        source_digest="a" * 64,
    )


def _grant(data: bytes, *, mode: str = "sanitized-handoff", kind: str = "sanitized_context", **overrides) -> SessionShareGrant:
    item = SelectedContent(
        artifact_id="art-1",
        relative_path="handoff/summary.md",
        sha256=_sha(data),
        size_bytes=len(data),
        kind=kind,  # type: ignore[arg-type]
    )
    base = dict(
        grant_id="share-1",
        source_identity=_source(),
        selected_content=(item,),
        destination="dest-alpha",
        owner="owner-alice",
        created_at=_CREATED,
        expires_at=_EXPIRES,
        retention_policy="7d-delete",
        mode=mode,
        credential_sharing=False,
        tool_approval=False,
        publication_authority=False,
    )
    base.update(overrides)
    return SessionShareGrant(**base)


class SessionSharingTests(unittest.TestCase):
    def _durable_ledger(self):
        import tempfile
        from pathlib import Path
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return SharingLedger(ledger_path=Path(tmp.name) / "ledger.json")

    def test_default_off_and_non_durable_ledger_refuse_without_export(self):
        data = b"sanitized summary"
        grant = _grant(data)
        ownership = SessionOwnershipRegistry()
        ledger = SharingLedger()
        with self.assertRaises(CodeSenseiError) as ctx:
            export_selected(
                policy=SharingPolicy(),  # enabled=False by default
                grant=grant,
                payloads={"art-1": data},
                target_cli_name="claude-code",
                target_cli_version="2.0.0",
                requested_destination="dest-alpha",
                requested_owner="owner-alice",
                worker_id="worker-1",
                ownership=ownership,
                ledger=ledger,
                now_utc=_NOW,
            )
        self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")
        self.assertEqual(len(ledger.entries()), 0)

        # Enabled policy with non-durable in-memory ledger must also refuse!
        with self.assertRaises(CodeSenseiError) as ctx:
            export_selected(
                policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                grant=grant,
                payloads={"art-1": data},
                target_cli_name="claude-code",
                target_cli_version="2.0.0",
                requested_destination="dest-alpha",
                requested_owner="owner-alice",
                worker_id="worker-1",
                ownership=ownership,
                ledger=ledger,
                now_utc=_NOW,
            )
        self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")
        self.assertEqual(len(ledger.entries()), 0)

    def test_grant_forbids_credential_sharing_tool_and_publication_authority(self):
        data = b"content"
        for field_name in ("credential_sharing", "tool_approval", "publication_authority"):
            with self.assertRaises(CodeSenseiError) as ctx:
                _grant(data, **{field_name: True})
            self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")

    def test_cross_cli_sanitized_handoff_succeeds_and_keeps_ledger_content_free(self):
        data = b"Sanitized design summary for handoff."
        grant = _grant(data, mode="sanitized-handoff", kind="sanitized_context")
        policy = SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"}))
        ownership = SessionOwnershipRegistry()
        ledger = self._durable_ledger()

        exported = export_selected(
            policy=policy,
            grant=grant,
            payloads={"art-1": data},
            target_cli_name="claude-code",
            target_cli_version="2.0.0",
            requested_destination="dest-alpha",
            requested_owner="owner-alice",
            worker_id="worker-1",
            ownership=ownership,
            ledger=ledger,
            now_utc=_NOW,
        )
        self.assertTrue(exported["consumer_starts_fresh_session"])
        self.assertTrue(exported["ledger_durable"])
        self.assertFalse(exported["content_sensitive"])
        self.assertFalse(exported["credential_sharing"])
        self.assertFalse(exported["tool_approval"])
        self.assertFalse(exported["publication_authority"])
        self.assertFalse(exported["delivery_authorized"])
        self.assertIsNone(exported["publication"])
        self.assertEqual(exported["fabricated_passes"], 0)
        self.assertEqual(exported["retraction_disclosure"], RETRACTION_DISCLOSURE)

        # Ledger stores hashes/metadata only — never raw content.
        ledger_json = str([e.to_dict() for e in ledger.entries()])
        self.assertNotIn("Sanitized design summary", ledger_json)
        self.assertIn(_sha(data), ledger_json)

    def test_cross_cli_native_continuation_refused(self):
        data = b"native-session-state"
        grant = _grant(data, mode="native-continuation", kind="native_session")
        policy = SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"}))
        with self.assertRaises(CodeSenseiError) as ctx:
            export_selected(
                policy=policy,
                grant=grant,
                payloads={"art-1": data},
                target_cli_name="claude-code",
                target_cli_version="1.2.0",
                requested_destination="dest-alpha",
                requested_owner="owner-alice",
                worker_id="worker-1",
                ownership=SessionOwnershipRegistry(),
                ledger=self._durable_ledger(),
                now_utc=_NOW,
            )
        self.assertEqual(ctx.exception.code, "execution_native_continuation_unsupported")

    def test_exclusive_ownership_prevents_concurrent_continuation(self):
        data = b"native-session-same-cli"
        grant = _grant(data, mode="native-continuation", kind="native_session")
        policy = SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"}))
        ownership = SessionOwnershipRegistry()
        ledger = self._durable_ledger()

        exported = export_selected(
            policy=policy,
            grant=grant,
            payloads={"art-1": data},
            target_cli_name="codex",
            target_cli_version="1.2.0",
            requested_destination="dest-alpha",
            requested_owner="owner-alice",
            worker_id="worker-1",
            ownership=ownership,
            ledger=ledger,
            now_utc=_NOW,
        )
        self.assertTrue(exported["content_sensitive"])
        with self.assertRaises(CodeSenseiError) as ctx:
            export_selected(
                policy=policy,
                grant=grant,
                payloads={"art-1": data},
                target_cli_name="codex",
                target_cli_version="1.2.0",
                requested_destination="dest-alpha",
                requested_owner="owner-alice",
                worker_id="worker-2",
                ownership=ownership,
                ledger=ledger,
                now_utc=_NOW,
            )
        self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_expiry_while_waiting_for_ledger_lock_refuses_export(self):
        data = b"fixture session text"
        grant = _grant(data, mode="native-continuation", kind="native_session")
        ledger = self._durable_ledger()
        ownership = SessionOwnershipRegistry()
        writer_waiting = Event()
        real_lock = ledger._locked
        now = _NOW

        @contextmanager
        def observed_lock():
            writer_waiting.set()
            with real_lock():
                yield

        with (ThreadPoolExecutor(max_workers=1) as pool,
              patch.object(ledger, "_locked", observed_lock),
              patch("code_sensei.session_sharing.datetime", wraps=datetime) as clock):
            clock.now.side_effect = lambda _tz: now
            with real_lock():
                future = pool.submit(
                    export_selected,
                    policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                    grant=grant, payloads={"art-1": data}, target_cli_name="codex", target_cli_version="1.2.0",
                    requested_destination="dest-alpha", requested_owner="owner-alice", worker_id="worker-1",
                    ownership=ownership, ledger=ledger,
                )
                self.assertTrue(writer_waiting.wait(timeout=5))
                self.assertFalse(future.done())
                self.assertEqual(ownership.owner_of(grant.source_identity.session_id), "worker-1")
                now = datetime.fromisoformat(_EXPIRES)
            with self.assertRaises(CodeSenseiError) as refused:
                future.result(timeout=5)
        self.assertEqual(refused.exception.code, "execution_sharing_unauthorized")
        self.assertIn("expired", str(refused.exception))
        self.assertEqual(ledger.entries(), ())
        self.assertIsNone(ownership.owner_of(grant.source_identity.session_id))

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_privacy_grant_withdrawn_while_waiting_for_ledger_lock_refuses_export(self):
        data = b"clean handoff text"
        ledger = self._durable_ledger()
        writer_waiting = Event()
        withdrawn = Event()
        real_lock = ledger._locked
        backend = Mock()
        backend.sanitize.side_effect = lambda packet, *, native_action: packet

        @contextmanager
        def observed_lock(*, blocking=True):
            if blocking:
                writer_waiting.set()
            with real_lock(blocking=blocking) as acquired:
                yield acquired

        def export():
            with outbound_privacy(nullcontext(backend), require_clean=Mock(return_value=None),
                                  authorize=lambda _channel, _destination: not withdrawn.is_set()):
                return export_selected(
                    policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                    grant=_grant(data), payloads={"art-1": data}, target_cli_name="claude-code",
                    target_cli_version="2.0.0", requested_destination="dest-alpha", requested_owner="owner-alice",
                    worker_id="worker-1", ownership=SessionOwnershipRegistry(), ledger=ledger, now_utc=_NOW,
                )

        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(ledger, "_locked", observed_lock):
            with real_lock():
                future = pool.submit(export)
                self.assertTrue(writer_waiting.wait(timeout=5))
                self.assertFalse(future.done())
                withdrawn.set()
            with self.assertRaises(CodeSenseiError) as refused:
                future.result(timeout=5)
        self.assertEqual(refused.exception.code, "outbound_privacy_grant_changed")
        self.assertEqual(refused.exception.effect_outcome, "not_sent")
        self.assertEqual(ledger.entries(), ())

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_privacy_grant_withdrawn_during_ledger_refresh_refuses_export(self):
        data = b"clean handoff text"
        ledger = self._durable_ledger()
        backend = Mock()
        backend.sanitize.side_effect = lambda packet, *, native_action: packet
        original_refresh = ledger._refresh
        receipt_verified = withdrawn = False

        def require_clean(packet, *, policy, native_action):
            nonlocal receipt_verified
            if packet.get("kind") == "authorized_session_export":
                receipt_verified = True

        def refresh():
            nonlocal withdrawn
            original_refresh()
            if receipt_verified:
                withdrawn = True

        with (
            patch.object(ledger, "_refresh", refresh),
            outbound_privacy(nullcontext(backend), require_clean=require_clean,
                              authorize=lambda _channel, _destination: not withdrawn),
            self.assertRaises(CodeSenseiError) as refused,
        ):
            export_selected(
                policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                grant=_grant(data), payloads={"art-1": data}, target_cli_name="claude-code",
                target_cli_version="2.0.0", requested_destination="dest-alpha", requested_owner="owner-alice",
                worker_id="worker-1", ownership=SessionOwnershipRegistry(), ledger=ledger, now_utc=_NOW,
            )

        self.assertTrue(withdrawn)
        self.assertEqual(refused.exception.code, "outbound_privacy_grant_changed")
        self.assertEqual(refused.exception.effect_outcome, "not_sent")
        self.assertEqual(SharingLedger(ledger_path=ledger._ledger_path).entries(), ())

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_privacy_session_closed_after_confirm_refuses_export_under_lock(self):
        from code_sensei.outbound_privacy import VerifiedPacket

        data = b"clean handoff text"
        ledger = self._durable_ledger()
        backend = Mock()
        backend.sanitize.side_effect = lambda packet, *, native_action: packet
        ctx = outbound_privacy(nullcontext(backend), require_clean=lambda *a, **kw: None)
        closed = False
        orig_confirm = VerifiedPacket.confirm

        def confirm_then_close(self_packet, packet):
            nonlocal closed
            orig_confirm(self_packet, packet)
            if packet.get("kind") == "authorized_session_export":
                # Simulate the owning context closing the privacy session
                # right after confirm() returns and before the export lock
                # is reacquired, without changing the sharing ledger.
                closed = True
                ctx.__exit__(None, None, None)

        ctx.__enter__()
        try:
            with (
                patch.object(VerifiedPacket, "confirm", confirm_then_close),
                self.assertRaises(CodeSenseiError) as refused,
            ):
                export_selected(
                    policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                    grant=_grant(data), payloads={"art-1": data}, target_cli_name="claude-code",
                    target_cli_version="2.0.0", requested_destination="dest-alpha", requested_owner="owner-alice",
                    worker_id="worker-1", ownership=SessionOwnershipRegistry(), ledger=ledger, now_utc=_NOW,
                )
        finally:
            if not closed:
                ctx.__exit__(None, None, None)

        self.assertTrue(closed)
        self.assertEqual(refused.exception.effect_outcome, "not_sent")
        self.assertEqual(SharingLedger(ledger_path=ledger._ledger_path).entries(), ())

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_final_privacy_authorization_can_revoke_the_ledger_grant(self):
        data = b"clean handoff text"
        grant = _grant(data)
        ledger = self._durable_ledger()
        other_writer = SharingLedger(ledger_path=ledger._ledger_path)
        backend = Mock()
        backend.sanitize.side_effect = lambda packet, *, native_action: packet
        real_lock = ledger._locked
        writer_held = False
        receipt_verified = False
        receipt_checks = 0

        @contextmanager
        def observed_lock(**options):
            nonlocal writer_held
            # Make a regression fail instead of blocking forever on its own lock.
            self.assertFalse(writer_held, "Authorization tried to reacquire the ledger writer lock")
            with real_lock(**options) as acquired:
                writer_held = True
                try:
                    yield acquired
                finally:
                    writer_held = False

        def require_clean(packet, *, policy, native_action):
            nonlocal receipt_verified
            if packet.get("kind") == "authorized_session_export":
                receipt_verified = True

        def authorize(_channel, _destination):
            nonlocal receipt_checks
            self.assertFalse(writer_held, "Authorization ran under the ledger writer lock")
            if receipt_verified:
                receipt_checks += 1
                if receipt_checks == 2:
                    other_writer.revoke(grant, revoked_by="owner-alice", reason="withdrawn", at=_CREATED)
            return True

        with (
            patch.object(ledger, "_locked", observed_lock),
            outbound_privacy(nullcontext(backend), require_clean=require_clean, authorize=authorize),
            self.assertRaises(CodeSenseiError) as refused,
        ):
            export_selected(
                policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                grant=grant, payloads={"art-1": data}, target_cli_name="claude-code", target_cli_version="2.0.0",
                requested_destination="dest-alpha", requested_owner="owner-alice", worker_id="worker-1",
                ownership=SessionOwnershipRegistry(), ledger=ledger, now_utc=_NOW,
            )

        self.assertEqual(receipt_checks, 2)
        self.assertEqual(refused.exception.code, "execution_sharing_unauthorized")
        self.assertEqual(refused.exception.effect_outcome, "not_sent")
        self.assertTrue(ledger.is_revoked(grant.grant_id))
        self.assertEqual([entry.event for entry in ledger.entries()], ["revoked"])

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_authorization_retries_stop_on_expiry_or_repeated_ledger_changes(self):
        data = b"clean handoff text"
        for scenario, audit_count, reason in (
            ("changes_once", 1, None),
            ("expires_after_change", 1, "expired"),
            ("keeps_changing", 3, "could not be stabilized"),
        ):
            with self.subTest(scenario=scenario):
                grant = _grant(data)
                ledger = self._durable_ledger()
                backend = Mock()
                backend.sanitize.side_effect = lambda packet, *, native_action: packet
                audit_entries = []
                receipt_verified = False
                receipt_checks = 0
                now = _NOW

                def require_clean(packet, *, policy, native_action):
                    nonlocal receipt_verified
                    if packet.get("kind") == "authorized_session_export":
                        receipt_verified = True

                def authorize(_channel, _destination):
                    nonlocal now, receipt_checks
                    if not receipt_verified:
                        return True
                    receipt_checks += 1
                    if receipt_checks == 1 or (scenario == "changes_once" and audit_entries):
                        return True
                    self.assertLess(len(audit_entries), 4, "Export authorization retried without a bound")
                    with ledger._locked(blocking=False) as acquired:
                        self.assertTrue(acquired, "Authorization ran under the ledger writer lock")
                    audit_entries.append(ledger.record(
                        event="granted", grant_id="fixture-audit", source_session_id="fixture-session",
                        destination=grant.destination, owner=grant.owner, content_digests=(), timestamp=_CREATED,
                    ))
                    if scenario == "expires_after_change":
                        now = datetime.fromisoformat(_EXPIRES)
                    return True

                def export():
                    return export_selected(
                        policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                        grant=grant, payloads={"art-1": data}, target_cli_name="claude-code", target_cli_version="2.0.0",
                        requested_destination="dest-alpha", requested_owner="owner-alice", worker_id="worker-1",
                        ownership=SessionOwnershipRegistry(), ledger=ledger,
                    )

                with (
                    patch("code_sensei.session_sharing.datetime", wraps=datetime) as clock,
                    outbound_privacy(nullcontext(backend), require_clean=require_clean, authorize=authorize),
                ):
                    clock.now.side_effect = lambda _tz: now
                    if reason is None:
                        exported = export()
                    else:
                        with self.assertRaises(CodeSenseiError) as refused:
                            export()
                        self.assertEqual(refused.exception.code, "execution_sharing_unauthorized")
                        self.assertIn(reason, str(refused.exception))
                        self.assertEqual(refused.exception.effect_outcome, "not_sent")

                self.assertEqual(len(audit_entries), audit_count)
                retained = SharingLedger(ledger_path=ledger._ledger_path).entries()
                if reason is None:
                    *prior, receipt = retained
                    self.assertEqual(prior, audit_entries)
                    self.assertEqual(receipt.event, "exported")
                    self.assertEqual(receipt.entry_digest, exported["ledger_entry_digest"])
                else:
                    self.assertEqual(retained, tuple(audit_entries))

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_contended_export_returns_the_verified_packet_and_its_ledger_receipt(self):
        data = b"clean handoff text"
        ledger = self._durable_ledger()
        writer_waiting = Event()
        real_lock = ledger._locked
        verified = []
        backend = Mock()
        backend.sanitize.side_effect = lambda packet, *, native_action: packet

        def require_clean(packet, *, policy, native_action):
            if packet.get("kind") == "authorized_session_export":
                verified.append(stage_wire_bytes(packet))

        @contextmanager
        def observed_lock(*, blocking=True):
            if blocking:
                writer_waiting.set()
            with real_lock(blocking=blocking) as acquired:
                yield acquired

        def export():
            with outbound_privacy(nullcontext(backend), require_clean=require_clean):
                return export_selected(
                    policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                    grant=_grant(data), payloads={"art-1": data}, target_cli_name="claude-code",
                    target_cli_version="2.0.0", requested_destination="dest-alpha", requested_owner="owner-alice",
                    worker_id="worker-1", ownership=SessionOwnershipRegistry(), ledger=ledger, now_utc=_NOW,
                )

        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(ledger, "_locked", observed_lock):
            with real_lock():
                future = pool.submit(export)
                self.assertTrue(writer_waiting.wait(timeout=5))
                self.assertFalse(future.done())
                self.assertEqual(ledger.entries(), ())
            exported = future.result(timeout=5)

        (receipt,) = ledger.entries()
        self.assertEqual(receipt.event, "exported")
        self.assertEqual(exported["ledger_entry_id"], receipt.entry_id)
        self.assertEqual(exported["ledger_entry_digest"], receipt.entry_digest)
        self.assertEqual(verified, [stage_wire_bytes(exported)])

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_structured_attachment_requires_one_bounded_json_value(self):
        policy = SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"}))
        for label, data, expected in (
            ("trailing-wrapper-member", b'{"fixture":true},"extra":42', None),
            ("trailing-array-member", b'[],"extra":42', None),
            ("duplicate-wrapper-member", b'[],"content":{}', None),
            ("duplicate-object-key", b'{"fixture":true,"fixture":false}', None),
            ("trailing-document", b'{}[]', None),
            ("object", b' {"fixture": true}\n', {"fixture": True}),
            ("array", b' [{"fixture": true}, 42]\n', [{"fixture": True}, 42]),
            ("plain-text", b"Clean handoff text", "Clean handoff text"),
        ):
            with self.subTest(label=label):
                ledger = self._durable_ledger()
                backend = Mock()
                backend.sanitize.side_effect = lambda packet, *, native_action: packet
                verifier = Mock(return_value=None)
                args = dict(
                    policy=policy, grant=_grant(data), payloads={"art-1": data},
                    target_cli_name="claude-code", target_cli_version="2.0.0",
                    requested_destination="dest-alpha", requested_owner="owner-alice",
                    worker_id="worker-1", ownership=SessionOwnershipRegistry(), ledger=ledger, now_utc=_NOW,
                )
                with outbound_privacy(nullcontext(backend), require_clean=verifier):
                    if expected is None:
                        with self.assertRaises(CodeSenseiError) as refused:
                            export_selected(**args)
                    else:
                        result = export_selected(**args)
                if expected is None:
                    self.assertEqual(refused.exception.code, "outbound_privacy_unavailable")
                    self.assertEqual(refused.exception.effect_outcome, "not_sent")
                    self.assertEqual(str(refused.exception), "Selected attachment is not a bounded JSON document.")
                    self.assertIsNone(refused.exception.__context__)
                    backend.sanitize.assert_not_called()
                    verifier.assert_not_called()
                    self.assertEqual(ledger.entries(), ())
                else:
                    backend.sanitize.assert_called_once_with({"contents": [expected]}, native_action="continue")
                    self.assertEqual(result["items"][0]["content"], data.decode("utf-8"))
                    self.assertEqual([entry.event for entry in ledger.entries()], ["exported"])

    @unittest.skipUnless(os.name == "posix", "Requires POSIX file locking")
    def test_receipt_policy_refusal_or_mutation_leaves_no_export_record(self):
        data = b"clean handoff text"
        for mutate, expected in ((False, "outbound_privacy_unavailable"), (True, "outbound_privacy_changed")):
            with self.subTest(mutate=mutate):
                ledger = self._durable_ledger()
                backend = Mock()
                backend.sanitize.side_effect = lambda packet, *, native_action: packet

                def require_clean(packet, *, policy, native_action):
                    if "ledger_entry_digest" in packet:
                        if not mutate:
                            raise ValueError("Synthetic policy refuses exports with receipts")
                        packet["ledger_entry_digest"] = "0" * 64

                with outbound_privacy(nullcontext(backend), require_clean=require_clean):
                    with self.assertRaises(CodeSenseiError) as refused:
                        export_selected(
                            policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                            grant=_grant(data), payloads={"art-1": data}, target_cli_name="claude-code",
                            target_cli_version="2.0.0", requested_destination="dest-alpha",
                            requested_owner="owner-alice", worker_id="worker-1",
                            ownership=SessionOwnershipRegistry(), ledger=ledger, now_utc=_NOW,
                        )
                self.assertEqual(refused.exception.code, expected)
                self.assertEqual(refused.exception.effect_outcome, "not_sent")
                self.assertEqual(ledger.entries(), ())

    def test_expiry_revocation_destination_and_digest_mismatch(self):
        data = b"artifact body"
        policy = SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"}))
        ownership = SessionOwnershipRegistry()
        ledger = self._durable_ledger()

        # Expired grant
        expired = _grant(data, expires_at=_PAST)
        with self.assertRaises(CodeSenseiError) as ctx:
            export_selected(
                policy=policy, grant=expired, payloads={"art-1": data},
                target_cli_name="claude-code", target_cli_version="2.0.0",
                requested_destination="dest-alpha", requested_owner="owner-alice",
                worker_id="w1", ownership=ownership, ledger=ledger, now_utc=_NOW,
            )
        self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")

        # Unapproved destination
        grant = _grant(data)
        with self.assertRaises(CodeSenseiError) as ctx:
            export_selected(
                policy=policy, grant=grant, payloads={"art-1": data},
                target_cli_name="claude-code", target_cli_version="2.0.0",
                requested_destination="dest-evil", requested_owner="owner-alice",
                worker_id="w1", ownership=ownership, ledger=ledger, now_utc=_NOW,
            )
        self.assertEqual(ctx.exception.code, "execution_destination_unapproved")

        # Digest mismatch
        with self.assertRaises(CodeSenseiError) as ctx:
            export_selected(
                policy=policy, grant=grant, payloads={"art-1": b"tampered body"},
                target_cli_name="claude-code", target_cli_version="2.0.0",
                requested_destination="dest-alpha", requested_owner="owner-alice",
                worker_id="w1", ownership=ownership, ledger=ledger, now_utc=_NOW,
            )
        self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")

        # Durable revocation persists across fresh SharingLedger instances.
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmpdir:
            ledger_file = Path(tmpdir) / "sharing-ledger.json"
            ledger1 = SharingLedger(ledger_path=ledger_file)
            rev = ledger1.revoke(grant, revoked_by="owner-alice", reason="rotated", at="2026-12-21T07:50:00Z")
            self.assertEqual(rev.retraction_note, RETRACTION_DISCLOSURE)

            # Fresh ledger instance pointing to same durable ledger path refuses!
            ledger2 = SharingLedger(ledger_path=ledger_file)
            with self.assertRaises(CodeSenseiError) as ctx:
                export_selected(
                    policy=policy, grant=grant, payloads={"art-1": data},
                    target_cli_name="claude-code", target_cli_version="2.0.0",
                    requested_destination="dest-alpha", requested_owner="owner-alice",
                    worker_id="w1", ownership=ownership, ledger=ledger2, now_utc=_NOW,
                )
            self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")
            self.assertNotIn("artifact body", ledger_file.read_text(encoding="utf-8"))

        # Non-durable in-memory revoke() refuses rather than silently losing revocation.
        in_mem = SharingLedger()
        with self.assertRaises(CodeSenseiError) as ctx:
            in_mem.revoke(grant, revoked_by="owner-alice", reason="rotated", at="2026-12-21T07:50:00Z")
        self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")

        # Durable revocation also blocks subsequent access on the same durable ledger.
        rev = ledger.revoke(grant, revoked_by="owner-alice", reason="rotated", at="2026-12-21T07:50:00Z")
        self.assertEqual(rev.retraction_note, RETRACTION_DISCLOSURE)
        with self.assertRaises(CodeSenseiError) as ctx:
            export_selected(
                policy=policy, grant=grant, payloads={"art-1": data},
                target_cli_name="claude-code", target_cli_version="2.0.0",
                requested_destination="dest-alpha", requested_owner="owner-alice",
                worker_id="w1", ownership=ownership, ledger=ledger, now_utc=_NOW,
            )
        self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")


if __name__ == "__main__":
    unittest.main()
