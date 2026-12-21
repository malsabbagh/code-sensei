"""Tests for opt-in session and artifact sharing, ownership, expiry, and revocation."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import unittest

from code_sensei.errors import CodeSenseiError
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
