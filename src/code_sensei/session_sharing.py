"""Opt-in session and artifact sharing with explicit grants and revocation ledger.

Default policy is OFF: no sessions or artifacts are exported and none are
resumed implicitly. When explicitly enabled:
  - A grant binds source identity, exact selected content digests, approved
    destination, owner, created_at/expires_at, and retention policy.
  - ``credential_sharing``, ``tool_approval``, and ``publication_authority``
    must remain ``False``.
  - Same-CLI native continuation is strictly separated from sanitized cross-CLI
    handoff (unsupported cross-CLI native resume returns a typed refusal).
  - Exclusive session ownership is claimed before decoding/screening payloads
    to prevent concurrent mutation or continuation.
  - Revocation prevents subsequent authorized access and explicitly records
    that revocation does not retract copies already delivered.
  - A separate hash/revocation ledger stores identities and digests only — never
    shared content bytes or credentials. Supply ``ledger_path`` to persist
    revocations durably across ledger instances and processes.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Iterator, Literal, Mapping, Sequence
import uuid

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    _fcntl = None

from .execution_modes import base_disclosure, redact_secrets, refuse
from .paths import safe_relative
from .errors import CodeSenseiError
from .outbound_privacy import (
    VerifiedPacket,
    bind_privacy_task,
    privacy_enabled,
    project_packet,
    refuse_opaque_outbound,
    verify_packet,
)
from .sanitization import SanitizationSession, sanitize_outbound_call
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest, loads_stage_wire, screen_sensitive, stage_wire_bytes

ShareMode = Literal["native-continuation", "sanitized-handoff"]
ContentKind = Literal["artifact", "summary", "sanitized_context", "native_session"]
_MAX_EXPORT_AUTHORIZATION_CHECKS = 3

RETRACTION_DISCLOSURE = (
    "Revocation prevents subsequent authorized access; it does not retract copies already delivered to an authorized destination."
)


def _parse_utc(value: str, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        refuse("execution_sharing_unauthorized", f"{field_name} must be an ISO-8601 UTC timestamp ending in Z.")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        refuse("execution_sharing_unauthorized", f"{field_name} is not a valid ISO-8601 UTC timestamp.")
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        refuse("execution_sharing_unauthorized", f"{field_name} must use UTC offset zero.")
    return parsed


def _require_export_unexpired(expires_at: datetime | None, now_utc: datetime | None) -> None:
    if expires_at is not None:
        current = datetime.now(timezone.utc) if now_utc is None else now_utc
        if current >= expires_at:
            refuse("execution_sharing_unauthorized", "Session sharing grant has expired.")


@dataclass(frozen=True, slots=True)
class SourceIdentity:
    """Identity of the CLI/session producing selected share content."""

    cli_name: str
    cli_version: str
    session_id: str
    source_digest: str

    def __post_init__(self) -> None:
        for field_name in ("cli_name", "cli_version", "session_id"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                refuse("execution_sharing_unauthorized", f"Source identity requires non-empty {field_name}.")
        if not isinstance(self.source_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", self.source_digest):
            refuse("execution_sharing_unauthorized", "Source identity requires an exact SHA-256 source_digest.")


@dataclass(frozen=True, slots=True)
class SelectedContent:
    """One explicitly selected artifact/context entry bound by SHA-256."""

    artifact_id: str
    relative_path: str
    sha256: str
    size_bytes: int
    kind: ContentKind

    def __post_init__(self) -> None:
        if not isinstance(self.artifact_id, str) or not self.artifact_id.strip():
            refuse("execution_sharing_unauthorized", "Selected content requires non-empty artifact_id.")
        safe_relative(self.relative_path)
        if not isinstance(self.sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", self.sha256):
            refuse("execution_sharing_unauthorized", "Selected content requires an exact lowercase SHA-256 digest.")
        if type(self.size_bytes) is not int or not 0 <= self.size_bytes <= 16 * 1024 * 1024:
            refuse("execution_sharing_unauthorized", "Selected content size_bytes must be a bounded non-negative integer.")
        if self.kind not in {"artifact", "summary", "sanitized_context", "native_session"}:
            refuse("execution_sharing_unauthorized", "Unsupported selected content kind.")


@dataclass(frozen=True, slots=True)
class SessionShareGrant:
    """Scoped, expiring, revocable sharing grant; never grants extra authority."""

    grant_id: str
    source_identity: SourceIdentity
    selected_content: tuple[SelectedContent, ...]
    destination: str
    owner: str
    created_at: str
    expires_at: str
    retention_policy: str
    mode: ShareMode
    credential_sharing: bool = False
    tool_approval: bool = False
    publication_authority: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.grant_id, str) or not self.grant_id.strip():
            refuse("execution_sharing_unauthorized", "Grant requires a non-empty grant_id.")
        if not self.selected_content:
            refuse("execution_sharing_unauthorized", "Grant must explicitly select at least one content item.")
        if not isinstance(self.destination, str) or not self.destination.strip():
            refuse("execution_destination_unapproved", "Grant requires an explicit destination.")
        if not isinstance(self.owner, str) or not self.owner.strip():
            refuse("execution_sharing_unauthorized", "Grant requires an explicit owner.")
        if not isinstance(self.retention_policy, str) or not self.retention_policy.strip():
            refuse("execution_sharing_unauthorized", "Grant requires an explicit retention_policy.")
        if self.mode not in {"native-continuation", "sanitized-handoff"}:
            refuse("execution_native_continuation_unsupported", "Unsupported sharing mode.")
        if self.credential_sharing:
            refuse("execution_sharing_unauthorized", "Credential sharing is disabled and cannot be enabled via session grants.")
        if self.tool_approval:
            refuse("execution_sharing_unauthorized", "Session sharing grants cannot convey tool approval.")
        if self.publication_authority:
            refuse("execution_sharing_unauthorized", "Session sharing grants cannot convey publication authority.")
        created = _parse_utc(self.created_at, "created_at")
        expires = _parse_utc(self.expires_at, "expires_at")
        if expires <= created:
            refuse("execution_sharing_unauthorized", "Grant expires_at must be strictly after created_at.")
        ids = [item.artifact_id for item in self.selected_content]
        if len(set(ids)) != len(ids):
            refuse("execution_sharing_unauthorized", "Grant contains duplicate artifact IDs.")

    def metadata_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "source_identity": asdict(self.source_identity),
            "selected_content_digests": [
                {"artifact_id": item.artifact_id, "sha256": item.sha256, "kind": item.kind, "size_bytes": item.size_bytes}
                for item in self.selected_content
            ],
            "destination": self.destination,
            "owner": self.owner,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "retention_policy": self.retention_policy,
            "mode": self.mode,
            "credential_sharing": False,
            "tool_approval": False,
            "publication_authority": False,
        }


@dataclass(frozen=True, slots=True)
class LedgerEntry:
    """Hash/revocation ledger entry containing metadata and digests only."""

    entry_id: str
    event: Literal["granted", "exported", "revoked", "refused"]
    grant_id: str
    source_session_id: str
    destination: str
    owner: str
    content_digests: tuple[str, ...]
    timestamp: str
    reason: str | None = None
    retraction_note: str | None = None
    entry_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SharingLedger:
    """Separate append-only hash/revocation ledger (stores zero content bytes).

    When ``ledger_path`` is supplied, revocations and entries are atomically
    persisted to disk (mode ``0o600``) and reloaded on every revocation check
    so a fresh ``SharingLedger(ledger_path=...)`` instance or separate process
    enforces prior revocations durably.
    """

    def __init__(self, *, ledger_path: str | Path | None = None) -> None:
        self._ledger_path = Path(ledger_path) if ledger_path is not None else None
        self._entries: list[LedgerEntry] = []
        self._revoked: dict[str, dict[str, str]] = {}
        self._refresh()

    def _load(self) -> tuple[list[LedgerEntry], dict[str, dict[str, str]]]:
        if self._ledger_path is None or not self._ledger_path.exists():
            return self._entries, self._revoked
        raw = json.loads(self._ledger_path.read_text(encoding="utf-8"))
        entries = [
            LedgerEntry(
                entry_id=item["entry_id"],
                event=item["event"],
                grant_id=item["grant_id"],
                source_session_id=item["source_session_id"],
                destination=item["destination"],
                owner=item["owner"],
                content_digests=tuple(item["content_digests"]),
                timestamp=item["timestamp"],
                reason=item.get("reason"),
                retraction_note=item.get("retraction_note"),
                entry_digest=item.get("entry_digest", ""),
            )
            for item in raw.get("entries", [])
        ]
        return entries, dict(raw.get("revoked", {}))

    def _persist(self) -> None:
        if self._ledger_path is None:
            return
        self._ledger_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        payload = {
            "format_version": 1,
            "revoked": self._revoked,
            "entries": [entry.to_dict() for entry in self._entries],
        }
        tmp_path = self._ledger_path.with_suffix(self._ledger_path.suffix + f".tmp-{uuid.uuid4().hex[:8]}")
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self._ledger_path)

    def _refresh(self) -> None:
        self._entries, self._revoked = self._load()

    def _generation(self) -> tuple[int, int, int, int, int] | None:
        if self._ledger_path is None:
            return None
        try:
            info = self._ledger_path.stat()
        except FileNotFoundError:
            return None
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    @contextmanager
    def _locked(self, *, blocking: bool = True) -> Iterator[bool]:
        if self._ledger_path is None or _fcntl is None:
            yield True
            return
        self._ledger_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_path = self._ledger_path.with_suffix(self._ledger_path.suffix + ".lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            operation = _fcntl.LOCK_EX if blocking else _fcntl.LOCK_EX | _fcntl.LOCK_NB
            try:
                _fcntl.flock(fd, operation)
            except BlockingIOError:
                if blocking:
                    raise
                yield False
                return
            try:
                yield True
            finally:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
        finally:
            os.close(fd)

    @contextmanager
    def _lock_for_export(
        self, grant_id: str, verified: VerifiedPacket, packet: dict[str, Any],
        *, expires_at: datetime | None, now_utc: datetime | None,
    ) -> Iterator[None]:
        for _ in range(_MAX_EXPORT_AUTHORIZATION_CHECKS):
            with self._locked():
                self._refresh()
                if grant_id in self._revoked:
                    refuse("execution_sharing_unauthorized", "Session sharing grant has been revoked.")
                _require_export_unexpired(expires_at, now_utc)
                generation = self._generation()
            # The authorizer can write to this ledger. Confirm outside the lock
            # and retry any wait or change before using the refreshed state.
            verified.confirm(packet)
            with self._locked(blocking=False) as acquired:
                if acquired and self._generation() == generation:
                    verified.require_open()
                    yield
                    return
            _require_export_unexpired(expires_at, now_utc)
        refuse("execution_sharing_unauthorized", "Session sharing ledger could not be stabilized for export.")

    def record(
        self,
        *,
        event: Literal["granted", "exported", "revoked", "refused"],
        grant_id: str,
        source_session_id: str,
        destination: str,
        owner: str,
        content_digests: Sequence[str],
        timestamp: str,
        reason: str | None = None,
        retraction_note: str | None = None,
        _refresh_first: bool = True,
        _export_expires_at: datetime | None = None,
        _now_utc: datetime | None = None,
        _prepare_export: Callable[[LedgerEntry], tuple[VerifiedPacket, dict[str, Any]] | None] | None = None,
    ) -> LedgerEntry:
        entry_id = str(uuid.uuid4())
        selected_digests = tuple(content_digests)
        body = {
            "entry_id": entry_id,
            "event": event,
            "grant_id": grant_id,
            "source_session_id": source_session_id,
            "destination": destination,
            "owner": owner,
            "content_digests": list(selected_digests),
            "timestamp": timestamp,
            "reason": reason,
            "retraction_note": retraction_note,
        }
        entry = LedgerEntry(
            entry_id=entry_id,
            event=event,
            grant_id=grant_id,
            source_session_id=source_session_id,
            destination=destination,
            owner=owner,
            content_digests=selected_digests,
            timestamp=timestamp,
            reason=reason,
            retraction_note=retraction_note,
            entry_digest=digest(body),
        )
        # Screen the candidate receipt before taking the writer lock.
        prepared = (
            _prepare_export(entry) if event == "exported" and _prepare_export is not None else None
        )
        lock = self._locked() if prepared is None else self._lock_for_export(
            grant_id, *prepared, expires_at=_export_expires_at, now_utc=_now_utc,
        )
        with lock:
            if prepared is None and (_refresh_first or event == "exported"):
                self._refresh()
            if event == "exported":
                if grant_id in self._revoked:
                    refuse("execution_sharing_unauthorized", "Session sharing grant has been revoked.")
                if prepared is not None:
                    verified, packet = prepared
                    if stage_wire_bytes(packet) != verified.wire:
                        refuse("outbound_privacy_changed", "Outbound privacy verification refused the operation.")
                _require_export_unexpired(_export_expires_at, _now_utc)
            self._entries.append(entry)
            self._persist()
            return entry

    def revoke(self, grant: SessionShareGrant, *, revoked_by: str, reason: str, at: str) -> LedgerEntry:
        if not self.durable:
            refuse(
                "execution_sharing_unauthorized",
                "Revocation requires a durable SharingLedger(ledger_path=...) so revocations persist across instances and processes.",
            )
        _parse_utc(at, "revoked_at")
        if not revoked_by.strip() or not reason.strip():
            refuse("execution_sharing_unauthorized", "Revocation requires revoked_by and reason.")
        with self._locked():
            self._refresh()
            self._revoked[grant.grant_id] = {"revoked_by": revoked_by, "reason": reason, "at": at}
            entry_id = str(uuid.uuid4())
            content_digests = tuple(item.sha256 for item in grant.selected_content)
            body = {
                "entry_id": entry_id,
                "event": "revoked",
                "grant_id": grant.grant_id,
                "source_session_id": grant.source_identity.session_id,
                "destination": grant.destination,
                "owner": grant.owner,
                "content_digests": list(content_digests),
                "timestamp": at,
                "reason": reason,
                "retraction_note": RETRACTION_DISCLOSURE,
            }
            entry = LedgerEntry(
                entry_id=entry_id,
                event="revoked",
                grant_id=grant.grant_id,
                source_session_id=grant.source_identity.session_id,
                destination=grant.destination,
                owner=grant.owner,
                content_digests=content_digests,
                timestamp=at,
                reason=reason,
                retraction_note=RETRACTION_DISCLOSURE,
                entry_digest=digest(body),
            )
            self._entries.append(entry)
            self._persist()
            return entry

    def is_revoked(self, grant_id: str) -> bool:
        _, revoked = self._load()
        return grant_id in revoked

    @property
    def durable(self) -> bool:
        return self._ledger_path is not None and _fcntl is not None

    def entries(self) -> tuple[LedgerEntry, ...]:
        entries, _ = self._load()
        return tuple(entries)


class SessionOwnershipRegistry:
    """Exclusive ownership registry refusing concurrent session mutation/resume."""

    def __init__(self) -> None:
        self._owners: dict[str, str] = {}

    def claim(self, session_id: str, worker_id: str) -> None:
        if not session_id or not worker_id:
            refuse("execution_sharing_unauthorized", "Session ownership requires session_id and worker_id.")
        existing = self._owners.get(session_id)
        if existing is not None and existing != worker_id:
            refuse(
                "execution_isolation_unavailable",
                "Session is already exclusively owned by another worker; concurrent mutation or continuation is refused.",
                exit_code=4,
            )
        self._owners[session_id] = worker_id

    def release(self, session_id: str, worker_id: str) -> None:
        existing = self._owners.get(session_id)
        if existing is not None and existing != worker_id:
            refuse(
                "execution_sharing_unauthorized",
                "Only the owning worker may release a session lease.",
            )
        self._owners.pop(session_id, None)

    def owner_of(self, session_id: str) -> str | None:
        return self._owners.get(session_id)


@dataclass(frozen=True, slots=True)
class SharingPolicy:
    """Opt-in policy; defaults strictly to disabled."""

    enabled: bool = False
    approved_destinations: frozenset[str] = field(default_factory=frozenset)


def sanitize_handoff_context(
    payloads: Mapping[str, Any],
    *,
    task_scope: str | None = None,
    backend: Any = None,
    restriction_hook: Any = None,
    session: SanitizationSession | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Pseudonymize cross-CLI handoff payloads locally and return ``(sanitized, report)``."""
    active = session or SanitizationSession(
        task_scope=task_scope or "session-handoff",
        backend=backend,
        restriction_hook=restriction_hook,
    )
    return sanitize_outbound_call(payloads, session=active, call_label="session-handoff")


def export_selected(
    *,
    policy: SharingPolicy,
    grant: SessionShareGrant | None,
    payloads: Mapping[str, bytes],
    target_cli_name: str,
    target_cli_version: str,
    requested_destination: str,
    requested_owner: str,
    worker_id: str,
    ownership: SessionOwnershipRegistry,
    ledger: SharingLedger,
    now_utc: datetime | None = None,
    secrets: Sequence[str | bytes] = (),
    sanitize_and_continue: bool = False,
    sanitization_session: SanitizationSession | None = None,
    sanitization_backend: Any = None,
    restriction_hook: Any = None,
) -> dict[str, Any]:
    """Validate and authorize a scoped export/handoff; zero implicit sharing.

    Note: Returned ``items[].content`` for ``native-continuation`` contains
    redacted native session content and MUST NOT be persisted or logged outside
    the authorized target consumer (``content_sensitive: True``). The separate
    ``SharingLedger`` never stores content bytes.
    """
    current = datetime.now(timezone.utc) if now_utc is None else now_utc
    now_iso = current.strftime("%Y-%m-%dT%H:%M:%SZ")

    if not policy.enabled or grant is None:
        refuse(
            "execution_sharing_unauthorized",
            "Session sharing is disabled by default; an explicit policy opt-in and grant are required.",
        )

    if not ledger.durable:
        refuse(
            "execution_sharing_unauthorized",
            "Session sharing export requires a durable file-backed SharingLedger(ledger_path=...) so revocations persist across instances and processes.",
        )

    if ledger.is_revoked(grant.grant_id):
        ledger.record(
            event="refused",
            grant_id=grant.grant_id,
            source_session_id=grant.source_identity.session_id,
            destination=requested_destination,
            owner=requested_owner,
            content_digests=[item.sha256 for item in grant.selected_content],
            timestamp=now_iso,
            reason="grant_revoked",
            retraction_note=RETRACTION_DISCLOSURE,
        )
        refuse("execution_sharing_unauthorized", "Session sharing grant has been revoked.")

    expires = _parse_utc(grant.expires_at, "expires_at")
    if current >= expires:
        ledger.record(
            event="refused",
            grant_id=grant.grant_id,
            source_session_id=grant.source_identity.session_id,
            destination=requested_destination,
            owner=requested_owner,
            content_digests=[item.sha256 for item in grant.selected_content],
            timestamp=now_iso,
            reason="grant_expired",
        )
        refuse("execution_sharing_unauthorized", "Session sharing grant has expired.")

    if requested_destination not in policy.approved_destinations or requested_destination != grant.destination:
        refuse(
            "execution_destination_unapproved",
            "Requested destination is unapproved or does not match the sharing grant.",
        )
    if requested_owner != grant.owner:
        refuse(
            "execution_sharing_unauthorized",
            "Requested owner does not match the sharing grant owner.",
        )

    # Strict separation: same-CLI native continuation vs sanitized cross-CLI handoff.
    if grant.mode == "native-continuation":
        refuse_opaque_outbound()
        if sanitize_and_continue:
            refuse(
                "execution_native_continuation_unsupported",
                "Local sanitize-and-continue applies to sanitized-handoff payloads, not opaque native_session blobs.",
            )
        if target_cli_name != grant.source_identity.cli_name or target_cli_version != grant.source_identity.cli_version:
            refuse(
                "execution_native_continuation_unsupported",
                "Native session continuation requires the exact same CLI and version; cross-CLI native import is refused.",
            )
    else:
        if any(item.kind == "native_session" for item in grant.selected_content):
            refuse(
                "execution_native_continuation_unsupported",
                "Sanitized cross-CLI handoff forbids native_session payloads; select sanitized artifacts/context only.",
            )

    bind_privacy_task("session-handoff", grant.grant_id)
    privacy_required = privacy_enabled()
    active_sanitizer: SanitizationSession | None = None
    if sanitize_and_continue:
        active_sanitizer = sanitization_session or SanitizationSession(
            task_scope=f"handoff:{grant.grant_id}",
            backend=sanitization_backend,
            restriction_hook=restriction_hook,
        )

    # Claim exclusive ownership BEFORE decoding/screening payloads so concurrent
    # callers cannot stage or redact content while another worker owns the session.
    already_owned_by_caller = ownership.owner_of(grant.source_identity.session_id) == worker_id
    if grant.mode == "native-continuation":
        ownership.claim(grant.source_identity.session_id, worker_id)

    try:
        # Exact content allowlist check: reject unrequested extras and verify digests.
        allowed_ids = {item.artifact_id for item in grant.selected_content}
        extra_ids = set(payloads.keys()) - allowed_ids
        if extra_ids:
            refuse(
                "execution_sharing_unauthorized",
                "Export payload contains items outside the grant's explicit content selection.",
            )

        exported_items: list[dict[str, Any]] = []
        for item in grant.selected_content:
            if item.artifact_id not in payloads:
                refuse("execution_sharing_unauthorized", "Selected artifact payload is missing.")
            raw = payloads[item.artifact_id]
            if not isinstance(raw, bytes) or len(raw) != item.size_bytes:
                refuse("execution_sharing_unauthorized", "Selected artifact size does not match the grant.")
            actual_sha = hashlib.sha256(raw).hexdigest()
            if actual_sha != item.sha256:
                refuse("execution_sharing_unauthorized", "Selected artifact SHA-256 digest does not match the grant.")
            try:
                text = raw.decode("utf-8", "strict")
            except UnicodeDecodeError:
                if not privacy_enabled():
                    raise
                refuse("outbound_privacy_unavailable", "Selected attachment is not UTF-8 text.")
            if active_sanitizer is not None:
                sanitized = active_sanitizer.sanitize_text(
                    text,
                    path_label=f"handoff:{item.artifact_id}:{item.relative_path}",
                )
                if secrets:
                    sanitized = redact_secrets(sanitized, secrets=secrets)
                # Defense-in-depth: never silently export a credential pattern
                # that a minimal or custom sanitizer failed to remove.
                screen_sensitive({"artifact_id": item.artifact_id, "text": sanitized})
            else:
                screen_sensitive({"artifact_id": item.artifact_id, "text": text})
                sanitized = redact_secrets(text, secrets=secrets)
            exported_items.append({
                "artifact_id": item.artifact_id,
                "relative_path": item.relative_path,
                "kind": item.kind,
                "sha256": actual_sha,
                "size_bytes": len(raw),
                "content": sanitized,
            })

        result = {
            "kind": "authorized_session_export",
            "grant_id": grant.grant_id,
            "mode": grant.mode,
            "source_identity": asdict(grant.source_identity),
            "target_cli": {"cli_name": target_cli_name, "cli_version": target_cli_version},
            "destination": grant.destination,
            "owner": grant.owner,
            "retention_policy": grant.retention_policy,
            "expires_at": grant.expires_at,
            "consumer_starts_fresh_session": grant.mode == "sanitized-handoff",
            "ownership_release_required": grant.mode == "native-continuation",
            "content_sensitive": grant.mode == "native-continuation",
            "ledger_durable": ledger.durable,
            "credential_sharing": False,
            "tool_approval": False,
            "publication_authority": False,
            "retraction_disclosure": RETRACTION_DISCLOSURE,
            "items": exported_items,
            **base_disclosure(),
        }
        if active_sanitizer is not None:
            result["sanitization"] = active_sanitizer.report()
        def prepare_export(entry: LedgerEntry) -> tuple[VerifiedPacket, dict[str, Any]] | None:
            result.update(ledger_entry_id=entry.entry_id, ledger_entry_digest=entry.entry_digest)
            if not privacy_required:
                return None
            sealed = _screen_export(result, secrets=secrets, allow_changes=sanitize_and_continue)
            return sealed, result

        ledger.record(
            event="exported",
            grant_id=grant.grant_id,
            source_session_id=grant.source_identity.session_id,
            destination=grant.destination,
            owner=grant.owner,
            content_digests=[item.sha256 for item in grant.selected_content],
            timestamp=now_iso,
            _export_expires_at=expires,
            _now_utc=now_utc,
            _prepare_export=prepare_export,
        )
    except BaseException:
        if grant.mode == "native-continuation" and not already_owned_by_caller:
            ownership.release(grant.source_identity.session_id, worker_id)
        raise

    return result


def _screen_export(result: dict, *, secrets: Sequence[str | bytes], allow_changes: bool) -> VerifiedPacket:
    destination = result["destination"]
    items = result["items"]
    contents = []
    for item in items:
        content = item["content"]
        if item["kind"] == "sanitized_context" and content.lstrip().startswith(("{", "[")):
            try:
                wrapped = loads_stage_wire(b'{"content":' + content.encode("utf-8") + b"}")
            except CodeSenseiError:
                wrapped = {}
            # The object-only loader also validates arrays through this wrapper.
            # Any additional member means the attachment was not one JSON value.
            if wrapped.keys() != {"content"}:
                refuse("outbound_privacy_unavailable", "Selected attachment is not a bounded JSON document.")
            content = wrapped["content"]
        contents.append(content)
    projected = project_packet({"contents": contents}, channel="session-handoff", destination=destination,
                               allow_changes=allow_changes, max_bytes=MAX_DOCUMENT_BYTES)
    verify_packet(projected, channel="session-handoff", destination=destination, max_bytes=MAX_DOCUMENT_BYTES)
    for item, before, after in zip(items, contents, projected["contents"]):
        if before != after:
            item["content"] = after if type(after) is str else canonical_bytes(after).decode("utf-8")
        if secrets and redact_secrets(item["content"], secrets=secrets) != item["content"]:
            refuse("outbound_privacy_rejected", "The projected attachment still contains restricted text.")
    screen_sensitive(result)
    sealed = verify_packet(result, channel="session-handoff", destination=destination, max_bytes=MAX_DOCUMENT_BYTES)
    if sealed is None:
        refuse("outbound_privacy_unavailable", "Outbound privacy verification refused the operation.")
    return sealed
