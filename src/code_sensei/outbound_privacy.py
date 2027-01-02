"""Optional, in-process screening for Code Sensei's last outbound boundaries."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Protocol

from .errors import CodeSenseiError
from .validation import MAX_STAGE_WIRE_BYTES, loads_stage_wire, stage_wire_bytes


class ProjectionSession(Protocol):
    def sanitize(self, packet: Any, *, native_action: str = "continue") -> Any: ...


class CleanVerifier(Protocol):
    def __call__(self, packet: Any, *, policy: dict | None = None, native_action: str = "continue") -> None: ...


def _refuse(code: str, *, outcome: str = "not_sent") -> None:
    raise CodeSenseiError(code, "Outbound privacy verification refused the operation.",
                          exit_code=3, effect_outcome=outcome) from None


@dataclass(slots=True)
class PrivacyCounters:
    """Task-local totals with no request content, destinations or pseudonyms."""

    projected: int = 0
    changed: int = 0
    verified: int = 0


@dataclass(slots=True)
class _Privacy:
    session: ProjectionSession
    require_clean: CleanVerifier
    policy: bytes | None
    authorize: Callable[[str, str], bool] | None
    counters: PrivacyCounters
    task: tuple[str, str] | None = None
    closed: bool = False

    def require_open(self, *, outcome: str = "not_sent") -> None:
        if self.closed:
            _refuse("outbound_privacy_unavailable", outcome=outcome)

    def check_grant(self, channel: str, destination: str, *, outcome: str = "not_sent") -> None:
        self.require_open(outcome=outcome)
        if self.authorize is None:
            return
        try:
            allowed = self.authorize(channel, destination)
        except Exception:
            allowed = False
        self.require_open(outcome=outcome)
        if allowed is not True:
            _refuse("outbound_privacy_grant_changed", outcome=outcome)


_active: ContextVar[_Privacy | None] = ContextVar("code_sensei_outbound_privacy", default=None)


@contextmanager
def outbound_privacy(
    session: AbstractContextManager[ProjectionSession],
    *,
    require_clean: CleanVerifier,
    policy: dict | None = None,
    authorize: Callable[[str, str], bool] | None = None,
) -> Iterator[PrivacyCounters]:
    """Enter one explicitly selected privacy session and close it at task exit."""
    if (_active.get() is not None or not callable(require_clean)
            or (authorize is not None and not callable(authorize))
            or (policy is not None and type(policy) is not dict)):
        _refuse("outbound_privacy_unavailable")
    stack = ExitStack()
    try:
        try:
            frozen_policy = None if policy is None else stage_wire_bytes(policy)
            entered = stack.enter_context(session)
            valid = callable(entered.sanitize)
        except Exception:
            valid = False
        if not valid:
            _refuse("outbound_privacy_unavailable")
        counters = PrivacyCounters()
        active = _Privacy(entered, require_clean, frozen_policy, authorize, counters)
        token = _active.set(active)
        try:
            yield counters
        finally:
            # A copied context can still hold this binding during teardown.
            active.closed = True
            _active.reset(token)
    finally:
        try:
            stack.close()
        except Exception:
            _refuse("outbound_privacy_unavailable", outcome="unknown")


def bind_privacy_task(kind: str, identity: str) -> None:
    """Prevent reuse of one active projection session by another product job."""
    active = _active.get()
    if active is not None:
        active.require_open()
        task = (kind, identity)
        if active.task is not None and active.task != task:
            _refuse("outbound_privacy_task_changed")
        active.task = task


def privacy_enabled() -> bool:
    """Report the privacy requirement even in a retained closed context."""
    return _active.get() is not None


def staged_run_privacy_key(run_id: str) -> str:
    """Return the existing durable privacy marker key for a staged run."""
    return f"staged-outbound-privacy:{run_id}"


def staged_run_requires_privacy(store: Any, run_id: str) -> bool:
    """Check a run's admitted privacy mode independently of the active session."""
    return store.setting(staged_run_privacy_key(run_id)) is not None


def refuse_opaque_outbound() -> None:
    """Hold a route whose complete model-visible input is outside our control."""
    if privacy_enabled():
        _refuse("outbound_privacy_unsupported")


def _same_shape(original: Any, projected: Any) -> bool:
    if type(original) is not type(projected):
        return False
    if type(original) is dict:
        return original.keys() == projected.keys() and all(
            _same_shape(value, projected[key]) for key, value in original.items()
        )
    if type(original) is list:
        return len(original) == len(projected) and all(
            _same_shape(before, after) for before, after in zip(original, projected)
        )
    return type(original) is str or original == projected


def _wire(packet: dict, max_bytes: int, outcome: str) -> bytes:
    try:
        if type(packet) is not dict:
            raise TypeError
        wire = stage_wire_bytes(packet)
    except CodeSenseiError as exc:
        if exc.code == "document_too_large":
            _refuse("outbound_privacy_capacity", outcome=outcome)
        _refuse("outbound_privacy_unavailable", outcome=outcome)
    except Exception:
        _refuse("outbound_privacy_unavailable", outcome=outcome)
    if len(wire) > max_bytes:
        _refuse("outbound_privacy_capacity", outcome=outcome)
    return wire


def project_packet(
    packet: dict, *, channel: str, destination: str, allow_changes: bool,
    max_bytes: int = MAX_STAGE_WIRE_BYTES, outcome: str = "not_sent",
) -> dict:
    """Project content fields while preserving shape and isolating backend objects."""
    active = _active.get()
    if active is None:
        return packet
    active.check_grant(channel, destination, outcome=outcome)
    original = _wire(packet, max_bytes, outcome)
    supplied = loads_stage_wire(original)
    try:
        projected = active.session.sanitize(supplied, native_action="continue")
    except Exception:
        _refuse("outbound_privacy_unavailable", outcome=outcome)
    wire = _wire(projected, max_bytes, outcome)
    if _wire(supplied, max_bytes, outcome) != original or _wire(packet, max_bytes, outcome) != original:
        _refuse("outbound_privacy_changed", outcome=outcome)
    detached = loads_stage_wire(wire)
    if ((not allow_changes and wire != original)
            or not _same_shape(loads_stage_wire(original), detached)):
        _refuse("outbound_privacy_rejected", outcome=outcome)
    active.check_grant(channel, destination, outcome=outcome)
    if _wire(projected, max_bytes, outcome) != wire or _wire(packet, max_bytes, outcome) != original:
        _refuse("outbound_privacy_changed", outcome=outcome)
    active.counters.projected += 1
    active.counters.changed += wire != original
    return detached


@dataclass(frozen=True, slots=True)
class VerifiedPacket:
    channel: str
    destination: str
    wire: bytes
    _privacy: _Privacy

    def require_open(self) -> None:
        """Recheck privacy binding and session lifetime without calling back."""
        if _active.get() is not self._privacy:
            _refuse("outbound_privacy_unavailable")
        self._privacy.require_open()

    def confirm(self, packet: dict) -> None:
        """Recheck authorization and exact canonical input immediately before the sink."""
        self.require_open()
        self._privacy.check_grant(self.channel, self.destination)
        if _wire(packet, len(self.wire), "not_sent") != self.wire:
            _refuse("outbound_privacy_changed")


def _is_input_capacity_error(exc: Exception) -> bool:
    return type(exc).__name__ == "PrivacyError" and str(exc) == "input_capacity"


def verify_packet(
    packet: dict, *, channel: str, destination: str, max_bytes: int = MAX_STAGE_WIRE_BYTES,
    outcome: str = "not_sent",
) -> VerifiedPacket | None:
    """Verify the complete assembled surface, including immutable routing metadata."""
    active = _active.get()
    if active is None:
        return None
    active.check_grant(channel, destination, outcome=outcome)
    wire = _wire(packet, max_bytes, outcome)
    supplied = loads_stage_wire(wire)
    policy = None if active.policy is None else loads_stage_wire(active.policy)
    try:
        result = active.require_clean(supplied, policy=policy, native_action="continue")
    except Exception as exc:
        if _is_input_capacity_error(exc):
            _refuse("outbound_privacy_capacity", outcome=outcome)
        _refuse("outbound_privacy_unavailable", outcome=outcome)
    if result is not None:
        _refuse("outbound_privacy_unavailable", outcome=outcome)
    if _wire(supplied, max_bytes, outcome) != wire or _wire(packet, max_bytes, outcome) != wire:
        _refuse("outbound_privacy_changed", outcome=outcome)
    active.check_grant(channel, destination, outcome=outcome)
    if _wire(packet, max_bytes, outcome) != wire:
        _refuse("outbound_privacy_changed", outcome=outcome)
    active.counters.verified += 1
    return VerifiedPacket(channel, destination, wire, active)
