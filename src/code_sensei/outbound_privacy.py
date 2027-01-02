"""Optional, in-process screening for Code Sensei's last outbound boundaries."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Protocol

from .errors import CodeSenseiError
from .validation import MAX_STAGE_WIRE_BYTES, loads_stage_wire, stage_wire_bytes

# Core PrivacySession enforces a 65,536-character (Unicode code points, not
# UTF-8 bytes), 4,096-node, 32-depth per-call bound. Never raise Core's limit
# and never split arbitrary strings across boundaries.
_CORE_MAX_INPUT_CHARS = 65536
_CORE_MAX_NODES = 4096
_CORE_MAX_DEPTH = 32
_SPLIT_EMAIL_KEYS = ("email_local", "email_domain")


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


def _core_cost(value: Any, *, depth: int = 0, outcome: str = "not_sent") -> tuple[int, int]:
    """Measure Core character (Unicode code point) and node counts; refuse over-limit leaves."""
    if depth > _CORE_MAX_DEPTH:
        _refuse("outbound_privacy_capacity", outcome=outcome)
    if type(value) is str:
        # Preserve Core's character-vs-byte distinction: len(str) counts Unicode characters.
        if len(value) > _CORE_MAX_INPUT_CHARS:
            _refuse("outbound_privacy_capacity", outcome=outcome)
        return len(value), 1
    if type(value) is list:
        chars = 0
        nodes = 1
        for item in value:
            c, n = _core_cost(item, depth=depth + 1, outcome=outcome)
            chars += c
            nodes += n
        return chars, nodes
    if type(value) is dict:
        chars = 0
        nodes = 1
        for key, item in value.items():
            if type(key) is not str:
                _refuse("outbound_privacy_unavailable", outcome=outcome)
            if len(key) > _CORE_MAX_INPUT_CHARS:
                _refuse("outbound_privacy_capacity", outcome=outcome)
            c, n = _core_cost(item, depth=depth + 1, outcome=outcome)
            chars += len(key) + c
            nodes += 1 + n
        return chars, nodes
    return 0, 1


def _digest_marker(value: Any) -> dict[str, str]:
    """Non-empty digest marker so structured sensitive keys still trigger verification."""
    return {"$verified_sha256": hashlib.sha256(stage_wire_bytes(value)).hexdigest()}


def _verify_structured_clean(
    active: _Privacy,
    root: dict,
    *,
    policy: dict | None,
    outcome: str,
) -> None:
    """Verify a large structured JSON envelope within Core's per-call bounds.

    Never splits arbitrary strings, never truncates, never skips fields, preserves
    enclosing dict keys and split-email sibling pairs, checks adjacent sibling
    boundaries across chunks, and verifies the structural skeleton.
    """
    _core_cost(root, outcome=outcome)
    char_budget = _CORE_MAX_INPUT_CHARS - 256
    node_budget = _CORE_MAX_NODES - 32

    def _try_clean(candidate: Any) -> bool:
        try:
            res = active.require_clean(candidate, policy=policy, native_action="continue")
        except Exception as exc:
            if _is_input_capacity_error(exc):
                return False
            _refuse("outbound_privacy_unavailable", outcome=outcome)
        if res is not None:
            _refuse("outbound_privacy_unavailable", outcome=outcome)
        return True

    def _verify_dict(mapping: dict) -> None:
        if _try_clean(mapping):
            return
        split_keys = [k for k in _SPLIT_EMAIL_KEYS if k in mapping]
        if split_keys:
            if not _try_clean({k: mapping[k] for k in split_keys}):
                _refuse("outbound_privacy_capacity", outcome=outcome)

        items = list(mapping.items())
        batch: dict[str, Any] = {}
        batch_chars = 0
        batch_nodes = 1
        prev_item: tuple[str, Any] | None = None

        def _flush_batch() -> None:
            nonlocal batch, batch_chars, batch_nodes
            if not batch:
                return
            if not _try_clean(batch):
                # Fall back to single-entry verification if Core's internal budget was tighter.
                for bk, bv in batch.items():
                    _verify_entry(bk, bv)
            batch = {}
            batch_chars = 0
            batch_nodes = 1

        def _verify_entry(key: str, val: Any) -> None:
            if _try_clean({key: val}):
                return
            # Always verify key + non-empty marker so sensitive field names cannot hide huge values.
            if not _try_clean({key: _digest_marker(val)}):
                _refuse("outbound_privacy_capacity", outcome=outcome)
            if type(val) is dict:
                _verify_dict(val)
            elif type(val) is list:
                _verify_list(val, parent_key=key)
            else:
                _refuse("outbound_privacy_capacity", outcome=outcome)

        for key, val in items:
            vc, vn = _core_cost(val, outcome=outcome)
            entry_chars = len(key) + vc
            entry_nodes = 1 + vn
            if entry_chars > char_budget or (1 + entry_nodes) > node_budget:
                _flush_batch()
                _verify_entry(key, val)
                prev_item = (key, val)
                continue
            if batch and (batch_chars + entry_chars > char_budget or batch_nodes + entry_nodes > node_budget):
                _flush_batch()
                if prev_item is not None:
                    pk, pv = prev_item
                    bc, bn = _core_cost({pk: pv, key: val}, outcome=outcome)
                    if bc <= char_budget and bn <= node_budget:
                        if not _try_clean({pk: pv, key: val}):
                            _refuse("outbound_privacy_capacity", outcome=outcome)
                    elif type(pv) is str and type(val) is str:
                        seam = {pk: pv[-2048:], key: val[:2048]}
                        if not _try_clean(seam):
                            _refuse("outbound_privacy_capacity", outcome=outcome)
            batch[key] = val
            batch_chars += entry_chars
            batch_nodes += entry_nodes
            prev_item = (key, val)
        _flush_batch()

        # Verify structural skeleton keeping all sibling keys (and short scalars) together.
        skeleton = {
            k: (v if (type(v) is str and len(v) <= 128) or v is None or type(v) in (bool, int) else _digest_marker(v))
            for k, v in items
        }
        if not _try_clean(skeleton):
            # Overlapping bounded slices of skeleton keys if key count itself exceeds budget.
            skel_items = list(skeleton.items())
            chunk: dict[str, Any] = {}
            chunk_c, chunk_n = 0, 1
            last_pair: tuple[str, Any] | None = None
            for sk, sv in skel_items:
                sc, sn = _core_cost(sv, outcome=outcome)
                ec, en = len(sk) + sc, 1 + sn
                if chunk and (chunk_c + ec > char_budget or chunk_n + en > node_budget):
                    if not _try_clean(chunk):
                        _refuse("outbound_privacy_capacity", outcome=outcome)
                    chunk = {} if last_pair is None else {last_pair[0]: last_pair[1]}
                    chunk_c, chunk_n = _core_cost(chunk, outcome=outcome)
                chunk[sk] = sv
                chunk_c += ec
                chunk_n += en
                last_pair = (sk, sv)
            if chunk and not _try_clean(chunk):
                _refuse("outbound_privacy_capacity", outcome=outcome)

    def _verify_list(seq: list, *, parent_key: str) -> None:
        if _try_clean({parent_key: seq}):
            return
        chunk: list[Any] = []
        chunk_chars = len(parent_key)
        chunk_nodes = 3
        prev_elem: Any = None
        has_prev = False

        def _flush_chunk() -> None:
            nonlocal chunk, chunk_chars, chunk_nodes
            if not chunk:
                return
            if not _try_clean({parent_key: chunk}):
                for elem in chunk:
                    _verify_elem(elem)
            chunk = []
            chunk_chars = len(parent_key)
            chunk_nodes = 3

        def _verify_elem(elem: Any) -> None:
            if _try_clean({parent_key: [elem]}):
                return
            if not _try_clean({parent_key: [_digest_marker(elem)]}):
                _refuse("outbound_privacy_capacity", outcome=outcome)
            if type(elem) is dict:
                _verify_dict(elem)
            elif type(elem) is list:
                _verify_list(elem, parent_key=parent_key)
            else:
                _refuse("outbound_privacy_capacity", outcome=outcome)

        for elem in seq:
            ec, en = _core_cost(elem, outcome=outcome)
            if len(parent_key) + ec > char_budget or (3 + en) > node_budget:
                _flush_chunk()
                _verify_elem(elem)
                prev_elem = elem
                has_prev = True
                continue
            if chunk and (chunk_chars + ec > char_budget or chunk_nodes + en > node_budget):
                _flush_chunk()
                if has_prev:
                    bc, bn = _core_cost({parent_key: [prev_elem, elem]}, outcome=outcome)
                    if bc <= char_budget and bn <= node_budget:
                        if not _try_clean({parent_key: [prev_elem, elem]}):
                            _refuse("outbound_privacy_capacity", outcome=outcome)
                    elif type(prev_elem) is str and type(elem) is str:
                        seam = {parent_key: [prev_elem[-2048:], elem[:2048]]}
                        if not _try_clean(seam):
                            _refuse("outbound_privacy_capacity", outcome=outcome)
            chunk.append(elem)
            chunk_chars += ec
            chunk_nodes += en
            prev_elem = elem
            has_prev = True
        _flush_chunk()

    _verify_dict(root)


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
            _verify_structured_clean(active, supplied, policy=policy, outcome=outcome)
            result = None
        else:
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
