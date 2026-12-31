"""Code-owned admission and usage for explicitly integrated staged transports."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from decimal import Context, Decimal, localcontext
import hashlib
import re
from threading import Event
import time
from typing import Any, Protocol

from .errors import CodeSenseiError
from .validation import canonical_bytes, loads, loads_stage_wire, stage_wire_bytes

_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
_MONEY = re.compile(r"\d{1,18}(?:\.\d{1,24})?")
_EMPTY_RATES = b'{"rates":[],"version":1}'
_COUNTERS = {"input_tokens": "input", "cached_input_tokens": "cached_input",
             "output_tokens": "output", "reasoning_tokens": "reasoning"}


class ProviderAdapter(Protocol):
    """Local checks only. The adapter receives neither a credential nor a send callback."""

    def resolve(self, request: dict) -> dict:
        """Return the same admitted request or raise."""
        ...

    def require_clean(self, packet: dict, *, policy: dict | None = None, native_action: str = "continue") -> None: ...


def _refuse(code: str, *, outcome: str = "not_sent") -> None:
    raise CodeSenseiError(code, "Code Sensei could not admit or settle the integrated provider operation.",
                          exit_code=3, effect_outcome=outcome) from None


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _alias(value: str) -> str:
    return value if _ALIAS.fullmatch(value) else "id-" + _digest(value.encode("utf-8"))


def _now() -> int:
    return time.time_ns() // 1_000_000


@dataclass(frozen=True, slots=True)
class DispatchLimits:
    """Hard controller limits. Remote total tokens and spend have no runtime ceiling here."""

    max_calls: int
    max_input_bytes: int
    max_response_bytes: int
    timeout_seconds: int
    max_total_tokens: int | None = None
    max_cost_usd: str | None = None

    def __post_init__(self) -> None:
        if self.max_total_tokens is not None or self.max_cost_usd is not None:
            _refuse("provider_contract_unenforceable_budget")
        for value, ceiling in ((self.max_calls, 128), (self.max_input_bytes, 8 * 1024 * 1024),
                               (self.max_response_bytes, 8 * 1024 * 1024), (self.timeout_seconds, 86400)):
            if type(value) is not int or not 0 <= value <= ceiling:
                _refuse("provider_contract_invalid")

    def to_dict(self) -> dict:
        return {"max_calls": self.max_calls, "max_input_bytes": self.max_input_bytes,
                "max_response_bytes": self.max_response_bytes, "timeout_seconds": self.timeout_seconds}


@dataclass(frozen=True, slots=True)
class _Scope:
    adapter: ProviderAdapter
    store: Any
    run_id: str
    limits: DispatchLimits
    policy: bytes | None
    rates: bytes
    closed: Event = field(default_factory=Event, compare=False, repr=False)

    def require_open(self) -> None:
        if self.closed.is_set():
            _refuse("provider_contract_grant_changed")

    def approve(self, route: bytes) -> None:
        self.require_open()
        supplied = loads(route)
        try:
            result = self.adapter.resolve(supplied)
            approved = canonical_bytes(result) == route and canonical_bytes(supplied) == route
        except Exception:
            approved = False
        self.require_open()
        if not approved:
            _refuse("provider_contract_route_refused")

    def screen(self, wire: bytes) -> None:
        self.require_open()
        supplied = loads_stage_wire(wire)
        try:
            result = self.adapter.require_clean(
                supplied, policy=None if self.policy is None else loads(self.policy), native_action="continue",
            )
            verified = result is None and stage_wire_bytes(supplied) == wire
        except Exception:
            verified = False
        self.require_open()
        if not verified:
            _refuse("provider_contract_unverified_packet")


@dataclass(frozen=True, slots=True)
class _StageAttempt:
    stage: str
    operation: str
    closed: Event = field(default_factory=Event, compare=False, repr=False)

    def require_open(self, scope: _Scope) -> None:
        scope.require_open()
        if self.closed.is_set():
            _refuse("provider_contract_grant_changed")


_active: ContextVar[_Scope | None] = ContextVar("code_sensei_provider_contracts", default=None)
_attempt: ContextVar[_StageAttempt | None] = ContextVar("code_sensei_provider_attempt", default=None)


@contextmanager
def provider_session(
    store: Any, *, run_id: str, adapter: ProviderAdapter, limits: DispatchLimits,
    policy: dict | None = None, rates: dict | None = None,
) -> Iterator[None]:
    """Opt one new Code-owned job into a local resolver and verifier."""
    if (_active.get() is not None or type(run_id) is not str or not _ALIAS.fullmatch(run_id)
            or type(limits) is not DispatchLimits or not callable(getattr(adapter, "resolve", None))
            or not callable(getattr(adapter, "require_clean", None)) or (policy is not None and type(policy) is not dict)):
        _refuse("provider_contract_invalid")
    frozen_rates = _EMPTY_RATES if rates is None else canonical_bytes(rates)
    _rates(loads(frozen_rates))
    scope = _Scope(adapter, store, run_id, limits, None if policy is None else canonical_bytes(policy), frozen_rates)
    token = _active.set(scope)
    try:
        yield
    finally:
        scope.closed.set()
        _active.reset(token)


def integration_enabled() -> bool:
    """Preserve the integrated route requirement in a retained closed context."""
    return _active.get() is not None


def refuse_unintegrated_provider() -> None:
    if integration_enabled():
        _refuse("provider_contract_transport_unsupported")


def ledger_key(run_id: str) -> str:
    return f"staged-provider-contract:{run_id}"


def _store_document(db, run_id: str, ledger: dict) -> None:
    db.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
               (ledger_key(run_id), canonical_bytes(ledger).decode("utf-8")))


def preflight_workflow(store: Any, run_id: str, routes: list[dict]) -> dict:
    scope = _active.get()
    if scope is None or scope.store is not store or scope.run_id != run_id:
        _refuse("provider_contract_wrong_task")
    scope.require_open()
    if (len(routes) > scope.limits.max_calls or not all(
        (scope.limits.max_input_bytes, scope.limits.max_response_bytes, scope.limits.timeout_seconds)
    )):
        _refuse("provider_contract_budget")
    routes_by_stage = {}
    for route in routes:
        if route["mode"] == "api" and (type(route["options"]["max_output_tokens"]) is not int
                                       or route["options"]["max_output_tokens"] < 1):
            _refuse("provider_contract_unenforceable_budget")
        wire = canonical_bytes(route)
        scope.approve(wire)
        routes_by_stage[route["stage"]] = _digest(wire)
    ledger = {"version": 1, "limits": scope.limits.to_dict(), "route_digests": routes_by_stage,
              "policy_sha256": _digest(scope.policy or b"null"), "rates_sha256": _digest(scope.rates), "attempts": []}
    if scope.rates != _EMPTY_RATES:
        ledger["rates_blob_sha256"] = store.put_blob(scope.rates)["sha256"]
    return ledger


@contextmanager
def stage_attempt(stage: str, operation: str) -> Iterator[None]:
    """Bind the existing Code stage intent to its single transport exchange."""
    attempt = _StageAttempt(stage, _digest(operation.encode("utf-8")))
    token = _attempt.set(attempt)
    try:
        yield
    finally:
        attempt.closed.set()
        _attempt.reset(token)


@dataclass(frozen=True, slots=True)
class Intent:
    scope: _Scope
    attempt: _StageAttempt
    request_id: str
    route: bytes
    launch_sha256: str

    def begin(self, packet: dict, *, after_claim: Callable[[], None] | None = None) -> None:
        """Consume the original intent at the native process release gate."""
        self.attempt.require_open(self.scope)
        wire = stage_wire_bytes(packet)
        if self.launch_sha256 != _digest(wire):
            _refuse("provider_contract_request_changed")
        with self.scope.store.transaction() as db:
            self.attempt.require_open(self.scope)
            ledger, row = self._read()
            if row["state"] != "reserved" or row["launch_sha256"] != self.launch_sha256:
                _refuse("provider_contract_already_claimed", outcome="unknown")
            row["state"] = "in_flight"
            _store_document(db, self.scope.run_id, ledger)
            self.attempt.require_open(self.scope)
        # Run the API's post-wait privacy authorization before checking the
        # provider again, since the host can revoke provider authority there.
        if after_claim is not None:
            after_claim()
        self.attempt.require_open(self.scope)
        # The route must still be current after the ledger wait and the
        # privacy callback, while the native release gate is closed.
        self.scope.approve(self.route)
        if stage_wire_bytes(packet) != wire:
            _refuse("provider_contract_request_changed")
        self.attempt.require_open(self.scope)

    def _read(self) -> tuple[dict, dict]:
        ledger = self.scope.store.setting(ledger_key(self.scope.run_id))
        row = next((r for r in ledger["attempts"] if r["request"] == self.request_id), None)
        if row is None or row["launch_sha256"] != self.launch_sha256:
            _refuse("provider_contract_ledger_conflict", outcome="unknown")
        return ledger, row

    def finish(self, state: str, usage: dict | str = "unknown") -> None:
        with self.scope.store.transaction() as db:
            ledger, row = self._read()
            if row["state"] not in {"reserved", "in_flight"} or (
                row["state"] == "reserved" and state == "acknowledged"
            ):
                _refuse("provider_contract_ledger_conflict", outcome="unknown")
            if row["state"] == "reserved" and state == "unknown":
                state = "not_sent"
            _record(row, self.scope.run_id, state, usage, lambda: _rates(loads(self.scope.rates)))
            _store_document(db, self.scope.run_id, ledger)


def reserve(
    packet: dict, *, descriptor: dict, input_bytes: int, timeout_seconds: int, response_bytes: int,
) -> Intent | None:
    """Admit the exact already-assembled launch before authentication or target effects."""
    scope = _active.get()
    if scope is None:
        return None
    scope.require_open()
    attempt = _attempt.get()
    if attempt is None:
        _refuse("provider_contract_unbound_intent")
    attempt.require_open(scope)
    stage, operation = attempt.stage, attempt.operation
    ledger = scope.store.setting(ledger_key(scope.run_id))
    if ledger is None:
        _refuse("provider_contract_unbound_intent")
    if (ledger["limits"] != scope.limits.to_dict() or ledger["policy_sha256"] != _digest(scope.policy or b"null")
            or ledger["rates_sha256"] != _digest(scope.rates)):
        _refuse("provider_contract_grant_changed")
    request = descriptor | {"stage": stage}
    route = canonical_bytes(request)
    route_sha = _digest(route)
    if (ledger["route_digests"].get(stage) != route_sha
            or (request["mode"] == "api" and packet["request"]["url"] != request["origin"] + request["target"])):
        _refuse("provider_contract_route_changed")
    limits = scope.limits
    if (not 0 < input_bytes <= limits.max_input_bytes or not 0 < timeout_seconds <= limits.timeout_seconds
            or not 0 < response_bytes <= limits.max_response_bytes):
        _refuse("provider_contract_budget")
    scope.approve(route)
    attempt.require_open(scope)
    wire = stage_wire_bytes(packet)
    scope.screen(wire)
    attempt.require_open(scope)
    if stage_wire_bytes(packet) != wire:
        _refuse("provider_contract_request_changed")

    request_id = _digest(canonical_bytes([scope.run_id, stage, operation]))
    with scope.store.transaction() as db:
        attempt.require_open(scope)
        ledger = scope.store.setting(ledger_key(scope.run_id))
        rows = ledger["attempts"]
        if any(r["request"] == request_id for r in rows):
            _refuse("provider_contract_already_claimed", outcome="unknown")
        if any(r["state"] in {"reserved", "in_flight", "unknown"} for r in rows):
            _refuse("provider_contract_original_unsettled", outcome="unknown")
        if sum(r["state"] != "not_sent" for r in rows) >= limits.max_calls or len(rows) >= 128:
            _refuse("provider_contract_budget")
        rows.append({"stage": stage, "operation": operation, "request": request_id,
                     "attempt": 1 + sum(r["stage"] == stage for r in rows), "provider": request["provider"],
                     "model": _alias(request["model"]), "route_sha256": route_sha, "launch_sha256": _digest(wire),
                     "state": "reserved", "occurred_ms": _now()})
        _store_document(db, scope.run_id, ledger)
        attempt.require_open(scope)
    return Intent(scope, attempt, request_id, route, _digest(wire))


def response_cap(default: int) -> int:
    scope = _active.get()
    return default if scope is None else min(default, scope.limits.max_response_bytes)


def timeout_cap(default: int) -> int:
    scope = _active.get()
    return default if scope is None else min(default, scope.limits.timeout_seconds)


def _rates(document: dict) -> list[dict]:
    if set(document) != {"version", "rates"} or document["version"] != 1 or type(document["rates"]) is not list:
        _refuse("provider_contract_invalid_rates")
    pairs = set()
    for row in document["rates"]:
        if (type(row) is not dict or set(row) != {"provider", "model", "rate_version", "currency", "per_token"}
                or any(type(row[k]) is not str or not _ALIAS.fullmatch(row[k])
                       for k in ("provider", "model", "rate_version"))
                or row["currency"] != "USD" or type(row["per_token"]) is not dict
                or set(row["per_token"]) - set(_COUNTERS.values())
                or any(type(v) is not str or not _MONEY.fullmatch(v) for v in row["per_token"].values())):
            _refuse("provider_contract_invalid_rates")
        pair = row["provider"], row["model"]
        if pair in pairs:
            _refuse("provider_contract_invalid_rates")
        pairs.add(pair)
    return document["rates"]


def _units(provider: str, usage: dict) -> dict:
    units = {key: usage[source] for source, key in _COUNTERS.items()
             if type(usage.get(source)) is int and 0 <= usage[source] < 2**53}
    # Providers differ on whether thought tokens are part of the reported output.
    for total, subset, flag, inclusive in (
        ("input", "cached_input", "cached_in_input", provider in {"openai", "openrouter", "gemini", "gemini-cli"}),
        ("output", "reasoning", "reasoning_in_output", provider in {"openai", "openrouter"}),
    ):
        if subset not in units:
            continue
        if provider not in {"openai", "openrouter", "gemini", "gemini-cli"}:
            continue
        if inclusive and total in units and units[subset] > units[total]:
            del units[subset]
        else:
            units[flag] = inclusive
    return units


def _billable(units: dict) -> dict:
    counts = {key: units.get(key) for key in _COUNTERS.values()}
    for total, subset, flag in (("input", "cached_input", "cached_in_input"),
                                ("output", "reasoning", "reasoning_in_output")):
        ordinary, component, inclusive = counts[total], counts[subset], units.get(flag)
        if inclusive is True and ordinary is not None and component is not None:
            counts[total] = ordinary - component
        elif inclusive is not False and component != 0:
            counts[total] = None
    return counts


def _estimate(row: dict, units: dict, rates: list[dict]) -> dict | None:
    match = next((rate for rate in rates
                  if (rate["provider"], rate["model"]) == (row["provider"], row["model"])), None)
    if match is None:
        return None
    bounds = match["per_token"]
    amounts = []
    with localcontext(Context(prec=80)):
        for key, count in _billable(units).items():
            rate = Decimal(bounds[key]) if key in bounds else None
            if count == 0 or rate == 0:
                continue
            if count is None or rate is None:
                return None
            amounts.append(count * rate)
        return {"request": row["request"], "source": "estimate", "amount": format(sum(amounts, Decimal(0)), "f"),
                "currency": "USD", "rate_version": match["rate_version"]}


def _record(
    row: dict, run_id: str, state: str, usage: dict | str, load_rates: Callable[[], list[dict]],
    *, correction: bool = False,
) -> None:
    row["state"] = state
    if state == "not_sent":
        return
    usage = usage if type(usage) is dict and usage.get("provider") == row["provider"] else {}
    counts = usage.get("usage", {})
    units = _units(row["provider"], counts) if type(counts) is dict else {}
    receipt = {
        "version": 1, "operation": run_id, "event": row["request"] + ("-settled" if correction else ""),
        "request": row["request"], "product": "code-sensei", "stage": _alias(row["stage"]), "task": run_id,
        "provider": row["provider"], "model": row["model"], "attempt": row["attempt"],
        "occurred_ms": row["occurred_ms"], "observed_ms": max(row["occurred_ms"], _now()),
        "source": "unavailable", "outcome": "confirmed" if state == "acknowledged" else "unknown", "units": {},
    }
    if correction and row.get("receipt") is not None:
        receipt["corrects"] = row["receipt"]["event"]
        receipt["observed_ms"] = max(receipt["observed_ms"], row["receipt"]["observed_ms"])
        row["prior_receipt"] = row["receipt"]
    if state == "acknowledged":
        amount = usage.get("total_cost_usd")
        receipt["units"] = units
        if type(amount) is str and _MONEY.fullmatch(amount):
            receipt.update(source="provider", currency="USD", amount=amount)
        elif units:
            receipt["source"] = "provider"
            estimated = _estimate(row, units, load_rates())
            if estimated is not None:
                row["estimate"] = estimated
    row["receipt"] = receipt


def proven_no_dispatch(store: Any, run_id: str, native_operation_id: str) -> bool:
    ledger = store.setting(ledger_key(run_id))
    if ledger is None:
        return False
    operation = _digest(native_operation_id.encode("utf-8"))
    row = next((r for r in ledger["attempts"] if r["operation"] == operation), None)
    return row is None or row["state"] == "not_sent"


def _original_rates(store: Any, ledger: dict) -> list[dict]:
    """Use only verified original prices for advisory estimates."""
    reference = ledger.get("rates_blob_sha256")
    if type(reference) is not str or reference != ledger.get("rates_sha256"):
        return []
    try:
        return _rates(loads(store.get_blob(reference)))
    except (CodeSenseiError, OSError):
        return []


def reconcile_original(store: Any, run_id: str, native_operation_id: str, *, not_sent: bool,
                       usage: dict | str = "unknown") -> None:
    """Record only an outcome already validated by the native reconciliation path."""
    with store.transaction() as db:
        ledger = store.setting(ledger_key(run_id))
        if ledger is None:
            return
        operation = _digest(native_operation_id.encode("utf-8"))
        row = next((r for r in ledger["attempts"] if r["operation"] == operation), None)
        if row is None or row["state"] not in {"reserved", "in_flight", "unknown"}:
            return
        if not not_sent and row["state"] == "reserved":
            _refuse("provider_contract_ledger_conflict", outcome="unknown")
        if not_sent and row.get("receipt") is not None:
            row["prior_receipt"] = row.pop("receipt")
        _record(
            row, run_id, "not_sent" if not_sent else "acknowledged", usage,
            lambda: _original_rates(store, ledger), correction=True,
        )
        _store_document(db, run_id, ledger)


def inspect_provider_usage(store: Any, run_id: str) -> dict:
    """Read receipt history and total only effective observations."""
    ledger = store.setting(ledger_key(run_id))
    if ledger is None:
        _refuse("provider_contract_not_found")
    rows = ledger["attempts"]
    current = [row for row in rows if row["state"] != "not_sent"]
    effective = [row["receipt"] for row in current if row.get("receipt")]
    estimated = [row["estimate"] for row in current if row.get("estimate")]
    with localcontext(Context(prec=80)):
        measured = sum((Decimal(row["amount"]) for row in effective if "amount" in row), Decimal(0))
        estimate = sum((Decimal(row["amount"]) for row in estimated), Decimal(0))
    history = [event for row in rows
               for event in (row.get("prior_receipt"), row.get("receipt")) if event is not None]
    observed_units = {key: sum(row["units"][key] for row in effective if key in row["units"])
                      for key in _COUNTERS.values() if any(key in row["units"] for row in effective)}
    return {"version": 1, "receipts": history, "effective_receipts": effective, "estimates": estimated,
            "observed_units": observed_units, "measured_usd": format(measured, "f"), "estimated_usd": format(estimate, "f"),
            "unknown_cost": sum("amount" not in row.get("receipt", {}) and "estimate" not in row
                                for row in current),
            "acknowledged": sum(row["state"] == "acknowledged" for row in rows),
            "held": sum(row["state"] in {"reserved", "in_flight", "unknown"} for row in rows),
            "not_sent": sum(row["state"] == "not_sent" for row in rows)}
