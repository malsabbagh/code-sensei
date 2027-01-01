"""Offline provider resolution, one-use native effects, and usage accounting."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, nullcontext
from contextvars import copy_context
import copy
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from threading import Event
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from code_sensei import local_provider_runtime, staged_api, staged_cli, staged_runner
from code_sensei.errors import CodeSenseiError
from code_sensei.persona_workflow import resolve_effective_workflow_runtime
from code_sensei.process import ProcessBoundaryError, fingerprint
from code_sensei.provider_contracts import (
    DispatchLimits, Intent, inspect_provider_usage, ledger_key, preflight_workflow, provider_session,
    reconcile_original, stage_attempt,
)
from code_sensei.staged_runner import (
    _ckpt_key, _live_run_key, _provider_resolution, reconcile_staged_workflow, run_staged_workflow,
)
from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA_V2
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes
from test_sensei_core_3 import _HTTP, _reply, _Screen
from test_staged_runner import _init_repo, _task

MODEL = "fixture-model"
SYNTHETIC_AUTH = "synthetic-auth-local-only"
SCHEMA = {"type": "object", "properties": {"summary": {"type": "string"}}}
LIMITS = DispatchLimits(max_calls=5, max_input_bytes=65536, max_response_bytes=65536, timeout_seconds=180)


class _Adapter:
    def __init__(self):
        self.calls = []
        self.packets = []
        self.approve = True

    def resolve(self, request):
        self.calls.append(copy.deepcopy(request))
        if not self.approve:
            request["target"] += "/different"
        return request

    def require_clean(self, packet, *, policy=None, native_action="continue"):
        _Screen.clean(packet, policy=policy, native_action=native_action)
        self.packets.append(copy.deepcopy(packet))


def _config(provider="openai"):
    profile = "fixture-native" if provider == "gemini-cli" else staged_api.API_ROUTES[provider].profile
    route = {"provider": provider, "model": MODEL, "profile_id": profile, "qualified": True,
             "route_mode": "live_provider", "capabilities": ["plan", "edit", "review"]}
    if provider != "gemini-cli":
        route["max_output_tokens"] = 128
    return {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route}


def _owner(peer):
    def native(*args, **kwargs):
        kwargs.setdefault("on_spawn", lambda _receipt: None)
        return peer.run(*args, **kwargs)
    return native


def _staged_answer(body):
    packet = json.loads(body["input"].split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
    stage = packet["stage"]
    if stage == "ImplementationPlanner":
        return {"summary": "Fix addition", "scope_summary": ["src/calc.py"], "risks": [],
                "steps": [{"step_id": "fix", "description": "Add the operands", "order": 1,
                           "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}]}
    if stage == "Coder":
        return {"summary": "Fix addition", "changes": [{"path": "src/calc.py",
                 "content": "def add(a: int, b: int) -> int:\n    return a + b\n"}],
                "claimed_steps": ["fix"], "claimed_outcomes": ["ac-add-sum"],
                "claimed_effects": ["modify"], "claimed_checks": [], "unresolved_work": []}
    return {"summary": "No blocking findings", "clean": True, "findings": []}


class CoreProviderTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs-provider-contract-")))
        self.repo, self.base = _init_repo(self.root)
        self.store = self.enterContext(Store(self.root / "state"))
        self.run = str(uuid.uuid4())
        self.adapter = _Adapter()
        self.enterContext(mock.patch.dict(os.environ, {"OPENAI_API_KEY": SYNTHETIC_AUTH}))

    def _scope(self, *, limits=LIMITS, rates=None):
        return provider_session(self.store, run_id=self.run, adapter=self.adapter, limits=limits, rates=rates)

    def _native_descriptor(self, provider="openai"):
        _, runtime = resolve_effective_workflow_runtime(_config(provider))
        request = _provider_resolution(runtime["ImplementationPlanner"]["resolved_route"])
        ledger = preflight_workflow(self.store, self.run, [request])
        with self.store.transaction() as db:
            db.execute("INSERT INTO settings VALUES (?,?)", (ledger_key(self.run), canonical_bytes(ledger).decode()))
        return request

    def _copied_attempt(self, operation, *, stage_only):
        owner = copy_context()
        scopes = ExitStack()

        def close_session():
            owner.run(scopes.close)

        self.addCleanup(close_session)
        owner.run(scopes.enter_context, self._scope())
        route = owner.run(self._native_descriptor)
        stage = owner.run(scopes.enter_context, ExitStack())
        owner.run(stage.enter_context, stage_attempt("ImplementationPlanner", operation))
        expire = (lambda: owner.run(stage.close)) if stage_only else close_session
        return route, owner.run(copy_context), expire

    def _api(self, contract=None):
        return staged_api.dispatch_stage_api("openai", MODEL, "synthetic task", SCHEMA, timeout_seconds=6,
                                            max_input_bytes=8192, output_limit=128, provider_contract=contract)

    def _run_args(self, config=None):
        return {"repository": self.repo, "base_commit": self.base, "config": config or _config(), "task": _task(),
                "run_id": self.run, "operation_key": "provider-contract-fixture", "max_repairs": 0}

    def test_api_fixture_parity_replay_and_distinct_attempts(self):
        peer = _HTTP()
        with mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)):
            standalone = self._api()
            with self._scope():
                route = self._native_descriptor()
                for operation in ("first-paid-attempt", "second-paid-attempt"):
                    with stage_attempt("ImplementationPlanner", operation):
                        self.assertEqual(self._api(route), standalone)
                    before = inspect_provider_usage(self.store, self.run)
                    with stage_attempt("ImplementationPlanner", operation), self.assertRaises(CodeSenseiError) as caught:
                        self._api(route)
                    self.assertEqual(caught.exception.code, "provider_contract_already_claimed")
                    self.assertEqual(inspect_provider_usage(self.store, self.run), before)
        report = inspect_provider_usage(self.store, self.run)
        self.assertEqual(report["acknowledged"], 2)
        self.assertEqual(report["unknown_cost"], 2)
        self.assertEqual(len(set(receipt["request"] for receipt in report["receipts"])), 2)
        self.assertEqual([row["attempt"] for row in report["receipts"]], [1, 2])
        self.assertEqual(len(peer.requests), 3)
        self.assertEqual(len({req[2] for req in peer.requests}), 1)
        self.assertTrue(self.adapter.packets)
        self.assertNotIn(SYNTHETIC_AUTH, json.dumps(self.adapter.packets))

    def test_refusal_precedes_credential_and_process(self):
        with mock.patch.object(staged_api, "_credential") as credentials, \
                mock.patch.object(staged_api, "run_bounded") as transport:
            with self._scope(limits=DispatchLimits(0, 8192, 8192, 30)), self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(self.store, **self._run_args())
            self.assertEqual(caught.exception.code, "provider_contract_budget")
            self.adapter.approve = False
            with self._scope(), self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(self.store, **self._run_args())
            self.assertEqual(caught.exception.code, "provider_contract_route_refused")
            self.adapter.approve = True

            def unsupported_capability(request):
                if request["stage"] == "SelfReviewer" and request["capabilities"]["schemas"]:
                    raise ValueError("fixture does not qualify structured self-review")
                return request

            with mock.patch.object(self.adapter, "resolve", side_effect=unsupported_capability), \
                    self._scope(), self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(self.store, **self._run_args())
            self.assertEqual(caught.exception.code, "provider_contract_route_refused")
            config = _config()
            del config["default_route"]["max_output_tokens"]
            with self._scope(), self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(self.store, **self._run_args(config))
            self.assertEqual(caught.exception.code, "provider_contract_unenforceable_budget")
            self.assertIsNone(self.store.setting(ledger_key(self.run)))
            credentials.assert_not_called()
            transport.assert_not_called()

    def test_route_drift_or_unsupported_native_context_never_dispatches(self):
        with self._scope():
            route = self._native_descriptor()
            api = staged_api.API_ROUTES["openai"]
            shifted = staged_api.ApiRoute(api.profile, "other.example.test", api.path, api.credential)
            with mock.patch.dict(staged_api.API_ROUTES, {"openai": shifted}), \
                    mock.patch.object(staged_api, "_credential") as credentials, \
                    mock.patch.object(staged_api, "run_bounded") as transport, \
                    stage_attempt("ImplementationPlanner", "changed-origin"), self.assertRaises(CodeSenseiError) as caught:
                self._api(route)
            self.assertEqual(caught.exception.code, "provider_contract_route_changed")
            credentials.assert_not_called()
            transport.assert_not_called()
            with self.assertRaises(CodeSenseiError) as refused:
                local_provider_runtime.run(None, "codex", request={})
            self.assertEqual(refused.exception.code, "provider_contract_transport_unsupported")

    def test_before_send_releases_but_after_send_holds_the_original_intent(self):
        peer = _HTTP()

        def fail_after(*args, on_spawn, **kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("fixture lost its response", effect_outcome="uncertain")

        with self._scope():
            route = self._native_descriptor()
            with mock.patch.object(staged_api, "_credential", side_effect=CodeSenseiError("fixture_auth", "missing")), \
                    mock.patch.object(staged_api, "run_bounded") as transport, \
                    stage_attempt("ImplementationPlanner", "before-send"), self.assertRaises(CodeSenseiError):
                self._api(route)
            transport.assert_not_called()
            self.assertEqual(inspect_provider_usage(self.store, self.run)["not_sent"], 1)

            with mock.patch.object(staged_api, "run_bounded", side_effect=fail_after) as transport, \
                    stage_attempt("ImplementationPlanner", "after-send"), self.assertRaises(CodeSenseiError) as caught:
                self._api(route)
            self.assertEqual(caught.exception.effect_outcome, "unknown")
            transport.assert_called_once()

            with mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)) as transport, \
                    stage_attempt("ImplementationPlanner", "unapproved-replacement"), self.assertRaises(CodeSenseiError) as caught:
                self._api(route)
            self.assertEqual(caught.exception.code, "provider_contract_original_unsettled")
            transport.assert_not_called()
        report = inspect_provider_usage(self.store, self.run)
        self.assertEqual((report["not_sent"], report["held"], report["unknown_cost"]), (1, 1, 1))
        reconcile_original(self.store, self.run, "after-send", not_sent=True)
        corrected = inspect_provider_usage(self.store, self.run)
        self.assertEqual(corrected["receipts"], report["receipts"])
        self.assertEqual(corrected["effective_receipts"], [])
        self.assertEqual(corrected["observed_units"], {})
        self.assertEqual((corrected["measured_usd"], corrected["estimated_usd"]), ("0", "0"))
        self.assertEqual((corrected["not_sent"], corrected["held"], corrected["unknown_cost"]), (2, 0, 0))
        reconcile_original(self.store, self.run, "after-send", not_sent=True)
        self.assertEqual(inspect_provider_usage(self.store, self.run), corrected)
        self.assertEqual(peer.requests, [])

    def test_api_directory_errors_settle_the_original_intent_once(self):
        cases = (
            ("staging", "stage_provider_staging_failed", "not_sent"),
            ("closed-gate", "stage_provider_cleanup_failed", "not_sent"),
            ("after-send", "stage_provider_cleanup_failed", "unknown"),
        )
        for scenario, code, effect in cases:
            with self.subTest(scenario=scenario):
                self.run = str(uuid.uuid4())
                peer = _HTTP()
                with self._scope():
                    route = self._native_descriptor()
                    with (
                        mock.patch.object(staged_api.tempfile, "TemporaryDirectory") as directory,
                        mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)) as transport,
                        mock.patch.object(Intent, "finish", autospec=True, side_effect=Intent.finish) as finish,
                    ):
                        if scenario == "staging":
                            directory.side_effect = OSError("Synthetic staging detail")
                        else:
                            directory.return_value.__enter__.return_value = str(self.root)
                            directory.return_value.__exit__.side_effect = OSError("Synthetic cleanup detail")
                        if scenario == "closed-gate":
                            transport.side_effect = ProcessBoundaryError(
                                "Synthetic closed gate", effect_outcome="not_sent",
                            )
                        with stage_attempt("ImplementationPlanner", scenario), self.assertRaises(CodeSenseiError) as caught:
                            self._api(route)
                        self.assertEqual((caught.exception.code, caught.exception.effect_outcome), (code, effect))
                        finish.assert_called_once_with(mock.ANY, effect)
                        self.assertEqual(transport.call_count, int(scenario != "staging"))

                self.assertEqual(len(peer.requests), int(scenario == "after-send"))
                ledger = self.store.setting(ledger_key(self.run))
                self.assertEqual([row["state"] for row in ledger["attempts"]], [effect])
                usage = inspect_provider_usage(self.store, self.run)
                self.assertEqual((usage["not_sent"], usage["held"], usage["acknowledged"]),
                                 (int(effect == "not_sent"), int(effect == "unknown"), 0))
                self.assertEqual([receipt["outcome"] for receipt in usage["receipts"]],
                                 ["unknown"] if effect == "unknown" else [])

    def test_revocation_at_release_does_not_reach_http(self):
        peer = _HTTP()

        def revoked(*args, **kwargs):
            self.adapter.approve = False
            return peer.run(*args, **kwargs)

        with self._scope():
            route = self._native_descriptor()
            with mock.patch.object(staged_api, "run_bounded", side_effect=revoked), \
                    stage_attempt("ImplementationPlanner", "revoked"), self.assertRaises(CodeSenseiError) as caught:
                self._api(route)
            self.assertEqual(caught.exception.code, "provider_contract_route_refused")
        self.assertEqual(peer.requests, [])
        self.assertEqual(inspect_provider_usage(self.store, self.run)["not_sent"], 1)

    def test_copied_attempt_cannot_reserve_after_provider_scope_exits(self):
        self._assert_expired_attempt_cannot_reserve(stage_only=False)

    def test_copied_attempt_cannot_reserve_after_stage_scope_exits(self):
        self._assert_expired_attempt_cannot_reserve(stage_only=True)

    def _assert_expired_attempt_cannot_reserve(self, *, stage_only):
        route, copied, expire = self._copied_attempt("closed-before-reservation", stage_only=stage_only)
        expire()

        with (
            mock.patch.object(staged_api, "_credential", wraps=staged_api._credential) as credentials,
            mock.patch.object(staged_api, "run_bounded", side_effect=_owner(_HTTP())) as transport,
            self.assertRaises(CodeSenseiError) as caught,
        ):
            copied.run(self._api, route)

        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("provider_contract_grant_changed", "not_sent"))
        credentials.assert_not_called()
        transport.assert_not_called()
        self.assertEqual(self.store.setting(ledger_key(self.run))["attempts"], [])

    def test_provider_scope_exit_during_ledger_wait_prevents_post(self):
        self._assert_scope_exit_during_ledger_wait_prevents_post(stage_only=False)

    def test_stage_scope_exit_during_ledger_wait_prevents_post(self):
        self._assert_scope_exit_during_ledger_wait_prevents_post(stage_only=True)

    def _assert_scope_exit_during_ledger_wait_prevents_post(self, *, stage_only):
        route, copied, expire = self._copied_attempt("closed-during-release", stage_only=stage_only)
        peer = _HTTP()
        lock_held, claim_started = Event(), Event()

        def close_while_locked():
            with closing(sqlite3.connect(self.store.db_path)) as writer:
                writer.execute("BEGIN IMMEDIATE")
                lock_held.set()
                try:
                    self.assertTrue(claim_started.wait(timeout=4))
                    expire()
                finally:
                    writer.rollback()

        def observe_claim(sql):
            if sql == "BEGIN IMMEDIATE":
                claim_started.set()

        def run_with_writer(*args, **kwargs):
            with ThreadPoolExecutor(max_workers=1) as workers:
                writer = workers.submit(close_while_locked)
                self.assertTrue(lock_held.wait(timeout=4))
                self.store.db.set_trace_callback(observe_claim)
                try:
                    return peer.run(*args, **kwargs)
                finally:
                    self.store.db.set_trace_callback(None)
                    writer.result(timeout=5)

        with (
            mock.patch.object(staged_api, "run_bounded", side_effect=run_with_writer),
            self.assertRaises(CodeSenseiError) as caught,
        ):
            copied.run(self._api, route)

        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("provider_contract_grant_changed", "not_sent"))
        self.assertEqual(len(peer.launches), 1)
        self.assertEqual(peer.requests, [])
        usage = inspect_provider_usage(self.store, self.run)
        self.assertEqual((usage["not_sent"], usage["held"], usage["receipts"]), (1, 0, []))

    def test_exchange_released_before_scope_exit_settles_after_exit(self):
        self._assert_released_exchange_settles_after_scope_exit(stage_only=False)

    def test_exchange_released_before_stage_scope_exit_settles_after_exit(self):
        self._assert_released_exchange_settles_after_scope_exit(stage_only=True)

    def _assert_released_exchange_settles_after_scope_exit(self, *, stage_only):
        route, copied, expire = self._copied_attempt("closed-after-post", stage_only=stage_only)

        def reply_after_scope_exit(_body):
            expire()
            return {"summary": "clean"}

        peer = _HTTP(output=reply_after_scope_exit)
        with mock.patch.object(staged_api, "run_bounded", side_effect=peer.run):
            result = copied.run(self._api, route)

        self.assertEqual(result["output"], {"summary": "clean"})
        self.assertEqual([request[0] for request in peer.requests], ["POST"])
        ledger = self.store.setting(ledger_key(self.run))
        self.assertEqual([row["state"] for row in ledger["attempts"]], ["acknowledged"])
        usage = inspect_provider_usage(self.store, self.run)
        self.assertEqual((usage["acknowledged"], usage["held"]), (1, 0))
        self.assertEqual([receipt["outcome"] for receipt in usage["receipts"]], ["confirmed"])

    def test_route_revoked_while_claim_waits_never_releases_native_worker(self):
        for provider, native, expected_code in (
            ("openai", staged_api, "provider_contract_route_refused"),
            ("gemini-cli", staged_cli, "stage_provider_failed"),
        ):
            with self.subTest(provider=provider):
                self.run = str(uuid.uuid4())
                self.adapter.approve = True
                marker = self.root / f"{provider}-worker-released"
                lock_held, claim_started = Event(), Event()
                run_bounded = native.run_bounded

                def hold_writer_lock():
                    with closing(sqlite3.connect(self.store.db_path)) as writer:
                        writer.execute("BEGIN IMMEDIATE")
                        lock_held.set()
                        try:
                            self.assertTrue(claim_started.wait(timeout=4))
                            self.adapter.approve = False
                        finally:
                            writer.rollback()

                def observe_claim(sql):
                    if sql == "BEGIN IMMEDIATE":
                        claim_started.set()

                def run_with_writer(_argv, **kwargs):
                    with ThreadPoolExecutor(max_workers=1) as workers:
                        writer = workers.submit(hold_writer_lock)
                        self.assertTrue(lock_held.wait(timeout=4))
                        self.store.db.set_trace_callback(observe_claim)
                        try:
                            return run_bounded([
                                sys.executable, "-I", "-B", "-c",
                                "from pathlib import Path; import sys; Path(sys.argv[1]).touch()", str(marker),
                            ], **kwargs)
                        finally:
                            self.store.db.set_trace_callback(None)
                            writer.result(timeout=5)

                with self._scope():
                    route = self._native_descriptor(provider)
                    with (
                        mock.patch.object(native, "run_bounded", side_effect=run_with_writer) as owner,
                        mock.patch.object(staged_cli, "native_cli_binding",
                                          return_value=(sys.executable, fingerprint(sys.executable))),
                        mock.patch.object(Intent, "finish", autospec=True, side_effect=Intent.finish) as finish,
                        stage_attempt("ImplementationPlanner", "revoked-during-claim"),
                        self.assertRaises(CodeSenseiError) as caught,
                    ):
                        if provider == "openai":
                            self._api(route)
                        else:
                            staged_cli.dispatch_stage_cli(
                                provider, MODEL, "synthetic task", SCHEMA, timeout_seconds=6,
                                max_input_bytes=8192, effort=None, provider_contract=route,
                            )
                owner.assert_called_once()
                self.assertFalse(self.adapter.approve)
                self.assertFalse(marker.exists())
                self.assertEqual((caught.exception.code, caught.exception.effect_outcome), (expected_code, "not_sent"))
                finish.assert_called_once_with(mock.ANY, "not_sent")
                usage = inspect_provider_usage(self.store, self.run)
                self.assertEqual((usage["not_sent"], usage["held"], usage["acknowledged"]), (1, 0, 0))
                self.assertEqual(usage["receipts"], [])

    def test_privacy_callback_after_claim_cannot_revoke_provider_admission_and_release(self):
        from code_sensei.outbound_privacy import outbound_privacy

        for revocation, diagnostic in (
            ("provider", "provider_contract_grant_changed"),
            ("stage", "provider_contract_grant_changed"),
            ("route", "provider_contract_route_refused"),
            ("privacy", "outbound_privacy_unavailable"),
            ("grant_in_resolve", "outbound_privacy_grant_changed"),
            ("route_in_final_privacy", "provider_contract_route_refused"),
        ):
            with self.subTest(revocation=revocation):
                self.run = str(uuid.uuid4())
                self.adapter.approve = True
                route, copied, expire = self._copied_attempt("revoked-after-claim", stage_only=revocation == "stage")
                peer = _HTTP()
                late_checks = []
                late_provider_checks = []
                grant_revoked = False

                def claim_committed():
                    rows = self.store.setting(ledger_key(self.run))["attempts"]
                    return any(row["state"] == "in_flight" for row in rows)

                def authorize(channel, _destination):
                    if channel == "model-request" and claim_committed():
                        late_checks.append(channel)
                        if revocation == "route":
                            self.adapter.approve = False
                        elif revocation in {"stage", "provider"}:
                            expire()
                        elif revocation == "grant_in_resolve" and grant_revoked:
                            return False
                        elif revocation == "route_in_final_privacy" and len(late_checks) == 2:
                            self.adapter.approve = False
                    return True

                def gated_worker(*args, on_spawn, **kwargs):
                    def confirm(receipt):
                        try:
                            on_spawn(receipt)
                        except CodeSenseiError as exc:
                            raise ProcessBoundaryError(
                                "fixture kept its process gate closed", code=exc.code, effect_outcome="not_sent",
                            ) from exc

                    return peer.run(*args, on_spawn=confirm, **kwargs)

                def dispatch():
                    nonlocal grant_revoked
                    with ExitStack() as privacy_scope:
                        privacy_scope.enter_context(
                            outbound_privacy(_Screen(), require_clean=_Screen.clean, authorize=authorize),
                        )
                        resolve = self.adapter.resolve

                        def resolve_at_release(request):
                            nonlocal grant_revoked
                            if claim_committed():
                                late_provider_checks.append(request)
                                if revocation == "privacy":
                                    privacy_scope.close()
                                elif revocation == "grant_in_resolve":
                                    grant_revoked = True
                            return resolve(request)

                        with mock.patch.object(self.adapter, "resolve", side_effect=resolve_at_release):
                            self._api(route)

                with (
                    mock.patch.object(staged_api, "run_bounded", side_effect=gated_worker) as worker,
                    mock.patch.object(Intent, "finish", autospec=True, side_effect=Intent.finish) as finish,
                    self.assertRaises(CodeSenseiError) as refused,
                ):
                    copied.run(dispatch)

                worker.assert_called_once()
                finish.assert_called_once_with(mock.ANY, "not_sent")
                expected_late = (
                    ["model-request", "model-request"]
                    if revocation in {"grant_in_resolve", "route_in_final_privacy"}
                    else ["model-request"]
                )
                self.assertEqual(late_checks, expected_late)
                expected_provider_checks = 2 if revocation == "route_in_final_privacy" else int(
                    revocation in {"route", "privacy", "grant_in_resolve"}
                )
                self.assertEqual(len(late_provider_checks), expected_provider_checks)
                self.assertEqual(peer.requests, [])
                self.assertEqual((refused.exception.code, refused.exception.effect_outcome), (diagnostic, "not_sent"))
                usage = inspect_provider_usage(self.store, self.run)
                self.assertEqual((usage["not_sent"], usage["held"], usage["receipts"]), (1, 0, []))

    def test_inclusive_units_preserve_estimates_and_rate_version(self):
        def reply(provider, model, output):
            value = _reply(provider, model, output)
            value["usage"] = {"input_tokens": 10, "output_tokens": 6, "total_tokens": 16,
                              "input_tokens_details": {"cached_tokens": 3},
                              "output_tokens_details": {"reasoning_tokens": 2}}
            return value

        rates = {"version": 1, "rates": [{"provider": "openai", "model": MODEL, "currency": "USD",
                                         "rate_version": "synthetic-rate-v1",
                                         "per_token": {"input": "0.02", "cached_input": "0.01",
                                                       "output": "0.05", "reasoning": "0.03"}}]}
        import test_sensei_core_3
        peer = _HTTP()
        with self._scope(rates=rates):
            route = self._native_descriptor()
            with stage_attempt("ImplementationPlanner", "paid"), mock.patch.object(test_sensei_core_3, "_reply", side_effect=reply), \
                    mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)):
                self._api(route)
        report = inspect_provider_usage(self.store, self.run)
        self.assertEqual(report["measured_usd"], "0")
        self.assertEqual(report["estimated_usd"], "0.43")
        self.assertEqual(report["estimates"][0]["rate_version"], "synthetic-rate-v1")
        measured = report["receipts"][0]
        self.assertEqual(measured["source"], "provider")
        self.assertEqual(measured["units"], {"input": 10, "cached_input": 3, "output": 6, "reasoning": 2,
                                             "cached_in_input": True, "reasoning_in_output": True})

    def test_reconciled_usage_uses_original_rates_and_survives_replay(self):
        rates = {"version": 1, "rates": [{"provider": "openai", "model": MODEL, "currency": "USD",
                                         "rate_version": "original-fixture-rate",
                                         "per_token": {"input": "0.02", "cached_input": "0.01",
                                                       "output": "0.05", "reasoning": "0.03"}}]}

        def lost_response(*_args, on_spawn, **_kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("fixture lost its response", effect_outcome="uncertain")

        usage = {"provider": "openai", "usage": {"input_tokens": 10, "cached_input_tokens": 3,
                                               "output_tokens": 6, "reasoning_tokens": 2}}
        with self._scope(rates=rates):
            route = self._native_descriptor()
            with (
                mock.patch.object(staged_api, "run_bounded", side_effect=lost_response) as exchange,
                stage_attempt("ImplementationPlanner", "lost-response"),
                self.assertRaises(CodeSenseiError),
            ):
                self._api(route)
            exchange.assert_called_once()

        before = inspect_provider_usage(self.store, self.run)
        self.assertEqual((before["held"], before["unknown_cost"]), (1, 1))
        with Store(self.root / "state") as reopened:
            ledger = reopened.setting(ledger_key(self.run))
            reference = ledger["rates_blob_sha256"]
            self.assertEqual(reference, ledger["rates_sha256"])
            self.assertEqual(reopened.get_blob(reference), canonical_bytes(rates))

            reconcile_original(reopened, self.run, "lost-response", not_sent=False, usage=usage)
            after = inspect_provider_usage(reopened, self.run)
            self.assertEqual((after["measured_usd"], after["estimated_usd"]), ("0", "0.43"))
            self.assertEqual((after["held"], after["unknown_cost"], after["acknowledged"]), (0, 0, 1))
            self.assertEqual(after["estimates"][0]["rate_version"], "original-fixture-rate")
            self.assertEqual(after["observed_units"],
                             {"input": 10, "cached_input": 3, "output": 6, "reasoning": 2})
            self.assertEqual(after["receipts"][0], before["receipts"][0])
            self.assertEqual(after["effective_receipts"], [after["receipts"][1]])
            self.assertEqual(after["receipts"][1]["corrects"], before["receipts"][0]["event"])
            reconcile_original(reopened, self.run, "lost-response", not_sent=False, usage=usage)
            self.assertEqual(inspect_provider_usage(reopened, self.run), after)

    def test_unavailable_rates_do_not_hold_verified_reconciliation(self):
        counters = {"input_tokens": 10, "output_tokens": 6}
        reported = {"provider": "openai", "usage": counters}
        cases = (
            ("measured-missing", {**reported, "total_cost_usd": "0.125"}, "0.125", 0, False),
            ("no-usage", "unknown", "0", 1, False),
            ("estimate-missing", reported, "0", 1, True),
            ("estimate-corrupt", reported, "0", 1, True),
        )

        def lost_response(*_args, on_spawn, **_kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("fixture lost its response", effect_outcome="uncertain")

        for label, usage, measured, unknown, needs_rates in cases:
            with self.subTest(case=label):
                self.run = str(uuid.uuid4())
                rates = {"version": 1, "rates": [{
                    "provider": "openai", "model": MODEL, "currency": "USD",
                    "rate_version": label, "per_token": {"input": "0.02", "output": "0.05"},
                }]}
                with self._scope(rates=rates):
                    route = self._native_descriptor()
                    with (
                        mock.patch.object(staged_api, "run_bounded", side_effect=lost_response),
                        stage_attempt("ImplementationPlanner", "lost-response"),
                        self.assertRaises(CodeSenseiError),
                    ):
                        self._api(route)
                original = inspect_provider_usage(self.store, self.run)
                reference = self.store.setting(ledger_key(self.run))["rates_blob_sha256"]
                retained = self.store.blob_root / reference
                if label == "estimate-corrupt":
                    retained.write_bytes(b'{"rates":[],"version":1}')
                else:
                    retained.unlink()

                with mock.patch.object(self.store, "get_blob", wraps=self.store.get_blob) as lookup:
                    reconcile_original(self.store, self.run, "lost-response", not_sent=False, usage=usage)
                    if needs_rates:
                        lookup.assert_called_once_with(reference)
                    else:
                        lookup.assert_not_called()

                report = inspect_provider_usage(self.store, self.run)
                self.assertEqual((report["held"], report["acknowledged"], report["unknown_cost"]),
                                 (0, 1, unknown))
                self.assertEqual((report["measured_usd"], report["estimated_usd"]), (measured, "0"))
                self.assertEqual(report["estimates"], [])
                expected_units = {} if usage == "unknown" else {"input": 10, "output": 6}
                self.assertEqual(report["observed_units"], expected_units)
                self.assertEqual(report["receipts"][0], original["receipts"][0])
                self.assertEqual(report["effective_receipts"], [report["receipts"][1]])
                self.assertEqual(report["receipts"][1]["corrects"], original["receipts"][0]["event"])
                reconcile_original(self.store, self.run, "lost-response", not_sent=False, usage=usage)
                self.assertEqual(inspect_provider_usage(self.store, self.run), report)

    def test_native_cli_fixture_parity_and_live_gate(self):
        wire = json.dumps({"response": json.dumps({"summary": "synthetic reply"}),
                           "stats": {"models": {MODEL: {"api": {"totalRequests": 1, "totalErrors": 0},
                                                        "tokens": {"prompt": 5, "cached": 2, "total": 8,
                                                                   "candidates": 2, "thoughts": 1}}},
                                     "tools": {"totalCalls": 0, "byName": {}},
                                     "files": {"totalLinesAdded": 0, "totalLinesRemoved": 0}}}).encode()

        def owner(argv, *, stdin, on_spawn, _capture_private_output, **_kwargs):
            seen.append((argv[1:], stdin))
            on_spawn(None)
            _capture_private_output(wire, b"")
            return SimpleNamespace(exit_code=0, stdout=wire, stderr=b"", timed_out=False, cancelled=False,
                                   output_limited=False, termination_confirmed=True, group_termination_confirmed=True)

        def dispatch(contract=None):
            return staged_cli.dispatch_stage_cli("gemini-cli", MODEL, "synthetic task", SCHEMA, timeout_seconds=6,
                                                 max_input_bytes=8192, effort=None, provider_contract=contract)

        with self._scope(), mock.patch.object(staged_cli, "run_bounded") as transport, \
                self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(self.store, **self._run_args(_config("gemini-cli")))
        self.assertEqual(caught.exception.code, "stage_route_unavailable")
        transport.assert_not_called()
        seen = []
        pin = (sys.executable, fingerprint(sys.executable))
        with mock.patch.object(staged_cli, "native_cli_binding", return_value=pin), \
                mock.patch.object(staged_cli, "run_bounded", side_effect=owner):
            standalone = dispatch()
            with self._scope():
                route = self._native_descriptor("gemini-cli")
                with stage_attempt("ImplementationPlanner", "fixture-native"):
                    self.assertEqual(dispatch(route), standalone)
        self.assertEqual(seen[0], seen[1])
        usage = inspect_provider_usage(self.store, self.run)
        self.assertEqual(usage["receipts"][0]["units"]["cached_in_input"], True)
        self.assertEqual(usage["receipts"][0]["units"]["reasoning_in_output"], False)

    def test_staged_integration_composes_with_privacy_and_native_acceptance(self):
        from code_sensei.outbound_privacy import outbound_privacy

        peer, privacy = _HTTP(_staged_answer), _Screen()
        with self._scope(), outbound_privacy(privacy, require_clean=privacy.clean), \
                mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)):
            result = run_staged_workflow(self.store, **self._run_args())
        self.assertTrue(result["verified_pass"])
        self.assertFalse(result["handoff"]["delivery_authorized"])
        self.assertFalse(result["handoff"]["qa_passed"])
        self.assertFalse(result["handoff"]["native_review_approved"])
        self.assertEqual(len(peer.requests), 3)
        before = inspect_provider_usage(self.store, self.run)
        with mock.patch.object(staged_api, "run_bounded") as transport:
            with self.assertRaises(CodeSenseiError) as refused:
                run_staged_workflow(self.store, **self._run_args())
            self.assertEqual(refused.exception.code, "outbound_privacy_recovery_required")
            with outbound_privacy(privacy, require_clean=privacy.clean):
                replayed = run_staged_workflow(self.store, **self._run_args())
        self.assertTrue(replayed["replayed"])
        self.assertEqual(replayed["new_model_calls"], 0)
        self.assertEqual(inspect_provider_usage(self.store, self.run), before)
        transport.assert_not_called()

    def test_integrated_privacy_withholds_output_and_settles_only_decoded_responses(self):
        from code_sensei.outbound_privacy import outbound_privacy
        from test_sensei_core_3 import EMAIL

        def reply_with_usage(provider, model, output):
            return {**_reply(provider, model, output),
                    "usage": {"input_tokens": 31, "output_tokens": 7, "total_tokens": 38}}

        cases = (
            ({"summary": EMAIL}, "outbound_privacy_rejected", "known", "confirmed"),
            ({"summary": "fixture-canary-only"}, "outbound_privacy_unavailable", "known", "confirmed"),
            ("invalid stage output", "stage_output_incomplete", "unknown", "unknown"),
        )
        for response, code, effect, outcome in cases:
            with self.subTest(code=code):
                self.run = str(uuid.uuid4())
                privacy = _Screen()
                peer = _HTTP(lambda _body: response)
                operation = "withheld-answer-fixture"
                with (
                    self._scope(),
                    outbound_privacy(privacy, require_clean=privacy.clean),
                    mock.patch("test_sensei_core_3._reply", side_effect=reply_with_usage),
                    mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)),
                ):
                    route = self._native_descriptor()
                    with stage_attempt("ImplementationPlanner", operation), self.assertRaises(CodeSenseiError) as caught:
                        self._api(route)
                    self.assertEqual((caught.exception.code, caught.exception.effect_outcome), (code, effect))
                    with stage_attempt("ImplementationPlanner", operation), self.assertRaises(CodeSenseiError) as repeated:
                        self._api(route)
                    self.assertEqual(repeated.exception.code, "provider_contract_already_claimed")

                self.assertEqual(len(peer.requests), 1)
                with Store(self.store.root) as reopened:
                    report = inspect_provider_usage(reopened, self.run)
                    ledger = reopened.setting(ledger_key(self.run))
                (receipt,) = report["effective_receipts"]
                self.assertEqual((report["acknowledged"], report["held"], report["not_sent"]),
                                 (int(outcome == "confirmed"), int(outcome == "unknown"), 0))
                self.assertEqual((receipt["outcome"], receipt["source"], receipt["units"]),
                                 (outcome, "unavailable", {}))
                self.assertEqual(report["unknown_cost"], 1)
                self.assertFalse(report["estimates"])
                evidence = json.dumps([caught.exception.to_dict(), ledger])
                self.assertNotIn(EMAIL, evidence)
                self.assertNotIn("fixture-canary-only", evidence)

    def test_integrated_api_rechecks_response_grant_after_acknowledgment(self):
        from code_sensei.outbound_privacy import outbound_privacy

        withheld = "synthetic withheld response"
        peer = _HTTP(lambda body: {**_staged_answer(body), "summary": withheld})
        privacy = _Screen()
        finish = Intent.finish
        revoked = False

        def reply_with_usage(provider, model, output):
            return {**_reply(provider, model, output),
                    "usage": {"input_tokens": 31, "output_tokens": 7, "total_tokens": 38}}

        def settle_then_revoke(intent, state, usage="unknown"):
            nonlocal revoked
            finish(intent, state, usage)
            if state == "acknowledged":
                revoked = True

        with (
            self._scope(),
            outbound_privacy(privacy, require_clean=privacy.clean,
                             authorize=lambda channel, _destination: channel != "model-response" or not revoked),
            mock.patch("test_sensei_core_3._reply", side_effect=reply_with_usage),
            mock.patch.object(Intent, "finish", settle_then_revoke),
            mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)),
        ):
            with self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(self.store, **self._run_args())
            self.assertEqual(len(peer.requests), 1)
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("outbound_privacy_grant_changed", "known"))
            with self.assertRaises(CodeSenseiError) as repeated:
                run_staged_workflow(self.store, **self._run_args())
            self.assertEqual(repeated.exception.code, "outbound_privacy_recovery_required")

        self.assertTrue(revoked)
        self.assertEqual(len(peer.requests), 1)
        with Store(self.store.root) as reopened:
            report = inspect_provider_usage(reopened, self.run)
            ledger = reopened.setting(ledger_key(self.run))
            journal = reopened.setting(_ckpt_key(self.run))
            self.assertIsNone(reopened.setting(_live_run_key(self.run)))
        self.assertEqual((report["acknowledged"], report["held"], report["not_sent"]), (1, 0, 0))
        self.assertEqual(report["observed_units"], {"input": 31, "output": 7})
        self.assertNotIn("wire_blob_sha", journal["stages"]["plan"])
        self.assertNotIn(withheld, json.dumps([caught.exception.to_dict(), ledger, journal]))

    def test_native_checkpoint_retains_proven_not_sent(self):
        with self._scope(), mock.patch.object(staged_api, "_credential", side_effect=CodeSenseiError("fixture_auth", "missing")), \
                mock.patch.object(staged_api, "run_bounded") as transport, self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(self.store, **self._run_args())
        self.assertEqual(caught.exception.effect_outcome, "not_sent")
        transport.assert_not_called()
        stage = self.store.setting(_ckpt_key(self.run))["stages"]["plan"]
        self.assertEqual((stage["effect_certainty"], stage["next_safe_action"], stage["dispatched"]),
                         ("not_sent", "hold", False))
        with mock.patch.object(staged_api, "_credential") as credential, self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(self.store, **self._run_args())
        self.assertEqual(caught.exception.code, "provider_contract_reconcile_original")
        credential.assert_not_called()

    def test_native_reconciliation_updates_original_without_redispatch(self):
        def lose_reply(*args, on_spawn, **kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("fixture closed after release", effect_outcome="uncertain")

        with self.subTest(mode="integrated"):
            self._check_integrated_reconciliation_restart(lose_reply)
        for protected in (False, True):
            for name, artifact in (("missing", {}), ("invalid", {"output": {"summary": "No valid plan"}})):
                with self.subTest(protected=protected, artifact=name), Store(
                    self.root / f"settlement-{protected}-{name}",
                ) as store:
                    self._check_usage_only_completion(store, lose_reply, artifact, protected=protected)

    def _check_integrated_reconciliation_restart(self, lose_reply):
        class Interrupted(Exception):
            pass

        with self._scope(), mock.patch.object(staged_api, "run_bounded", side_effect=lose_reply), \
                self.assertRaises(CodeSenseiError):
            run_staged_workflow(self.store, **self._run_args())
        before = inspect_provider_usage(self.store, self.run)
        self.assertEqual(before["held"], 1)
        checkpoint = _ckpt_key(self.run)
        original = self.store.setting(checkpoint)["stages"]["plan"]
        operation = original["native_operation_id"]
        self.assertEqual(original["acknowledgment_state"], "dispatched_unacknowledged")

        def original_status(stage, record):
            self.assertEqual((stage, record["native_operation_id"], record["acknowledgment_state"]),
                             ("plan", operation, "unknown"))
            return {"status": "completed", "native_operation_id": operation, "calls": 1,
                    "output": {"summary": "Fix", "scope_summary": ["src/calc.py"], "risks": [],
                                "steps": [{"step_id": "fix", "description": "Add the operands", "order": 1,
                                           "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}]},
                    "usage_cost": {"provider": "openai", "total_cost_usd": "0.125", "usage": {"input_tokens": 12}}}

        with mock.patch.object(staged_api, "run_bounded") as transport:
            unknown = mock.Mock(return_value={"status": "unknown"})
            held = reconcile_staged_workflow(self.store, **self._run_args(), original_status_probe=unknown)
            unknown.assert_called_once_with("plan", original)
            self.assertEqual((held["reason"], held["new_model_calls"], held["reconciled"]),
                             ("original_provider_status_unknown", 0, False))
            self.assertEqual(inspect_provider_usage(self.store, self.run), before)
            unresolved = self.store.setting(checkpoint)["stages"]["plan"]
            self.assertEqual((unresolved["native_operation_id"], unresolved["acknowledgment_state"]),
                             (operation, "unknown"))

            wrong = mock.Mock(return_value={"status": "not_sent", "native_operation_id": "another-operation"})
            held = reconcile_staged_workflow(self.store, **self._run_args(), original_status_probe=wrong)
            wrong.assert_called_once_with("plan", unresolved)
            self.assertEqual((held["reason"], held["new_model_calls"]), ("probe_output_invalid", 0))
            self.assertEqual(inspect_provider_usage(self.store, self.run), before)

            multiple = mock.Mock(side_effect=lambda stage, entry: {**original_status(stage, entry), "calls": 2})
            held = reconcile_staged_workflow(self.store, **self._run_args(), original_status_probe=multiple)
            self.assertEqual((held["reason"], held["new_model_calls"]), ("probe_output_invalid", 0))
            self.assertNotIn("calls", self.store.setting(checkpoint)["stages"]["plan"])
            self.assertEqual(inspect_provider_usage(self.store, self.run), before)

            observed = mock.Mock(side_effect=original_status)
            with mock.patch.object(staged_runner, "reconcile_original", side_effect=Interrupted) as settle, \
                    self.assertRaises(Interrupted):
                reconcile_staged_workflow(self.store, **self._run_args(), original_status_probe=observed)
            settle.assert_called_once()
            observed.assert_called_once()
            journal = self.store.setting(checkpoint)
            self.assertEqual(journal["stages"]["plan"]["acknowledgment_state"], "acknowledged")
            self.assertNotIn("wire_blob_sha", journal["stages"]["plan"])
            self.assertEqual(journal["stages"]["plan"]["calls"], 1)
            self.assertEqual(inspect_provider_usage(self.store, self.run), before)

            with Store(self.store.root) as reopened:
                unused_probe = mock.Mock()
                for _ in range(2):
                    held = reconcile_staged_workflow(reopened, **self._run_args(), original_status_probe=unused_probe)
                    self.assertEqual((held["status"], held["reason"], held["reconciled"]),
                                     ("held", "provider_contract_reconcile_original", True))
                    for counter in ("new_model_calls", "new_checks", "new_builds", "new_handoffs"):
                        self.assertEqual(held[counter], 0)
                    self.assertEqual(reopened.setting(checkpoint), journal)
                unused_probe.assert_not_called()
            transport.assert_not_called()
        self.assertIsNone(self.store.setting(_live_run_key(self.run)))
        report = inspect_provider_usage(self.store, self.run)
        self.assertEqual(report["held"], 0)
        self.assertEqual(report["measured_usd"], "0.125")
        self.assertEqual([row["outcome"] for row in report["receipts"]], ["unknown", "confirmed"])
        self.assertEqual(report["receipts"][1]["corrects"], report["receipts"][0]["event"])
        self.assertEqual(report["receipts"][1]["request"], report["receipts"][0]["request"])

        with self._scope(), mock.patch.object(staged_api, "run_bounded") as transport, \
                self.assertRaises(CodeSenseiError) as refused:
            run_staged_workflow(self.store, **self._run_args())
        self.assertEqual(refused.exception.code, "provider_contract_reconcile_original")
        transport.assert_not_called()
        self.assertEqual(inspect_provider_usage(self.store, self.run), report)

    def _check_usage_only_completion(self, store, lose_reply, artifact, *, protected):
        from code_sensei.outbound_privacy import outbound_privacy

        run_id = str(uuid.uuid4())
        args = {**self._run_args(), "run_id": run_id}
        privacy = _Screen()
        privacy_scope = outbound_privacy(privacy, require_clean=privacy.clean) if protected else nullcontext()
        reason = "outbound_privacy_recovery_required" if protected else "provider_contract_reconcile_original"
        with (provider_session(store, run_id=run_id, adapter=self.adapter, limits=LIMITS),
              privacy_scope,
              mock.patch.object(staged_api, "run_bounded", side_effect=lose_reply),
              self.assertRaises(CodeSenseiError) as caught):
            run_staged_workflow(store, **args)
        self.assertEqual(caught.exception.effect_outcome, "unknown")
        key = _ckpt_key(run_id)
        original = store.setting(key)["stages"]["plan"]
        self.assertEqual(original["acknowledgment_state"], "dispatched_unacknowledged")
        initial_usage = inspect_provider_usage(store, run_id)
        self.assertEqual(initial_usage["held"], 1)

        observation = {
            "status": "completed", "native_operation_id": original["native_operation_id"], "calls": 1,
            "usage_cost": {"provider": "openai", "total_cost_usd": "0.125", "usage": {"input_tokens": 12}},
            **artifact,
        }
        with (mock.patch.object(staged_api, "run_bounded") as transport,
              mock.patch.object(staged_runner, "_run_staged_workflow") as continuation,
              mock.patch.object(store, "put_blob") as put_blob):
            if not protected:
                for invalid in (
                    {"native_operation_id": "another-operation"},
                    {"calls": 2},
                    {"usage_cost": {"provider": "openai", "usage": {"input_tokens": -1}}},
                ):
                    with self.subTest(invalid=invalid):
                        probe = mock.Mock(return_value={**observation, **invalid})
                        held = reconcile_staged_workflow(store, **args, original_status_probe=probe)
                        self.assertEqual((held["reason"], held["reconciled"], held["new_model_calls"]),
                                         ("probe_output_invalid", False, 0))
                        self.assertEqual(inspect_provider_usage(store, run_id), initial_usage)
                original = store.setting(key)["stages"]["plan"]
            observed = mock.Mock(return_value=observation)
            for _ in range(2):
                held = reconcile_staged_workflow(store, **args, original_status_probe=observed)
                self.assertEqual((held["status"], held["reason"], held["reconciled"], held["next_safe_action"]),
                                 ("held", reason, True, "hold"))
                for counter in ("new_model_calls", "new_checks", "new_builds", "new_handoffs"):
                    self.assertEqual(held[counter], 0)
            observed.assert_called_once_with("plan", original)
            transport.assert_not_called()
            continuation.assert_not_called()
            put_blob.assert_not_called()
        journal = store.setting(key)
        settled = journal["stages"]["plan"]
        self.assertEqual((settled["acknowledgment_state"], settled["effect_certainty"], settled["calls"]),
                         ("acknowledged", "confirmed", 1))
        self.assertEqual(journal["counters"]["model_calls"], 1)
        for field in ("wire_blob_sha", "completion_digest", "finish_reason"):
            self.assertNotIn(field, settled)
        usage = inspect_provider_usage(store, run_id)
        self.assertEqual((usage["held"], usage["acknowledged"], usage["measured_usd"]), (0, 1, "0.125"))
        self.assertEqual(usage["observed_units"], {"input": 12})
        self.assertEqual([row["outcome"] for row in usage["receipts"]], ["unknown", "confirmed"])
        self.assertIsNone(store.setting(_live_run_key(run_id)))

    def test_final_integrated_provider_receipt_reconciles_without_continuing(self):
        class Interrupted(Exception):
            pass

        def interrupt(event, _entry):
            if event == "after_result_before_receipt:SelfReviewer":
                raise Interrupted

        peer = _HTTP(_staged_answer)
        args = self._run_args()
        with self._scope(), mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)), \
                self.assertRaises(Interrupted):
            run_staged_workflow(self.store, **args, _checkpoint_hook=interrupt)

        self.assertEqual(len(peer.requests), 3)
        journal = self.store.setting(_ckpt_key(self.run))
        self.assertEqual(journal["stages"]["self-review:0"]["acknowledgment_state"], "receipt_staged")
        for stage in ("plan", "attempt:0", "self-review:0"):
            self.assertTrue(journal["stages"][stage]["wire_blob_sha"])
        self.assertNotIn("handoff", journal["stages"])
        self.assertIsNone(self.store.setting(_live_run_key(self.run)))
        usage = inspect_provider_usage(self.store, self.run)
        self.assertEqual((usage["acknowledged"], usage["held"]), (3, 0))

        with Store(self.store.root) as reopened, mock.patch.object(staged_api, "run_bounded") as transport:
            for _ in range(2):
                held = reconcile_staged_workflow(reopened, **args)
                self.assertEqual((held["status"], held["reason"], held["reconciled"]),
                                 ("held", "provider_contract_reconcile_original", True))
                for counter in ("new_model_calls", "new_checks", "new_builds", "new_handoffs"):
                    self.assertEqual(held[counter], 0)
                self.assertEqual(reopened.setting(_ckpt_key(self.run)), journal)
                self.assertEqual(inspect_provider_usage(reopened, self.run), usage)
                self.assertIsNone(reopened.setting(_live_run_key(self.run)))
            transport.assert_not_called()

    def test_not_sent_probe_conflicting_with_acknowledged_ledger_preserves_evidence(self):
        def lose_reply(*args, on_spawn, **kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("fixture closed after release", effect_outcome="uncertain")

        with self._scope(), mock.patch.object(staged_api, "run_bounded", side_effect=lose_reply), \
                self.assertRaises(CodeSenseiError):
            run_staged_workflow(self.store, **self._run_args())

        checkpoint = _ckpt_key(self.run)
        journal = self.store.setting(checkpoint)
        plan_entry = journal["stages"]["plan"]
        operation = plan_entry["native_operation_id"]
        wire_sha = self.store.put_blob(b'{"summary":"saved"}', media_type="application/json")["sha256"]
        plan_entry.update(
            wire_blob_sha=wire_sha,
            completion_digest="a" * 64,
            finish_reason="stop",
            observed_route="openai",
            usage_cost={"provider": "openai", "total_cost_usd": "0.125", "usage": {"input_tokens": 12}},
            calls=1,
        )
        self.store.set_setting(checkpoint, journal)
        reconcile_original(
            self.store, self.run, operation, not_sent=False,
            usage={"provider": "openai", "total_cost_usd": "0.125", "usage": {"input_tokens": 12}},
        )
        saved_journal = self.store.setting(checkpoint)
        saved_ledger = self.store.setting(ledger_key(self.run))
        probe = mock.Mock(return_value={"status": "not_sent", "native_operation_id": operation})

        with mock.patch.object(staged_api, "run_bounded") as transport:
            held = reconcile_staged_workflow(self.store, **self._run_args(), original_status_probe=probe)
            transport.assert_not_called()

        probe.assert_called_once()
        self.assertEqual((held["status"], held["reason"], held["reconciled"], held["new_model_calls"]),
                         ("held", "provider_contract_ledger_conflict", False, 0))
        self.assertEqual(self.store.setting(checkpoint), saved_journal)
        self.assertEqual(self.store.setting(ledger_key(self.run)), saved_ledger)
        self.assertEqual(self.store.setting(checkpoint)["stages"]["plan"]["wire_blob_sha"], wire_sha)

    def test_integrated_reconciliation_does_not_persist_sensitive_stage_output(self):
        secret = "sk-proj-SYNTHETICSECRET1234567890"
        outputs = {
            "plan": {
                "summary": f"Plan with {secret}", "scope_summary": ["src/calc.py"], "risks": [],
                "steps": [{"step_id": "fix", "description": "Add", "order": 1,
                           "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}],
            },
            "attempt:0": {"summary": f"Patch {secret}", "changes": [{"path": "src/calc.py", "content": "x = 1\n"}],
                          "notes": []},
            "self-review:0": {"verdict": "pass", "summary": f"Review {secret}", "issues": []},
        }

        def lose_reply(*args, on_spawn, **kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("fixture closed after release", effect_outcome="uncertain")

        for stage_key, output in outputs.items():
            with self.subTest(stage_key=stage_key), Store(self.root / f"no-persist-{stage_key.replace(':', '-')}") as store:
                run_id = str(uuid.uuid4())
                args = {**self._run_args(), "run_id": run_id}
                with self._scope_for(store, run_id), mock.patch.object(staged_api, "run_bounded", side_effect=lose_reply), \
                        self.assertRaises(CodeSenseiError):
                    run_staged_workflow(store, **args)
                checkpoint = _ckpt_key(run_id)
                journal = store.setting(checkpoint)
                plan_entry = journal["stages"].pop("plan")
                if stage_key != "plan":
                    journal["stages"][stage_key] = {**plan_entry, "workspace_stage_id": f"code:{stage_key}"}
                else:
                    journal["stages"]["plan"] = plan_entry
                store.set_setting(checkpoint, journal)
                operation = journal["stages"][stage_key]["native_operation_id"]
                probe = mock.Mock(return_value={
                    "status": "completed", "native_operation_id": operation, "calls": 1,
                    "output": output,
                    "usage_cost": {"provider": "openai", "total_cost_usd": "0.125", "usage": {"input_tokens": 12}},
                })
                with mock.patch.object(store, "put_blob") as put_blob:
                    held = reconcile_staged_workflow(store, **args, original_status_probe=probe)
                put_blob.assert_not_called()
                self.assertEqual((held["status"], held["reconciled"]), ("held", True))
                settled = store.setting(checkpoint)["stages"][stage_key]
                self.assertEqual(settled["acknowledgment_state"], "acknowledged")
                self.assertNotIn("wire_blob_sha", settled)
                self.assertNotIn(secret, repr(store.setting(checkpoint)))
                for blob in (store.root / "blobs").rglob("*") if (store.root / "blobs").exists() else ():
                    if blob.is_file():
                        self.assertNotIn(secret.encode(), blob.read_bytes())

    def _scope_for(self, store, run_id):
        return provider_session(store, run_id=run_id, adapter=self.adapter, limits=LIMITS)

    def test_standalone_invoke_committed_stage_normalizes_unproven_not_sent_to_unknown(self):
        journal = {"run_id": str(uuid.uuid4()), "stages": {"plan": {"workspace_stage_id": "code:plan"}}}
        unproven = CodeSenseiError("stage_output_invalid", "Malformed response", effect_outcome="not_sent")
        with mock.patch.object(staged_runner, "_invoke_stage", side_effect=unproven), \
                self.assertRaises(CodeSenseiError) as caught:
            staged_runner._invoke_committed_stage(
                self.store, journal, "plan", attempt_id="op:plan:0", stage_executor=None,
            )
        self.assertEqual(caught.exception.code, "stage_output_invalid")
        self.assertEqual(caught.exception.effect_outcome, "unknown")

    def test_staged_api_detaches_mutable_schema_before_provider_approval_callback(self):
        import hashlib

        schema = {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}
        original_wire = staged_api._encode(
            staged_api._request(
                "openai", MODEL, "synthetic task", schema,
                output_limit=128, effort=None, upstream=None,
            )
        )
        expected_sha = hashlib.sha256(original_wire).hexdigest()
        mutated = False
        orig_resolve = self.adapter.resolve

        def resolve_and_mutate(request):
            nonlocal mutated
            mutated = True
            schema["properties"]["extra"] = {"type": "string"}
            return orig_resolve(request)

        peer = _HTTP()
        with (
            self._scope(),
            mock.patch.object(staged_api, "run_bounded", side_effect=_owner(peer)),
        ):
            route = self._native_descriptor()
            with (
                mock.patch.object(self.adapter, "resolve", side_effect=resolve_and_mutate),
                stage_attempt("ImplementationPlanner", "detach-schema-attempt"),
            ):
                staged_api.dispatch_stage_api(
                    "openai", MODEL, "synthetic task", schema,
                    timeout_seconds=6, max_input_bytes=8192, output_limit=128,
                    effort=None, expected_wire_sha256=expected_sha, provider_contract=route,
                )

        self.assertTrue(mutated)
        self.assertEqual(len(peer.requests), 1)
        sent_schema = json.loads(peer.requests[0][2])["text"]["format"]["schema"]
        self.assertNotIn("extra", sent_schema["properties"])

    def test_completed_probe_against_not_sent_ledger_holds_without_checkpoint_mutation(self):
        def lose_reply(*args, on_spawn, **kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("fixture closed after release", effect_outcome="uncertain")

        with self._scope(), mock.patch.object(staged_api, "run_bounded", side_effect=lose_reply), \
                self.assertRaises(CodeSenseiError):
            run_staged_workflow(self.store, **self._run_args())

        checkpoint = _ckpt_key(self.run)
        journal = self.store.setting(checkpoint)
        operation = journal["stages"]["plan"]["native_operation_id"]
        reconcile_original(self.store, self.run, operation, not_sent=True)
        saved_journal = self.store.setting(checkpoint)
        saved_ledger = self.store.setting(ledger_key(self.run))
        probe = mock.Mock(return_value={
            "status": "completed", "native_operation_id": operation, "calls": 1,
            "output": {"summary": "conflicting", "scope_summary": ["src/calc.py"], "risks": [],
                       "steps": [{"step_id": "fix", "description": "Add", "order": 1,
                                  "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}]},
            "usage_cost": {"provider": "openai", "total_cost_usd": "0.125", "usage": {"input_tokens": 12}},
        })

        with mock.patch.object(staged_api, "run_bounded") as transport:
            held = reconcile_staged_workflow(self.store, **self._run_args(), original_status_probe=probe)
            transport.assert_not_called()

        probe.assert_called_once()
        self.assertEqual(
            (held["status"], held["reason"], held["reconciled"], held["new_model_calls"]),
            ("held", "provider_contract_ledger_conflict", False, 0),
        )
        self.assertEqual(self.store.setting(checkpoint), saved_journal)
        self.assertEqual(self.store.setting(ledger_key(self.run)), saved_ledger)

    def test_completed_probe_against_missing_ledger_row_holds_without_checkpoint_mutation(self):
        def lose_reply(*args, on_spawn, **kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("fixture closed after release", effect_outcome="uncertain")

        with self._scope(), mock.patch.object(staged_api, "run_bounded", side_effect=lose_reply), \
                self.assertRaises(CodeSenseiError):
            run_staged_workflow(self.store, **self._run_args())

        checkpoint = _ckpt_key(self.run)
        journal = self.store.setting(checkpoint)
        operation = journal["stages"]["plan"]["native_operation_id"]
        ledger = dict(self.store.setting(ledger_key(self.run)))
        ledger["attempts"] = []
        self.store.set_setting(ledger_key(self.run), ledger)
        saved_journal = self.store.setting(checkpoint)
        saved_ledger = self.store.setting(ledger_key(self.run))
        probe = mock.Mock(return_value={
            "status": "completed", "native_operation_id": operation, "calls": 1,
            "output": {"summary": "conflicting", "scope_summary": ["src/calc.py"], "risks": [],
                       "steps": [{"step_id": "fix", "description": "Add", "order": 1,
                                  "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}]},
            "usage_cost": {"provider": "openai", "total_cost_usd": "0.125", "usage": {"input_tokens": 12}},
        })

        with mock.patch.object(staged_api, "run_bounded") as transport:
            held = reconcile_staged_workflow(self.store, **self._run_args(), original_status_probe=probe)
            transport.assert_not_called()

        probe.assert_called_once()
        self.assertEqual(
            (held["status"], held["reason"], held["reconciled"], held["new_model_calls"]),
            ("held", "provider_contract_ledger_conflict", False, 0),
        )
        self.assertEqual(self.store.setting(checkpoint), saved_journal)
        self.assertEqual(self.store.setting(ledger_key(self.run)), saved_ledger)
