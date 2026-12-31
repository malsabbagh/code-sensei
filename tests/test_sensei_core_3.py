"""Offline conformance at the owned HTTP process and sharing sinks."""

import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager, nullcontext, redirect_stderr, redirect_stdout
from contextvars import copy_context
from email.message import Message
import io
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

from code_sensei import autofix, local_provider_runtime, staged_api, staged_cli, staged_evidence, staged_runner
from code_sensei.autofix_contract import load_request
from code_sensei.errors import CodeSenseiError
from code_sensei.outbound_privacy import (
    bind_privacy_task, outbound_privacy, privacy_enabled, project_packet, staged_run_requires_privacy, verify_packet,
)
from code_sensei.process import ProcessBoundaryError
from code_sensei.persona_workflow import ADVISORY_KIND, DEFAULT_RECIPE_ID, OVERLAY_SCHEMA
from code_sensei.provider_contracts import DispatchLimits, inspect_provider_usage, ledger_key, provider_session
from code_sensei.session_sharing import SessionOwnershipRegistry, SharingLedger, SharingPolicy, export_selected
from code_sensei.staged_runner import _live_cache_key, reconcile_staged_workflow, run_staged_workflow
from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA_V2
from code_sensei.store import Store
from code_sensei.validation import digest as document_digest
from test_session_sharing import _grant, _NOW
from test_staged_runner import _init_repo, _task

EMAIL = "canary.person@example.test"
PHONE = "+1 202-555-0109"
IDENTIFIER = "synthetic-customer-417"
CREDENTIAL = "fixture-only-credential-0123"
PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\nfixture-canary-only\n-----END PRIVATE KEY-----"
SPLIT = {"email_local": "synthetic-split", "email_domain": "example.test"}
CANARIES = (EMAIL, PHONE, IDENTIFIER, CREDENTIAL, PRIVATE_KEY, SPLIT["email_local"])
SCHEMA = {"type": "object", "properties": {"summary": {"type": "string"}}}
MODELS = {"openai": "fixture-model", "openrouter": "deepseek/fixture", "gemini": "fixture-model",
          "cloud-ollama": "fixture-model"}
HTTP_CREDENTIALS = {
    "OPENAI_API_KEY": "fixture-only-openai-auth",
    "OPENROUTER_API_KEY": "fixture-only-openrouter-auth",
    "GEMINI_API_KEY": "fixture-only-gemini-auth",
    "OLLAMA_API_KEY": "fixture-only-ollama-auth",
}


class _Screen:
    """Synthetic recognizers and task-local labels independent of product patterns."""

    def __init__(self):
        self.namespace = uuid.uuid4().hex
        self.aliases = {}
        self.output = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.aliases.clear()

    def _alias(self, value):
        return self.aliases.setdefault(value, f"[fixture-{self.namespace}-{len(self.aliases)}]")

    def _project(self, value):
        if isinstance(value, str):
            for canary in CANARIES:
                if canary in value:
                    value = value.replace(canary, self._alias(canary))
            return value
        if isinstance(value, list):
            return [self._project(child) for child in value]
        if isinstance(value, dict):
            children = {key: self._project(child) for key, child in value.items()}
            if all(value.get(key) == child for key, child in SPLIT.items()):
                children.update(email_local=self._alias(EMAIL), email_domain="[masked]")
            return children
        return value

    def sanitize(self, packet, *, native_action):
        assert native_action == "continue"
        self.output = self._project(packet)
        return self.output

    @staticmethod
    def clean(packet, *, policy, native_action):
        assert native_action == "continue"
        encoded = json.dumps(packet, ensure_ascii=False)
        if any(canary in encoded for canary in (*CANARIES, "fixture-canary-only")):
            raise ValueError("synthetic sensitive input detected")


def _reply(provider, model, output):
    encoded = json.dumps(output)
    message = {"role": "assistant", "content": encoded}
    if provider == "openai":
        return {
            "object": "response", "status": "completed", "model": model,
            "output": [{"type": "message", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": encoded}]}],
        }
    if provider == "gemini":
        return {"modelVersion": model, "candidates": [{"finishReason": "STOP", "content": {
            "role": "model", "parts": [{"text": encoded}],
        }}]}
    if provider == "openrouter":
        return {"model": model, "provider": "DeepSeek", "choices": [{"finish_reason": "stop", "message": message}]}
    return {"model": model, "done": True, "done_reason": "stop", "message": message}


class _HTTP:
    """Drive the real HTTP worker without opening a socket or starting a child."""

    def __init__(self, output=lambda _body: {"summary": "clean"}):
        self.output = output
        self.launches = []
        self.connections = []
        self.requests = []

    def run(self, argv, *, stdin, on_spawn, _capture_private_output, **_kwargs):
        self.launches.append((argv, stdin))
        on_spawn(None)
        packet = json.loads(stdin)
        incoming, outgoing = io.BytesIO(stdin), io.BytesIO()
        connection = mock.Mock()
        response = mock.MagicMock(status=200, chunked=False)
        response.__enter__.return_value = response
        connection.getresponse.return_value = response

        def post(method, target, data, headers):
            body = json.loads(data)
            self.requests.append((method, target, data, headers))
            answer = json.dumps(_reply(packet["provider"], packet["model"], self.output(body))).encode()
            response.length = len(answer)
            response.headers = Message()
            response.headers["Content-Length"] = str(len(answer))
            response.read.return_value = answer

        connection.request.side_effect = post
        with mock.patch.object(staged_api.http.client, "HTTPSConnection", return_value=connection) as connect, \
                mock.patch.object(staged_api.sys, "stdin", SimpleNamespace(buffer=incoming)), \
                mock.patch.object(staged_api.sys, "stdout", SimpleNamespace(buffer=outgoing)):
            exit_code = staged_api._http_worker()
        self.connections.extend(connect.call_args_list)
        stdout = outgoing.getvalue()
        _capture_private_output(stdout, b"")
        return SimpleNamespace(exit_code=exit_code, stdout=stdout, stderr=b"", timed_out=False, cancelled=False,
                               output_limited=False, termination_confirmed=True, group_termination_confirmed=True)


class FinalPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ, HTTP_CREDENTIALS))
        # Only _HTTP.run may replace the guard with its in-memory connection.
        for target in ("http.client.HTTPSConnection", "socket.create_connection"):
            guard = self.enterContext(mock.patch(
                target, side_effect=AssertionError("unexpected transport outside the HTTP fixture"),
            ))
            self.addCleanup(guard.assert_not_called)

    def dispatch(self, provider="openai", *, prompt="fixture prompt", **kwargs):
        return staged_api.dispatch_stage_api(
            provider, MODELS[provider], prompt, kwargs.pop("schema", SCHEMA), timeout_seconds=5,
            max_input_bytes=kwargs.pop("max_input_bytes", 8192),
            upstream="deepseek" if provider == "openrouter" else None, **kwargs,
        )

    def test_final_http_and_process_bytes_are_projected_with_task_local_labels(self):
        peer = _HTTP()
        expected_routes = {
            "openai": ("api.openai.com", "/v1/responses", "OPENAI_API_KEY"),
            "openrouter": ("openrouter.ai", "/api/v1/chat/completions", "OPENROUTER_API_KEY"),
            "gemini": (
                "generativelanguage.googleapis.com", "/v1beta/models/fixture-model:generateContent", "GEMINI_API_KEY",
            ),
            "cloud-ollama": ("ollama.com", "/api/chat", "OLLAMA_API_KEY"),
        }
        payload = {"summary": EMAIL, "code": "def add(x, y): return x + y",
                   "notes": [PHONE, IDENTIFIER, CREDENTIAL, PRIVATE_KEY, SPLIT]}
        original = copy.deepcopy(payload)
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(staged_api, "run_bounded", side_effect=peer.run), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            for _ in range(2):
                screen = _Screen()
                with outbound_privacy(screen, require_clean=screen.clean) as counters:
                    for provider in MODELS:
                        self.dispatch(provider, privacy_input=payload, render_input=json.dumps)
                self.assertEqual((counters.projected, counters.changed, counters.verified), (8, 4, 12))
        self.assertEqual(payload, original)
        self.assertEqual(len(peer.requests), 8)
        self.assertEqual(len(peer.launches), 8)
        for provider, connection, request, launch in zip(
            tuple(MODELS) * 2, peer.connections, peer.requests, peer.launches, strict=True,
        ):
            host, expected_target, credential_name = expected_routes[provider]
            method, target, data, headers = request
            argv, process_input = launch
            credential = HTTP_CREDENTIALS[credential_name]
            expected_auth = {"x-goog-api-key": credential} if provider == "gemini" else {
                "authorization": f"Bearer {credential}",
            }
            self.assertEqual(connection, mock.call(host, timeout=5))
            self.assertEqual((method, target), ("POST", expected_target))
            self.assertEqual(json.loads(process_input)["credential"], credential)
            auth = {key.lower(): value for key, value in headers.items()
                    if key.lower() in ("authorization", "x-goog-api-key")}
            self.assertEqual(auth, expected_auth)
            other_headers = json.dumps({key: value for key, value in headers.items() if key.lower() not in auth})
            for secret in HTTP_CREDENTIALS.values():
                self.assertNotIn(secret, " ".join(argv) + target)
                self.assertNotIn(secret.encode(), data)
                self.assertNotIn(secret, other_headers)
                if secret != credential:
                    self.assertNotIn(secret.encode(), process_input)
            for canary in CANARIES:
                self.assertNotIn(canary.encode(), data)
                self.assertNotIn(canary.encode(), process_input)
            self.assertNotIn(b"fixture-canary-only", data)
            self.assertIn(b"def add(x, y): return x + y", data)
        self.assertIn(b"[masked]", peer.requests[0][2])
        first = json.loads(json.loads(peer.requests[0][2])["input"])["summary"]
        fourth = json.loads(json.loads(peer.requests[4][2])["input"])["summary"]
        self.assertNotEqual(first, fourth)
        for _, _, data, _ in peer.requests[0:4]:
            self.assertIn(first.encode(), data)
            self.assertNotIn(fourth.encode(), data)
        self.assertEqual(stdout.getvalue() + stderr.getvalue(), "")

    def test_staged_privacy_projects_a_value_split_across_source_pages(self):
        stage = "ImplementationPlanner"
        source = "x" * (64 - len(IDENTIFIER) // 2) + IDENTIFIER + "\n"
        other = "keep unchanged α\n"
        source_hash = staged_runner._sha256_text(source)
        other_hash = staged_runner._sha256_text(other)
        with mock.patch.object(staged_evidence, "DEFAULT_SOURCE_BYTES", 64):
            for compact in (False, True):
                with self.subTest(compact=compact):
                    pages, coverage = staged_evidence.project_source_batches([
                        {"path": "src/main.py", "content": source, "sha256": source_hash},
                        {"path": "src/other.py", "content": other, "sha256": other_hash},
                    ], compact_coverage=compact)
                    self.assertEqual(coverage["entries"][0]["stop"], 2)
                    self.assertTrue(all(IDENTIFIER not in row["content"] for row in pages))
                    envelope = {"stage": stage, "payload": {
                        "source_snippets": pages, "source_coverage": coverage,
                    }}
                    envelope["request_digest"] = staged_runner.stage_projection_digest(envelope)
                    original = copy.deepcopy(envelope)
                    peer, screen = _HTTP(), _Screen()

                    def dispatch(candidate=envelope, **options):
                        return staged_runner._dispatch_api(
                            provider="openai", stage=stage, model=MODELS["openai"], envelope=candidate,
                            timeout_seconds=5, output_schema=SCHEMA, **options,
                        )

                    with (outbound_privacy(screen, require_clean=screen.clean),
                          mock.patch.object(staged_api, "run_bounded", side_effect=peer.run)):
                        malformed = copy.deepcopy(envelope)
                        malformed_coverage = malformed["payload"]["source_coverage"]
                        malformed_coverage["entries"][0]["stop"] = 1
                        malformed_coverage["digest"] = document_digest(malformed_coverage)
                        del malformed["request_digest"]
                        malformed["request_digest"] = staged_runner.stage_projection_digest(malformed)
                        with self.assertRaises(CodeSenseiError) as missing_page:
                            dispatch(malformed)
                        self.assertEqual((missing_page.exception.code, missing_page.exception.effect_outcome),
                                         ("context_projection_mismatch", "not_sent"))
                        with self.assertRaises(CodeSenseiError) as refused:
                            dispatch(allow_privacy_projection=False)
                        self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                                         ("outbound_privacy_rejected", "not_sent"))
                        self.assertEqual(peer.launches, [])
                        dispatch()
                        alias = screen.aliases[IDENTIFIER]

                    self.assertEqual(envelope, original)
                    (_, _, wire, _), = peer.requests
                    outbound = json.loads(json.loads(wire)["input"].split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
                    digest = outbound.pop("request_digest")
                    self.assertEqual(digest, staged_runner.stage_projection_digest(outbound))
                    self.assertNotEqual(digest, original["request_digest"])
                    projected = outbound["payload"]
                    entries = projected["source_coverage"]["entries"]
                    self.assertEqual([entry["source_sha256"] for entry in entries], [source_hash, other_hash])
                    expected_sources = [source.replace(IDENTIFIER, alias), other]
                    for entry, expected in zip(entries, expected_sources, strict=True):
                        rows = projected["source_snippets"][entry["start"]:entry["stop"]]
                        self.assertEqual("".join(row["content"] for row in rows), expected)
                        self.assertEqual(entry["bytes"], len(expected.encode()))
                        self.assertEqual(entry.get("projected_sha256", entry["source_sha256"]),
                                         staged_runner._sha256_text(expected))
                        for row in rows:
                            self.assertEqual(row["sha256"], staged_runner._sha256_text(row["content"]))

    def test_copied_context_refuses_during_and_after_privacy_teardown(self):
        screen = _Screen()
        verifier = mock.Mock(wraps=screen.clean)
        authorize = mock.Mock(return_value=True)
        channel = {"channel": "model-request", "destination": "https://fixture.example.test"}
        packet = {"prompt": EMAIL}

        def assert_closed(phase):
            self.assertTrue(child.run(privacy_enabled))
            for operation, invoke, outcome in (
                ("project", lambda: project_packet(packet, allow_changes=True, **channel), "not_sent"),
                ("verify", lambda: verify_packet(projected, outcome="unknown", **channel), "unknown"),
                ("confirm", lambda: seal.confirm(projected), "not_sent"),
                ("bind", lambda: bind_privacy_task("session-handoff", "fixture"), "not_sent"),
            ):
                with self.subTest(phase=phase, operation=operation):
                    with self.assertRaises(CodeSenseiError) as refused:
                        child.run(invoke)
                    self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                                     ("outbound_privacy_unavailable", outcome))

        @contextmanager
        def session():
            with screen:
                yield screen
                assert_closed("session teardown")

        with mock.patch.object(screen, "sanitize", wraps=screen.sanitize) as sanitize:
            with outbound_privacy(session(), require_clean=verifier, authorize=authorize) as counters:
                child = copy_context()
                projected = child.run(project_packet, packet, allow_changes=True, **channel)
                self.assertNotEqual(projected, packet)
                seal = child.run(verify_packet, projected, **channel)
                self.assertIsNotNone(seal)
                child.run(seal.confirm, projected)
                sanitize.reset_mock()
                verifier.reset_mock()
                authorize.reset_mock()
            self.assertFalse(privacy_enabled())
            self.assertEqual(screen.aliases, {})
            assert_closed("after scope exit")
            sanitize.assert_not_called()
            verifier.assert_not_called()
            authorize.assert_not_called()
        self.assertEqual((counters.projected, counters.changed, counters.verified), (1, 1, 1))
        with mock.patch.object(staged_api, "run_bounded") as launch, self.assertRaises(CodeSenseiError) as refused:
            child.run(self.dispatch)
        self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                         ("outbound_privacy_unavailable", "not_sent"))
        launch.assert_not_called()

    def test_seal_refuses_if_authorization_closes_the_privacy_scope(self):
        packet = {"prompt": "fixture"}
        authorize = mock.Mock(return_value=True)
        with ExitStack() as scope:
            scope.enter_context(outbound_privacy(_Screen(), require_clean=_Screen.clean, authorize=authorize))
            seal = verify_packet(packet, channel="model-request", destination="https://fixture.example.test")
            self.assertIsNotNone(seal)

            def close_and_allow(_channel, _destination):
                scope.close()
                return True

            authorize.side_effect = close_and_allow
            with self.assertRaises(CodeSenseiError) as refused:
                seal.confirm(packet)
        self.assertEqual((refused.exception.code, refused.exception.effect_outcome),
                         ("outbound_privacy_unavailable", "not_sent"))
        self.assertFalse(privacy_enabled())

    def test_filter_errors_capacity_strict_native_and_mutation_never_launch(self):
        def broken(_packet, *, native_action):
            raise ValueError(EMAIL)

        def oversized(_packet, *, native_action):
            return {"prompt": "x" * 32768}

        def mutate(packet, *, policy, native_action):
            if "body" in packet:
                packet["body"]["input"] = EMAIL

        for name, sanitize, require_clean, kwargs, expected in (
            ("recognizer", broken, _Screen.clean, {}, "outbound_privacy_unavailable"),
            ("size", oversized, _Screen.clean, {}, "stage_input_capacity"),
            ("strict", _Screen().sanitize, _Screen.clean, {"allow_privacy_projection": False},
             "outbound_privacy_rejected"),
            ("final mutation", _Screen().sanitize, mutate, {}, "outbound_privacy_changed"),
            ("invalid output", lambda *_a, **_kw: {"prompt": [EMAIL]}, _Screen.clean, {},
             "outbound_privacy_rejected"),
        ):
            with self.subTest(name=name), mock.patch.object(staged_api, "run_bounded") as owner, \
                    outbound_privacy(nullcontext(SimpleNamespace(sanitize=sanitize)), require_clean=require_clean):
                with self.assertRaises(CodeSenseiError) as caught:
                    self.dispatch(prompt=EMAIL, **kwargs)
                self.assertEqual(caught.exception.code, expected)
                self.assertEqual(caught.exception.effect_outcome, "not_sent")
                self.assertNotIn(EMAIL, str(caught.exception))
                self.assertIsNone(caught.exception.__cause__)
                owner.assert_not_called()

    def test_recheck_grant_at_process_gate_holds_before_http(self):
        screen, peer = _Screen(), _HTTP()
        allowed = True

        def run(*args, **kwargs):
            nonlocal allowed
            allowed = False
            return peer.run(*args, **kwargs)

        with mock.patch.object(staged_api, "run_bounded", side_effect=run), \
                outbound_privacy(screen, require_clean=screen.clean, authorize=lambda _c, _d: allowed):
            with self.assertRaises(CodeSenseiError) as caught:
                self.dispatch()
        self.assertEqual(caught.exception.code, "outbound_privacy_grant_changed")
        self.assertEqual(caught.exception.effect_outcome, "not_sent")
        self.assertEqual(len(peer.launches), 1)
        self.assertEqual(peer.requests, [])

    def test_integrated_privacy_revocation_waiting_for_claim_keeps_gate_closed(self):
        store, args = self.interrupted_workflow()
        args["config"]["default_route"]["max_output_tokens"] = 128
        args["max_repairs"] = 0
        adapter = SimpleNamespace(resolve=lambda request: request, require_clean=_Screen.clean)
        limits = DispatchLimits(max_calls=3, max_input_bytes=65536, max_response_bytes=65536, timeout_seconds=180)
        marker = store.root.parent / "worker-released"
        lock_held, claim_started, revoked = Event(), Event(), Event()
        run_bounded = staged_api.run_bounded

        def compete_for_lock():
            with closing(sqlite3.connect(store.db_path)) as blocker:
                blocker.execute("BEGIN IMMEDIATE")
                lock_held.set()
                try:
                    self.assertTrue(claim_started.wait(timeout=4))
                    revoked.set()
                finally:
                    blocker.rollback()

        def observe_claim(sql):
            if sql == "BEGIN IMMEDIATE":
                claim_started.set()

        def run(_argv, **kwargs):
            with ThreadPoolExecutor(max_workers=1) as pool:
                blocker = pool.submit(compete_for_lock)
                self.assertTrue(lock_held.wait(timeout=4))
                store.db.set_trace_callback(observe_claim)
                try:
                    return run_bounded([
                        sys.executable, "-I", "-B", "-c",
                        "from pathlib import Path; import sys; Path(sys.argv[1]).touch()", str(marker),
                    ], **kwargs)
                finally:
                    store.db.set_trace_callback(None)
                    blocker.result(timeout=5)

        with (
            provider_session(store, run_id=args["run_id"], adapter=adapter, limits=limits),
            outbound_privacy(_Screen(), require_clean=_Screen.clean, authorize=lambda _c, _d: not revoked.is_set()),
            mock.patch.object(staged_api, "run_bounded", side_effect=run) as owner,
            self.assertRaises(CodeSenseiError) as caught,
        ):
            run_staged_workflow(store, **args)

        owner.assert_called_once()
        self.assertTrue(revoked.is_set())
        self.assertFalse(marker.exists())
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("outbound_privacy_grant_changed", "not_sent"))
        usage = inspect_provider_usage(store, args["run_id"])
        self.assertEqual((usage["not_sent"], usage["held"], usage["acknowledged"]), (1, 0, 0))
        self.assert_stage_dispatch(store, args, "plan", ("not_sent", "not_started", "not_sent", "hold", False))

    def test_response_refusal_is_post_send_and_does_not_retry(self):
        screen, peer = _Screen(), _HTTP(lambda _body: {"summary": EMAIL})
        with mock.patch.object(staged_api, "run_bounded", side_effect=peer.run), \
                outbound_privacy(screen, require_clean=screen.clean):
            with self.assertRaises(CodeSenseiError) as caught:
                self.dispatch()
        self.assertEqual(caught.exception.code, "outbound_privacy_rejected")
        self.assertEqual(caught.exception.effect_outcome, "unknown")
        self.assertNotIn(EMAIL, str(caught.exception))
        self.assertEqual(len(peer.requests), 1)

    def test_full_staged_run_covers_planner_coder_review_and_repair(self):
        seen = []

        def answer(body):
            packet = json.loads(body["input"].split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
            stage = packet["stage"]
            seen.append(stage)
            if stage == "ImplementationPlanner":
                return {"summary": "Fix addition", "scope_summary": ["src/calc.py"], "risks": [],
                        "steps": [{"step_id": "fix-add", "description": "Add the operands", "order": 1,
                                   "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}]}
            if stage == "Coder":
                first = seen.count("Coder") == 1
                diagnostic = packet["payload"]["targeted_diagnostic"]
                if first:
                    self.assertIsNone(diagnostic)
                else:
                    self.assertEqual(diagnostic["diagnostic_id"], "check-fail:0")
                    failure, = diagnostic["failures"]
                    self.assertEqual((failure["check_id"], failure["outcome_ids"]), ("unit-calc", ["ac-add-sum"]))
                    self.assertIn("test_add", json.dumps(failure["diagnostic"]))
                operator = "-" if first else "+"
                source = f"def add(a: int, b: int) -> int:\n    return a {operator} b + 0\n"
                return {"summary": "Fix addition", "changes": [{"path": "src/calc.py", "content": source}],
                        "claimed_steps": ["fix-add"], "claimed_outcomes": ["ac-add-sum"],
                        "claimed_effects": ["modify"], "claimed_checks": [], "unresolved_work": []}
            return {"summary": "No blocking findings", "clean": True, "findings": []}

        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs-final-privacy-")))
        repo, base = _init_repo(root, with_secret=True)
        original = (repo / "src/calc.py").read_bytes()
        store = self.enterContext(Store(root / "state"))
        task = _task()
        task["goal"] += f" Reference {IDENTIFIER}."
        route = {"provider": "openai", "model": MODELS["openai"], "profile_id": staged_api.API_ROUTES["openai"].profile,
                 "qualified": True, "route_mode": "live_provider", "capabilities": ["plan", "edit", "review"]}
        config = {"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route}
        run_id = str(uuid.uuid4())
        peer, screen = _HTTP(answer), _Screen()
        with mock.patch.object(staged_api, "run_bounded", side_effect=peer.run), \
                outbound_privacy(screen, require_clean=screen.clean):
            result = run_staged_workflow(store, repository=repo, base_commit=base, config=config,
                                         task=task, run_id=run_id, operation_key="protected-run")
        self.assertEqual(seen, ["ImplementationPlanner", "Coder", "SelfReviewer", "Coder", "SelfReviewer"])
        self.assertTrue(result["verified_pass"])
        self.assertFalse(result["handoff"]["delivery_authorized"])
        self.assertIsNone(store.setting(_live_cache_key(run_id)))
        with (mock.patch.object(staged_api, "run_bounded") as owner,
              outbound_privacy(_Screen(), require_clean=_Screen.clean)):
            replay = run_staged_workflow(store, repository=repo, base_commit=base, config=config,
                                         task=task, run_id=run_id, operation_key="protected-run")
            owner.assert_not_called()
        self.assertTrue(replay["replayed"])
        self.assertEqual((repo / "src/calc.py").read_bytes(), original)
        for _, _, body, _ in peer.requests:
            self.assertNotIn(IDENTIFIER.encode(), body)
            self.assertNotIn(b"owner@example.org", body)

    def test_final_report_rechecks_grant_after_replay_write(self):
        store, args = self.interrupted_workflow()
        args["config"]["default_route"]["max_output_tokens"] = 512
        args["max_repairs"] = 0
        run_id = args["run_id"]
        adapter = SimpleNamespace(resolve=lambda request: request, require_clean=_Screen.clean)
        limits = DispatchLimits(max_calls=3, max_input_bytes=65536, max_response_bytes=65536, timeout_seconds=180)
        outputs = {
            "ImplementationPlanner": {
                "summary": "Fix addition", "scope_summary": ["src/calc.py"], "risks": [],
                "steps": [{"step_id": "fix-add", "description": "Add the operands", "order": 1,
                           "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}],
            },
            "Coder": {
                "summary": "Fix addition", "changes": [
                    {"path": "src/calc.py", "content": "def add(a: int, b: int) -> int:\n    return a + b\n"},
                ],
                "claimed_steps": ["fix-add"], "claimed_outcomes": ["ac-add-sum"],
                "claimed_effects": ["modify"], "claimed_checks": [], "unresolved_work": [],
            },
            "SelfReviewer": {"summary": "No blocking findings", "clean": True, "findings": []},
        }
        def answer(body):
            packet = json.loads(body["input"].split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
            return outputs[packet["stage"]]

        peer = _HTTP(answer)
        revoked = Event()
        record = staged_runner._ckpt_record

        def revoke_at_handoff(store, journal, key, **entry):
            record(store, journal, key, **entry)
            if key == "handoff" and store.setting(staged_runner._live_run_key(run_id)) is not None:
                revoked.set()

        with (
            provider_session(store, run_id=run_id, adapter=adapter, limits=limits),
            outbound_privacy(_Screen(), require_clean=_Screen.clean, authorize=lambda _c, _d: not revoked.is_set()),
            mock.patch.object(staged_runner, "_ckpt_record", side_effect=revoke_at_handoff),
            mock.patch.object(staged_api, "run_bounded", side_effect=peer.run),
            self.assertRaises(CodeSenseiError) as caught,
        ):
            run_staged_workflow(store, **args)

        self.assertTrue(revoked.is_set())
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("outbound_privacy_grant_changed", "known"))
        self.assertEqual(len(peer.requests), 3)
        usage = inspect_provider_usage(store, run_id)
        self.assertEqual((usage["acknowledged"], usage["held"], usage["not_sent"]), (3, 0, 0))
        frozen_index = store.setting(staged_runner._live_run_key(run_id))
        routes = (
            ("replay", lambda: staged_runner.replay_staged_workflow(store, run_id=run_id)),
            ("run", lambda: run_staged_workflow(store, **args)),
            ("reconcile", lambda: reconcile_staged_workflow(store, **args)),
        )
        with mock.patch.object(staged_api, "run_bounded") as owner:
            for name, replay in routes:
                with self.subTest(route=name):
                    with self.assertRaises(CodeSenseiError) as caught:
                        replay()
                    self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                     ("outbound_privacy_recovery_required", "known"))
                    with (outbound_privacy(_Screen(), require_clean=_Screen.clean,
                                           authorize=lambda channel, dest: not revoked.is_set()),
                          self.assertRaises(CodeSenseiError) as caught):
                        replay()
                    self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                     ("outbound_privacy_grant_changed", "known"))

                    grant = mock.Mock(side_effect=[True, True, False])
                    verify = mock.Mock(side_effect=_Screen.clean)
                    with (outbound_privacy(_Screen(), require_clean=verify, authorize=grant),
                          self.assertRaises(CodeSenseiError) as caught):
                        replay()
                    self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                     ("outbound_privacy_grant_changed", "known"))
                    self.assertEqual(grant.call_args_list, [mock.call("report", "local-review")] * 3)
                    verify.assert_called_once()

                    verified = mock.Mock(side_effect=_Screen.clean)
                    with outbound_privacy(_Screen(), require_clean=verified):
                        result = replay()
                    self.assertTrue(result["verified_pass"])
                    self.assertTrue(result["replayed"])
                    self.assertEqual(result["new_model_calls"], 0)
                    self.assertEqual(verified.call_args.args[0], result)
                    self.assertEqual(store.setting(staged_runner._live_run_key(run_id)), frozen_index)
                    self.assertEqual(inspect_provider_usage(store, run_id), usage)
            owner.assert_not_called()

    def test_opaque_subprocess_routes_hold_before_side_effects(self):
        screen = _Screen()
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs-privacy-opaque-"))).resolve()
        store = self.enterContext(Store(root / "state"))
        request = load_request(Path(__file__).with_name("fixtures") / "autofix" / "request.json")
        with (
            outbound_privacy(screen, require_clean=screen.clean),
            mock.patch.object(staged_cli, "run_bounded") as standalone_cli,
            mock.patch.object(staged_runner, "run_bounded") as staged_owner,
            mock.patch.object(local_provider_runtime, "_process") as configured_owner,
            mock.patch.object(local_provider_runtime, "run_once") as autofix_owner,
        ):
            for unavailable in (
                lambda: staged_cli.dispatch_stage_cli("gemini-cli", "fixture", "", SCHEMA, timeout_seconds=5,
                                                       max_input_bytes=4096, effort=None),
                lambda: staged_cli.dispatch_stage_cli("muse", "fixture", "", SCHEMA, timeout_seconds=5,
                                                       max_input_bytes=4096, effort=None),
                lambda: staged_runner._dispatch_codex(stage="Coder", model="fixture", envelope={}, timeout_seconds=5),
                lambda: staged_runner._dispatch_claude_code(stage="Coder", model="fixture", envelope={}, timeout_seconds=5),
                lambda: local_provider_runtime.run(None, "codex", request={}),
                lambda: autofix.propose(store, request, repository=root / "repository"),
            ):
                with self.assertRaises(CodeSenseiError) as caught:
                    unavailable()
                self.assertEqual(caught.exception.code, "outbound_privacy_unsupported")
            standalone_cli.assert_not_called()
            staged_owner.assert_not_called()
            configured_owner.assert_not_called()
            autofix_owner.assert_not_called()

    def test_downgrade_of_interrupted_stage_is_refused(self):
        store, args = self.interrupted_workflow()
        screen = _Screen()
        screen.sanitize = mock.Mock(side_effect=ValueError(EMAIL))
        with mock.patch.object(staged_api, "run_bounded") as owner:
            with outbound_privacy(screen, require_clean=screen.clean), self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(store, **args)
            self.assertEqual(caught.exception.code, "outbound_privacy_unavailable")
            self.assertEqual(caught.exception.effect_outcome, "not_sent")
            with self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(store, **args)
            self.assertEqual(caught.exception.code, "outbound_privacy_recovery_required")
            held = reconcile_staged_workflow(store, **args)
            self.assertEqual((held["status"], held["reason"], held["new_model_calls"]),
                             ("held", "outbound_privacy_recovery_required", 0))
            with outbound_privacy(_Screen(), require_clean=_Screen.clean), self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(store, **args)
            self.assertEqual(caught.exception.code, "outbound_privacy_recovery_required")
            owner.assert_not_called()
        self.assert_stage_dispatch(store, args, "plan", ("not_sent", "not_started", "not_sent", "hold", False))

    def test_claim_refuses_concurrent_mode_changes_in_either_order(self):
        store, args = self.interrupted_workflow()
        args["config"]["default_route"]["max_output_tokens"] = 128
        args["max_repairs"] = 0
        adapter = SimpleNamespace(resolve=lambda request: request, require_clean=_Screen.clean)
        limits = DispatchLimits(max_calls=3, max_input_bytes=65536, max_response_bytes=65536, timeout_seconds=180)

        def mode(selected, state, run_id):
            if selected == "privacy":
                return outbound_privacy(_Screen(), require_clean=_Screen.clean)
            if selected == "provider":
                return provider_session(state, run_id=run_id, adapter=adapter, limits=limits)
            return nullcontext()

        def run_loser(selected, invocation, preflight_done, winner_committed):
            with Store(store.root) as contender, mode(selected, contender, invocation["run_id"]):
                put_blob = contender.put_blob

                def wait_before_claim(*args, **kwargs):
                    preflight_done.set()
                    self.assertTrue(winner_committed.wait(timeout=5))
                    return put_blob(*args, **kwargs)

                with mock.patch.object(contender, "put_blob", side_effect=wait_before_claim):
                    return staged_runner._run_staged_workflow(contender, **invocation)

        for protected, code in (("privacy", "outbound_privacy_recovery_required"),
                                ("provider", "provider_contract_reconcile_original")):
            for first_mode, second_mode in ((protected, "standalone"), ("standalone", protected)):
                with self.subTest(first=first_mode, second=second_mode):
                    run_id = str(uuid.uuid4())
                    invocation = dict(args, run_id=run_id, operation_key=f"claim-{run_id}")
                    preflight_done, winner_committed = Event(), Event()

                    # Test the database boundary independently of the public POSIX dispatch guard.
                    with (
                        mock.patch.object(staged_runner, "prepare_code_task",
                                          side_effect=CodeSenseiError("fixture_after_claim", "Stop after claim.")) as prepare,
                        mock.patch.object(staged_api, "run_bounded") as owner,
                        ThreadPoolExecutor(max_workers=1) as pool,
                    ):
                        loser = pool.submit(run_loser, second_mode, invocation, preflight_done, winner_committed)
                        try:
                            self.assertTrue(preflight_done.wait(timeout=5))
                            with mode(first_mode, store, run_id), self.assertRaises(CodeSenseiError) as winner_error:
                                staged_runner._run_staged_workflow(store, **invocation)
                            self.assertEqual(winner_error.exception.code, "fixture_after_claim")
                            before = store.setting(staged_runner._ckpt_key(run_id))
                        finally:
                            winner_committed.set()
                        with self.assertRaises(CodeSenseiError) as loser_error:
                            loser.result(timeout=5)
                        self.assertEqual(loser_error.exception.code, code)
                        prepare.assert_called_once()
                        owner.assert_not_called()
                    self.assertEqual(store.setting(staged_runner._ckpt_key(run_id)), before)
                    self.assertEqual(staged_run_requires_privacy(store, run_id), first_mode == "privacy")
                    self.assertEqual(store.setting(ledger_key(run_id)) is not None, first_mode == "provider")

    def test_claim_refuses_stale_same_mode_contender_after_one_planner_send(self):
        store, args = self.interrupted_workflow()
        run_id = args["run_id"]
        preflight_done, winner_settled = Event(), Event()
        peer = _HTTP(lambda _body: {
            "summary": "Fix addition", "scope_summary": ["src/calc.py"], "risks": [],
            "steps": [{"step_id": "fix-add", "description": "Add the operands", "order": 1,
                       "target_paths": ["src/calc.py"], "verification_checks": ["unit-calc"]}],
        })

        def stop_after_planner(event, _entry):
            if event == "after_result_before_receipt:ImplementationPlanner":
                raise RuntimeError("fixture planner response saved")

        def check_public_guard(event, entry):
            if event == "after_result_before_receipt:ImplementationPlanner":
                with Store(store.root) as other, self.assertRaises(CodeSenseiError) as conflict:
                    run_staged_workflow(other, **args)
                self.assertEqual(conflict.exception.code, "operation_in_progress")
            stop_after_planner(event, entry)

        def run_loser():
            with Store(store.root) as contender, outbound_privacy(_Screen(), require_clean=_Screen.clean):
                put_blob = contender.put_blob

                def wait_before_claim(*args, **kwargs):
                    preflight_done.set()
                    self.assertTrue(winner_settled.wait(timeout=5))
                    return put_blob(*args, **kwargs)

                # Isolate the SQLite claim by entering below the public POSIX guard.
                with mock.patch.object(contender, "put_blob", side_effect=wait_before_claim):
                    return staged_runner._run_staged_workflow(contender, **args, _checkpoint_hook=stop_after_planner)

        with mock.patch.object(staged_api, "run_bounded", side_effect=peer.run), ThreadPoolExecutor(max_workers=1) as pool:
            loser = pool.submit(run_loser)
            try:
                self.assertTrue(preflight_done.wait(timeout=5))
                with outbound_privacy(_Screen(), require_clean=_Screen.clean), self.assertRaisesRegex(
                    RuntimeError, "fixture planner response saved"
                ):
                    run_staged_workflow(store, **args, _checkpoint_hook=check_public_guard)
                before = store.setting(staged_runner._ckpt_key(run_id))
            finally:
                winner_settled.set()
            with self.assertRaises(CodeSenseiError) as caught:
                loser.result(timeout=5)
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome), ("stage_replay_conflict", "not_sent"))
        self.assertEqual(len(peer.requests), 1)
        self.assertEqual(store.setting(staged_runner._ckpt_key(run_id)), before)
        self.assert_stage_dispatch(store, args, "plan", ("receipt_staged", "completed", "confirmed", "reconcile", True))

    def interrupted_workflow(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs-privacy-interrupted-")))
        repo, base = _init_repo(root)
        store = self.enterContext(Store(root / "state"))
        route = {"provider": "openai", "model": MODELS["openai"], "profile_id": staged_api.API_ROUTES["openai"].profile,
                 "qualified": True, "route_mode": "live_provider", "capabilities": ["plan", "edit", "review"]}
        args = dict(repository=repo, base_commit=base, config={"schema": STAGE_CONFIG_SCHEMA_V2, "default_route": route},
                    task=_task(), run_id=str(uuid.uuid4()), operation_key="protected-interrupted")
        return store, args

    def assert_stage_dispatch(self, store, args, key, expected):
        stage = store.setting(staged_runner._ckpt_key(args["run_id"]))["stages"][key]
        self.assertEqual((stage["acknowledgment_state"], stage["execution_state"], stage["effect_certainty"],
                          stage["next_safe_action"], stage["dispatched"]), expected)

    def test_standalone_privacy_projected_overflow_records_native_no_send(self):
        store, args = self.interrupted_workflow()
        args["config"]["default_route"]["max_input_bytes"] = 32768
        screen = _Screen()
        project = screen.sanitize

        def expand(packet, *, native_action):
            projected = project(packet, native_action=native_action)
            projected["instruction"] += " synthetic padding" * 4096
            return projected

        screen.sanitize = expand
        with mock.patch.object(staged_api, "run_bounded") as owner, outbound_privacy(screen, require_clean=screen.clean):
            with self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(store, **args)
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                             ("stage_input_capacity", "not_sent"))
            self.assertFalse(staged_runner._proven_stage_not_sent(
                store, args["run_id"], f'{args["operation_key"]}:plan:0', caught.exception, native_dispatch=False,
            ))
            owner.assert_not_called()
        self.assert_stage_dispatch(store, args, "plan", ("not_sent", "not_started", "not_sent", "hold", False))

    def test_advisory_privacy_revocation_at_owned_process_gate_records_not_sent(self):
        store, args = self.interrupted_workflow()
        marker = store.root.parent / "advisory-worker-released"
        args["overlay"] = {
            "schema": OVERLAY_SCHEMA, "recipe": DEFAULT_RECIPE_ID,
            "add": [{"id": "privacy-advice", "kind": ADVISORY_KIND, "before": "ImplementationPlanner",
                     "reads": ["prepared.acceptance"], "deliver_to": "ImplementationPlanner.advice",
                     "optional": True, "route": dict(args["config"]["default_route"],
                                                    capabilities=["structured_output"])}],
        }
        allowed = True
        run_bounded = staged_api.run_bounded

        def revoke_before_gate(_argv, **kwargs):
            nonlocal allowed
            allowed = False
            # The synthetic target leaves a marker if the owner releases it.
            return run_bounded([
                sys.executable, "-I", "-B", "-c",
                "import sys\nfrom pathlib import Path\nPath(sys.argv[1]).touch()\nraise SystemExit(99)",
                str(marker),
            ], **kwargs)

        with mock.patch.object(staged_api, "run_bounded", side_effect=revoke_before_gate) as owner, \
                outbound_privacy(_Screen(), require_clean=_Screen.clean, authorize=lambda _c, _d: allowed):
            with self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(store, **args)
            self.assertEqual(caught.exception.code, "outbound_privacy_grant_changed")
            self.assertEqual(caught.exception.effect_outcome, "not_sent")
            owner.assert_called_once()
        self.assertFalse(marker.exists())
        key = staged_runner._advisory_stage_key("privacy-advice", 0)
        self.assert_stage_dispatch(store, args, key, ("not_sent", "not_started", "not_sent", "hold", False))

    def test_protected_reconciliation_settles_original_without_continuation(self):
        def lose_reply(*args, on_spawn, **kwargs):
            on_spawn(None)
            raise ProcessBoundaryError("synthetic acknowledgment lost", effect_outcome="uncertain")

        adapter = SimpleNamespace(resolve=lambda request: request, require_clean=_Screen.clean)
        limits = DispatchLimits(max_calls=3, max_input_bytes=65536, max_response_bytes=65536, timeout_seconds=180)
        for integrated, status in ((False, "completed"), (True, "completed"), (True, "not_sent")):
            with self.subTest(integrated=integrated, status=status):
                store, args = self.interrupted_workflow()
                run_id = args["run_id"]
                args["config"]["default_route"]["max_output_tokens"] = 512
                scope = provider_session(store, run_id=run_id, adapter=adapter, limits=limits) if integrated else nullcontext()
                with (scope, outbound_privacy(_Screen(), require_clean=_Screen.clean),
                      mock.patch.object(staged_api, "run_bounded", side_effect=lose_reply),
                      self.assertRaises(CodeSenseiError) as caught):
                    run_staged_workflow(store, **args)
                self.assertEqual(caught.exception.effect_outcome, "unknown")
                key = staged_runner._ckpt_key(run_id)
                original = store.setting(key)["stages"]["plan"]
                self.assertEqual(original["acknowledgment_state"], "dispatched_unacknowledged")
                if integrated:
                    self.assertEqual(inspect_provider_usage(store, run_id)["held"], 1)
                observation = {"status": status, "native_operation_id": original["native_operation_id"]}
                if status == "completed":
                    observation.update(
                        calls=1,
                        output={
                            "summary": f"Synthetic recovery with {IDENTIFIER}",
                            "scope_summary": ["src/calc.py"], "risks": [],
                            "steps": [{"step_id": "edit", "description": "Edit", "order": 1,
                                       "target_paths": ["src/calc.py"], "verification_checks": []}],
                        },
                        usage_cost={"provider": "openai", "total_cost_usd": "0.125",
                                    "thread_id": IDENTIFIER, "usage": {"input_tokens": 12, IDENTIFIER: 1}},
                    )
                with (mock.patch.object(staged_api, "run_bounded") as owner,
                      mock.patch.object(staged_runner, "_run_staged_workflow") as continuation,
                      mock.patch.object(store, "put_blob", wraps=store.put_blob) as store_blob):
                    wrong = mock.Mock(return_value={**observation, "native_operation_id": "another-operation"})
                    held = reconcile_staged_workflow(store, **args, original_status_probe=wrong)
                    self.assertEqual(held["reason"], "probe_output_invalid")
                    self.assert_stage_dispatch(store, args, "plan", ("unknown", "unknown", "unknown", "hold", True))
                    if integrated:
                        self.assertEqual(inspect_provider_usage(store, run_id)["held"], 1)

                    def observe(stage, entry):
                        self.assertEqual((stage, entry["native_operation_id"]), ("plan", original["native_operation_id"]))
                        return observation

                    probe = mock.Mock(side_effect=observe)
                    for _ in range(2):
                        held = reconcile_staged_workflow(store, **args, original_status_probe=probe)
                        self.assertEqual((held["status"], held["reason"], held["reconciled"], held["next_safe_action"]),
                                         ("held", "outbound_privacy_recovery_required", True, "hold"))
                        for counter in ("new_model_calls", "new_checks", "new_builds", "new_handoffs"):
                            self.assertEqual(held[counter], 0)
                    probe.assert_called_once()
                    owner.assert_not_called()
                    continuation.assert_not_called()
                    store_blob.assert_not_called()

                journal = store.setting(key)
                self.assertEqual(journal["counters"]["model_calls"], int(status == "completed"))
                settled = journal["stages"]["plan"]
                if status == "completed":
                    self.assert_stage_dispatch(store, args, "plan", ("acknowledged", "completed", "confirmed", "hold", True))
                    self.assertNotIn("wire_blob_sha", settled)
                    self.assertNotIn("completion_digest", settled)
                    self.assertNotIn(IDENTIFIER, json.dumps(settled))
                else:
                    self.assert_stage_dispatch(store, args, "plan", ("not_sent", "not_started", "not_sent", "hold", False))
                if integrated:
                    usage = inspect_provider_usage(store, run_id)
                    self.assertEqual(usage["held"], 0)
                    self.assertEqual((usage["acknowledged"], usage["not_sent"]),
                                     (1, 0) if status == "completed" else (0, 1))
                    if status == "completed":
                        self.assertEqual(usage["measured_usd"], "0.125")
                        self.assertEqual(usage["observed_units"], {"input": 12})
                self.assertIsNone(store.setting(staged_runner._live_run_key(run_id)))

    def test_post_send_privacy_refusal_keeps_dispatch_uncertain(self):
        store, args = self.interrupted_workflow()
        peer = _HTTP(lambda _body: {"summary": EMAIL})
        with mock.patch.object(staged_api, "run_bounded", side_effect=peer.run), \
                outbound_privacy(_Screen(), require_clean=_Screen.clean):
            with self.assertRaises(CodeSenseiError) as caught:
                run_staged_workflow(store, **args)
            self.assertEqual(caught.exception.code, "outbound_privacy_rejected")
            self.assertEqual(caught.exception.effect_outcome, "unknown")
            with self.assertRaises(CodeSenseiError) as retry:
                run_staged_workflow(store, **args)
            self.assertEqual(retry.exception.code, "outbound_privacy_recovery_required")
        self.assertEqual(len(peer.requests), 1)
        self.assert_stage_dispatch(store, args, "plan", ("dispatched_unacknowledged", "running", "unknown", "reconcile", True))


class FinalHandoffTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs-privacy-handoff-")))
        self.ledger = SharingLedger(ledger_path=self.root / "ledger.json")

    def export(self, grant, payloads, *, allow_changes=True):
        return export_selected(
            policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
            grant=grant, payloads=payloads, target_cli_name="claude-code", target_cli_version="2.0.0",
            requested_destination="dest-alpha", requested_owner="owner-alice", worker_id="worker-1",
            ownership=SessionOwnershipRegistry(), ledger=self.ledger, now_utc=_NOW, sanitize_and_continue=allow_changes,
        )

    def test_nested_splits_and_export_wire_are_screened(self):
        data = json.dumps({"notes": [IDENTIFIER, {"contact": SPLIT}], "code": "return x + y"}).encode()
        original = {"art-1": data}
        grant, screen = _grant(data), _Screen()
        with outbound_privacy(screen, require_clean=screen.clean):
            result = self.export(grant, original)
        self.assertEqual(original["art-1"], data)
        self.assertEqual(result["items"][0]["sha256"], grant.selected_content[0].sha256)
        self.assertFalse(result["tool_approval"])
        content = result["items"][0]["content"]
        self.assertIn("return x + y", content)
        self.assertNotIn(IDENTIFIER, content)
        self.assertNotIn(SPLIT["email_local"], content)
        self.assertNotIn(IDENTIFIER, (self.root / "ledger.json").read_text())

    def test_unavailable_attachment_and_native_strict_mode_refuse_without_export(self):
        screen = _Screen()
        with outbound_privacy(screen, require_clean=screen.clean):
            for grant, supplied, allow, expected in (
                (_grant(b"some text"), {}, True, "execution_sharing_unauthorized"),
                (_grant(b"\xff"), {"art-1": b"\xff"}, True, "outbound_privacy_unavailable"),
                (_grant(IDENTIFIER.encode()), {"art-1": IDENTIFIER.encode()}, False, "outbound_privacy_rejected"),
                (_grant(b"native", mode="native-continuation", kind="native_session"), {"art-1": b"native"},
                 True, "outbound_privacy_unsupported"),
            ):
                with self.subTest(code=expected), self.assertRaises(CodeSenseiError) as caught:
                    self.export(grant, supplied, allow_changes=allow)
                self.assertEqual(caught.exception.code, expected)
        self.assertEqual(self.ledger.entries(), ())

    def test_scope_cannot_be_reused_for_a_different_export_grant(self):
        data, screen = b"clean data", _Screen()
        with outbound_privacy(screen, require_clean=screen.clean):
            self.export(_grant(data), {"art-1": data})
            with self.assertRaises(CodeSenseiError) as caught:
                self.export(_grant(data, grant_id="share-other"), {"art-1": data})
        self.assertEqual(caught.exception.code, "outbound_privacy_task_changed")
        self.assertEqual(len(self.ledger.entries()), 1)

    def test_revocation_during_final_verification_prevents_export(self):
        data = b"clean text"
        grant, screen = _grant(data), _Screen()

        def verify(packet, *, policy, native_action):
            if packet.get("kind") == "authorized_session_export":
                self.ledger.revoke(grant, revoked_by="fixture", reason="grant changed", at="2026-12-21T07:50:00Z")

        with outbound_privacy(screen, require_clean=verify), self.assertRaises(CodeSenseiError) as caught:
            self.export(grant, {"art-1": data})
        self.assertEqual(caught.exception.code, "execution_sharing_unauthorized")
        self.assertEqual([entry.event for entry in self.ledger.entries()], ["revoked"])
