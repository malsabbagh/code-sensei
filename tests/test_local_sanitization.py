"""Tests for Issue #136 per-call local offline sanitize-and-continue."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from unittest.mock import patch

from code_sensei import local_provider_runtime as owner
from code_sensei.api import RunService
from code_sensei.autofix import propose as autofix_propose, sanitize_repair_context
from code_sensei.autofix_contract import operation_key as autofix_operation_key
from code_sensei.cli import main as cli_main
from code_sensei.errors import CodeSenseiError
from code_sensei.local_provider_tasks import prepare_task, render_prompt, verify_task
from code_sensei.local_provider_workspace import prepare_owned_workspace, verify_owned_workspace
from code_sensei.process import ProcessReceipt
from code_sensei.sanitization import (
    DEFAULT_BACKEND_NAME,
    REPORT_SCHEMA,
    SANITIZER_VERSION,
    SanitizationSession,
    adapt_local_sanitizer,
    sanitize_context_payload,
    sanitize_outbound_call,
    validate_sanitization_report,
)
from code_sensei.session_sharing import (
    SelectedContent,
    SessionOwnershipRegistry,
    SessionShareGrant,
    SharingLedger,
    SharingPolicy,
    SourceIdentity,
    export_selected,
    sanitize_handoff_context,
)
from code_sensei.validation import canonical_bytes
from test_local_provider_adapters import configuration, wire

# Synthetic-only test fixtures (never real credentials or personal data).
SYNTH_EMAIL = "alex.rivera@example.invalid"
SYNTH_PHONE = "555-867-5309"
SYNTH_E164 = "+15558675309"
SYNTH_SSN = "123-45-6789"
SYNTH_IPV4 = "192.0.2.42"
SYNTH_GH = "ghp_SyntheticTokenValueForTestingOnly123456"
SYNTH_SK = "sk-SyntheticKeyValueForTestingOnly12345678"
SYNTH_BEARER = "SyntheticBearerTokenValue1234567890"
SYNTH_CRED_URL = "https://svc_user:SyntPass99@db.example.invalid:5432/app"
SYNTH_PW = "SyntPW_Value_9988"
SYNTH_API_KEY = "SyntApiKey_Value_7766"
SYNTH_DENSE_BLOCK = (
    "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/==AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=="
    "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/==AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=="
)
SYNTH_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0SyntheticKeyMaterialOnlyLineOne1234567890\n"
    "MIIEowIBAAKCAQEA0SyntheticKeyMaterialOnlyLineTwo1234567890\n"
    "-----END RSA PRIVATE KEY-----"
)
SYNTH_PEM_UNCLOSED = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAACSyntheticTruncatedKeyBody"
)


class LocalSanitizationCoreTests(unittest.TestCase):
    def test_clean_input_is_byte_identical_and_reports_clean(self):
        sha1 = "a" * 40
        sha256 = "b" * 64
        text = f"def add(a: int, b: int) -> int:\n    # commit {sha1}\n    # digest {sha256}\n    return a + b\n"
        session = SanitizationSession(task_scope="clean-task")
        out = session.sanitize_text(text, path_label="source:math.py")
        self.assertEqual(out, text)
        report = session.report()
        validate_sanitization_report(report)
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["sanitizer_version"], SANITIZER_VERSION)
        self.assertEqual(report["mode"], "local-offline")
        self.assertEqual(report["backend"], DEFAULT_BACKEND_NAME)
        self.assertEqual(report["status"], "clean")
        self.assertTrue(report["continue_allowed"])
        self.assertFalse(report["review_hold_introduced"])
        self.assertEqual(report["redaction_count"], 0)
        self.assertEqual(report["whole_field_replacements"], 0)
        self.assertEqual(report["categories_detected"], [])
        self.assertEqual(report["covered_paths"], ["source:math.py"])
        self.assertTrue(report["limitations"])
        canonical_bytes(report)  # strict JSON, no floats

    def test_synthetic_secrets_and_pii_are_pseudonymized_consistently(self):
        session = SanitizationSession(task_scope="pii-secret-task")
        parts = {
            "persona": f"Contact {SYNTH_EMAIL} or {SYNTH_PHONE} ({SYNTH_E164}) from {SYNTH_IPV4}.",
            "guidance": f"Never embed {SYNTH_GH} or {SYNTH_SK} or {SYNTH_CRED_URL}.",
            "story_context": f"User SSN {SYNTH_SSN} matches {SYNTH_EMAIL}.",
            "source_excerpts": f"Authorization: Bearer {SYNTH_BEARER}\npassword={SYNTH_PW}\napi_key: \"{SYNTH_API_KEY}\"\n",
            "diff": f"- old = '{SYNTH_CRED_URL}'\n+ new = '{SYNTH_IPV4}'\n",
            "test_output": f"FAIL auth header Bearer {SYNTH_BEARER} for {SYNTH_EMAIL}\n",
            "retry_diagnostics": f"retry saw {SYNTH_GH} and {SYNTH_SK} again\n",
            "tool_results": f"host={SYNTH_IPV4} phone={SYNTH_PHONE}\n",
            "fetched_evidence": f"ref={SYNTH_SSN} pw={SYNTH_PW}\n",
        }
        sanitized, report = sanitize_outbound_call(parts, session=session, call_label="attempt-1")
        validate_sanitization_report(report)
        combined = json.dumps(sanitized)

        for secret in (
            SYNTH_EMAIL,
            SYNTH_PHONE,
            SYNTH_E164,
            SYNTH_SSN,
            SYNTH_IPV4,
            SYNTH_GH,
            SYNTH_SK,
            SYNTH_BEARER,
            SYNTH_CRED_URL,
            SYNTH_PW,
            SYNTH_API_KEY,
        ):
            self.assertNotIn(secret, combined)
            self.assertNotIn(secret, json.dumps(report))
            self.assertNotIn(secret, repr(session))
            self.assertNotIn(secret, str(session))

        # Repeated values map to identical opaque placeholders across calls/sections.
        email_ph = sanitized["persona"].split("Contact ")[1].split(" or ")[0]
        self.assertRegex(email_ph, r"^<<CS_EMAIL_\d+>>$")
        self.assertIn(email_ph, sanitized["story_context"])
        self.assertIn(email_ph, sanitized["test_output"])

        ip_ph = sanitized["persona"].split("from ")[1].rstrip(".")
        self.assertRegex(ip_ph, r"^<<CS_IPV4_\d+>>$")
        self.assertIn(ip_ph, sanitized["diff"])
        self.assertIn(ip_ph, sanitized["tool_results"])

        # Re-sanitizing an already-sanitized output is idempotent (no double-wrapping).
        resanitized, report_after = sanitize_outbound_call(sanitized, session=session, call_label="attempt-2")
        self.assertEqual(resanitized, sanitized)
        self.assertEqual(report_after["redaction_count"], report["redaction_count"])

        self.assertEqual(report["status"], "sanitized")
        self.assertTrue(report["continue_allowed"])
        self.assertFalse(report["review_hold_introduced"])
        for cat in ("EMAIL", "PHONE", "SSN", "IPV4", "CRED_URL", "AUTH", "SECRET"):
            self.assertIn(cat, report["categories_detected"])
        for key in parts:
            self.assertIn(f"attempt-1:{key}", report["covered_paths"])

    def test_whole_field_and_whole_section_replacements(self):
        session = SanitizationSession(task_scope="whole-field-task")
        payload = {
            "password": "opaque-password-value",
            "secret": "opaque-secret-value",
            "api_key": "opaque-apikey-value",
            "access_token": "opaque-access-value",
            "client_secret": "opaque-client-value",
            "token": "opaque-token-value",
            "authorization": "Bearer opaque-header-value",
            "cookie": "session=opaque-cookie-value",
            "private_key": SYNTH_PEM,
            "ssn": SYNTH_SSN,
            "credit_card": {"pan": "4111-1111-1111-1111", "cvv": "999"},
            "tax_id": "99-1234567",
            "truncated_key": SYNTH_PEM_UNCLOSED,
            "dense_blob": SYNTH_DENSE_BLOCK,
            "normal_field": "safe-value",
            "empty_password": "",
            "password_copy": None,
        }
        payload["password"] = "opaque-password-value"
        sanitized = session.sanitize_structure(payload, path_label="config")
        report = session.report()
        validate_sanitization_report(report)

        self.assertEqual(sanitized["normal_field"], "safe-value")
        self.assertEqual(sanitized["empty_password"], "")
        self.assertIsNone(sanitized["password_copy"])
        self.assertGreaterEqual(report["whole_field_replacements"], 13)
        self.assertIn("PRIVATE_KEY", report["categories_detected"])
        self.assertIn("SENSITIVE_FIELD", report["categories_detected"])

        serialized = json.dumps(sanitized)
        for leak in (
            "opaque-password-value",
            "opaque-secret-value",
            "opaque-apikey-value",
            "opaque-access-value",
            "opaque-client-value",
            "opaque-token-value",
            "opaque-header-value",
            "opaque-cookie-value",
            "MIIEowIBAAKCAQEA0SyntheticKeyMaterialOnlyLineOne1234567890",
            "b3BlbnNzaC1rZXktdjEAAAAACSyntheticTruncatedKeyBody",
            "4111-1111-1111-1111",
            "99-1234567",
            SYNTH_DENSE_BLOCK,
        ):
            self.assertNotIn(leak, serialized)
            self.assertNotIn(leak, repr(session))

    def test_fail_closed_when_backend_raises_or_returns_invalid_shape(self):
        class BrokenBackend:
            name = "broken-backend/1.0"

            def sanitize_text(self, text, *, field_name=None):
                raise RuntimeError(f"leaked raw {text}")

        class InvalidShapeBackend:
            name = "invalid-shape/1.0"

            def sanitize_text(self, text, *, field_name=None):
                return text  # not a (str, list) tuple

        for backend in (BrokenBackend(), InvalidShapeBackend()):
            session = SanitizationSession(task_scope="fail-closed", backend=backend)
            with self.assertRaises(CodeSenseiError) as ctx:
                session.sanitize_text(f"secret {SYNTH_GH}", path_label="prompt")
            self.assertEqual(ctx.exception.code, "sanitization_unavailable")
            self.assertEqual(ctx.exception.exit_code, 3)
            self.assertEqual(ctx.exception.effect_outcome, "not_sent")
            self.assertNotIn(SYNTH_GH, ctx.exception.message)

    def test_external_restriction_hook_stricter_action_wins(self):
        # 1. Block cannot be bypassed even when local backend finds nothing.
        def block_hook(*, text, path_label, field_name):
            if "RESTRICTED_MARKER" in text:
                return {"action": "block", "reason": "daybreak-policy"}
            return {"action": "allow"}

        session = SanitizationSession(task_scope="daybreak-block", restriction_hook=block_hook)
        with self.assertRaises(CodeSenseiError) as ctx:
            session.sanitize_text("clean RESTRICTED_MARKER text", path_label="source")
        self.assertEqual(ctx.exception.code, "sanitization_restricted")
        self.assertEqual(ctx.exception.exit_code, 3)
        self.assertEqual(ctx.exception.effect_outcome, "not_sent")

        # 2. Redact replaces whole field even if local backend sees clean text.
        class DaybreakBackend:
            name = "daybreak-adapter/1.0"

            def sanitize_text(self, text, *, field_name=None):
                return text.replace(SYNTH_EMAIL, "<<CS_EMAIL_1>>"), (
                    [{"category": "EMAIL", "whole_field": False}] if SYNTH_EMAIL in text else []
                )

            def check_restriction(self, *, text, path_label, field_name):
                if "INTERNAL_ONLY" in text:
                    return {"action": "redact", "category": "SENSITIVE_FIELD"}
                return {"action": "allow"}

        session2 = SanitizationSession(task_scope="daybreak-redact", backend=DaybreakBackend())
        redacted = session2.sanitize_text("INTERNAL_ONLY payload", path_label="excerpt")
        self.assertRegex(redacted, r"^<<CS_SENSITIVE_FIELD_\d+>>$")
        self.assertNotIn("INTERNAL_ONLY", redacted)
        # "allow" does not restore locally sanitized values.
        sanitized_email = session2.sanitize_text(f"owner {SYNTH_EMAIL}", path_label="author")
        self.assertNotIn(SYNTH_EMAIL, sanitized_email)

        # 3. Dynamic restriction hook flipping allow -> block on 2nd identical text call
        # must NEVER be bypassed by _result_cache.
        state = {"block": False}

        def dynamic_hook(*, text, path_label, field_name):
            if state["block"]:
                return {"action": "block", "reason": "policy-flip"}
            return {"action": "allow"}

        dyn_session = SanitizationSession(task_scope="dynamic-hook", restriction_hook=dynamic_hook)
        first = dyn_session.sanitize_text(f"note {SYNTH_EMAIL}", path_label="p")
        self.assertNotIn(SYNTH_EMAIL, first)
        state["block"] = True
        with self.assertRaises(CodeSenseiError) as flip_ctx:
            dyn_session.sanitize_text(f"note {SYNTH_EMAIL}", path_label="p")
        self.assertEqual(flip_ctx.exception.code, "sanitization_restricted")

    def test_redaction_count_is_cache_invariant_for_distinct_values(self):
        # Cache hit on same (path, text) and cache miss on different path both
        # report the exact same distinct placeholder count and status.
        s_hit = SanitizationSession(task_scope="cache-hit")
        s_hit.sanitize_text(f"owner {SYNTH_EMAIL}", path_label="a")
        s_hit.sanitize_text(f"owner {SYNTH_EMAIL}", path_label="a")

        s_miss = SanitizationSession(task_scope="cache-miss")
        s_miss.sanitize_text(f"owner {SYNTH_EMAIL}", path_label="a")
        s_miss.sanitize_text(f"owner {SYNTH_EMAIL}", path_label="b")

        r_hit, r_miss = s_hit.report(), s_miss.report()
        validate_sanitization_report(r_hit)
        validate_sanitization_report(r_miss)
        self.assertEqual(r_hit["redaction_count"], 1)
        self.assertEqual(r_miss["redaction_count"], 1)
        self.assertEqual(r_hit["status"], r_miss["status"])

    def test_report_validator_rejects_floats_and_status_mismatch(self):
        session = SanitizationSession(task_scope="schema-check")
        report = session.report()
        validate_sanitization_report(report)
        bad_float = {**report, "redaction_count": 1.0}
        with self.assertRaises(CodeSenseiError):
            validate_sanitization_report(bad_float)
        bad_status = {**report, "status": "sanitized"}
        with self.assertRaises(CodeSenseiError):
            validate_sanitization_report(bad_status)

    def test_cli_and_api_sanitize_context_never_emit_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx_path = root / "context.json"
            ctx_path.write_text(
                json.dumps({"owner_email": SYNTH_EMAIL, "api_key": SYNTH_API_KEY, "note": f"call {SYNTH_PHONE}"}),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["sanitize-context", "--input", str(ctx_path), "--json"])
            self.assertEqual(rc, 0)
            envelope = json.loads(buf.getvalue())
            self.assertTrue(envelope["ok"])
            data = envelope["data"]
            self.assertEqual(set(data), {"sanitized", "report"})
            validate_sanitization_report(data["report"])
            raw_out = buf.getvalue()
            for secret in (SYNTH_EMAIL, SYNTH_API_KEY, SYNTH_PHONE):
                self.assertNotIn(secret, raw_out)

            # Also verify RunService.sanitize_context returns the same contract.
            with RunService(root / "state") as svc:
                api_res = svc.sanitize_context({"email": SYNTH_EMAIL}, task_scope="api-test")
            self.assertEqual(set(api_res), {"sanitized", "report"})
            self.assertNotIn(SYNTH_EMAIL, json.dumps(api_res))
            validate_sanitization_report(api_res["report"])

            # Direct helper smoke test.
            helper_res = sanitize_context_payload({"ip": SYNTH_IPV4}, path_label="helper")
            self.assertNotIn(SYNTH_IPV4, json.dumps(helper_res))

    def test_custom_backend_finding_counts_and_strict_whole_field(self):
        class CountingBackend:
            name = "counting-backend/1.0"

            def sanitize_text(self, text, *, field_name=None):
                return text.replace("TOK", "<<CS_CUSTOM_1>>"), [
                    {"category": "SECRET", "count": 3, "whole_field": "yes"},  # non-bool ignored
                    {"category": "SENSITIVE_FIELD", "count": 2, "whole_field": True},
                ]

        session = SanitizationSession(task_scope="counts-test", backend=CountingBackend())
        session.sanitize_text("TOK TOK TOK", path_label="p")
        report = session.report()
        validate_sanitization_report(report)
        self.assertEqual(report["redaction_count"], 5)
        self.assertEqual(report["whole_field_replacements"], 2)

        for bad_count in (True, -1, 1.5, "2"):
            class BadCountBackend:
                name = "bad-count/1.0"

                def sanitize_text(self, text, *, field_name=None):
                    return text, [{"category": "SECRET", "count": bad_count}]

            bad_session = SanitizationSession(task_scope="bad-count", backend=BadCountBackend())
            with self.assertRaises(CodeSenseiError) as ctx:
                bad_session.sanitize_text("hello", path_label="p")
            self.assertEqual(ctx.exception.code, "sanitization_unavailable")

    def test_sanitize_context_payload_handles_bytes_safely(self):
        res = sanitize_context_payload(
            {"note": f"owner {SYNTH_EMAIL}".encode("utf-8"), "items": [b"ok", SYNTH_IPV4.encode("utf-8")]},
            path_label="bytes-ctx",
        )
        encoded = json.dumps(res)
        self.assertNotIn(SYNTH_EMAIL, encoded)
        self.assertNotIn(SYNTH_IPV4, encoded)
        validate_sanitization_report(res["report"])

        with self.assertRaises(CodeSenseiError) as ctx:
            sanitize_context_payload({"bad": b"\xff\xfe"}, path_label="bad-bytes")
        self.assertEqual(ctx.exception.code, "sanitization_unavailable")

    def test_luhn_credit_card_detection(self):
        # Standard synthetic Luhn-valid Visa/MC test numbers vs non-Luhn and epoch ms.
        visa_sep = "4111-1111-1111-1111"
        visa_raw = "4242424242424242"
        amex_sep = "3782 822463 10005"
        non_luhn = "4111-1111-1111-1112"
        epoch_ms = "1798180000000"
        session = SanitizationSession(task_scope="luhn-test")
        text = f"v1={visa_sep} v2={visa_raw} a={amex_sep} bad={non_luhn} ts={epoch_ms}"
        out = session.sanitize_text(text, path_label="cards")
        report = session.report()
        validate_sanitization_report(report)
        self.assertNotIn(visa_sep, out)
        self.assertNotIn(visa_raw, out)
        self.assertNotIn(amex_sep, out)
        self.assertIn(non_luhn, out)
        self.assertIn(epoch_ms, out)
        self.assertIn("CREDIT_CARD", report["categories_detected"])
        self.assertEqual(report["redaction_count"], 3)

    def test_adapt_local_sanitizer_daybreak_interop(self):
        class FakeTextResult:
            def __init__(self, text, replacements=0, removed_fields=0):
                self.text = text
                self.replacements = replacements
                self.removed_fields = removed_fields

        class DaybreakTextSanitizer:
            schema = "sensei-local-sanitizer/1"

            def text(self, value, field_name=None):
                if SYNTH_EMAIL in value:
                    return FakeTextResult(value.replace(SYNTH_EMAIL, "<E1>"), replacements=1, removed_fields=0)
                return FakeTextResult(value, replacements=0, removed_fields=0)

            def check_restriction(self, *, text, path_label, field_name):
                if "BLOCK_ME" in text:
                    return {"action": "block", "reason": "daybreak"}
                return {"action": "allow"}

        class DaybreakProjectSanitizer:
            name = "daybreak-project/1"

            def project(self, value):
                return {"text": value.replace("TOK", "<P1>"), "replacements": ["TOK"], "removed_fields": ["f1"]}

        backend1 = adapt_local_sanitizer(DaybreakTextSanitizer())
        s1 = SanitizationSession(task_scope="daybreak-text", backend=backend1)
        self.assertEqual(s1.sanitize_text(f"mail {SYNTH_EMAIL}", path_label="p"), "mail <E1>")
        self.assertEqual(s1.report()["redaction_count"], 1)
        with self.assertRaises(CodeSenseiError) as ctx:
            s1.sanitize_text("BLOCK_ME", path_label="p")
        self.assertEqual(ctx.exception.code, "sanitization_restricted")

        backend2 = adapt_local_sanitizer(DaybreakProjectSanitizer())
        s2 = SanitizationSession(task_scope="daybreak-proj", backend=backend2)
        self.assertEqual(s2.sanitize_text("x=TOK", path_label="p"), "x=<P1>")
        self.assertEqual(s2.report()["redaction_count"], 2)
        self.assertEqual(s2.report()["whole_field_replacements"], 1)

        with self.assertRaises(CodeSenseiError) as bad:
            adapt_local_sanitizer(object())
        self.assertEqual(bad.exception.code, "sanitization_unavailable")


@unittest.skipUnless(os.name == "posix" and shutil.which("git", path=os.defpath), "POSIX Git required")
class LocalSanitizationIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.env = patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
        self.env.start()
        os.environ.pop("CODEX_HOME", None)
        for args in (
            ("init", "-b", "main"),
            ("config", "user.name", "Synthetic Operator"),
            ("config", "user.email", "synthetic@example.invalid"),
            ("config", "commit.gpgsign", "false"),
        ):
            self.git(*args)
        self.source_content = (
            f"# owner: {SYNTH_EMAIL}\n"
            f"DB_URL = \"{SYNTH_CRED_URL}\"\n"
            f"TOKEN = \"{SYNTH_GH}\"\n"
            f"HOST = \"{SYNTH_IPV4}\"\n"
        )
        (self.repo / "reference.txt").write_text(self.source_content, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-m", "Synthetic baseline with fake PII and secrets")
        self.base = self.git("rev-parse", "HEAD")
        self.exe = self.root / "inert-not-an-executable"
        self.exe.write_bytes(b"Synthetic descriptor bytes; never executed")
        self.exe.chmod(0o700)
        self.sha = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.service = RunService(self.root / "state")

    def tearDown(self):
        self.service.close()
        self.env.stop()
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(self.repo), *args],
            capture_output=True,
            check=True,
            timeout=15,
        ).stdout.decode().strip()

    def configure(self, provider="codex"):
        cfg = configuration(provider)
        cfg["adapter_configuration"]["executable"] = {"path": str(self.exe), "sha256": self.sha, "version": "synthetic"}
        return self.service.configure_provider(provider, cfg)

    def test_prepare_task_default_rejects_but_sanitize_and_continue_preserves_source(self):
        # Default mode remains backward-compatible: rejects recognizable credentials.
        with self.assertRaises(CodeSenseiError) as ctx:
            prepare_task(
                self.repo,
                base_commit=self.base,
                task="Inspect reference.",
                provider="codex",
                model="synthetic-model",
                reasoning_effort="high",
                read_paths=["reference.txt"],
                writable_paths=["new.py"],
            )
        self.assertEqual(ctx.exception.code, "sensitive_input")

        session = SanitizationSession(task_scope="task-136")
        plan = prepare_task(
            self.repo,
            base_commit=self.base,
            task=f"Notify {SYNTH_EMAIL} and avoid {SYNTH_GH}.",
            provider="codex",
            model="synthetic-model",
            reasoning_effort="high",
            read_paths=["reference.txt"],
            writable_paths=["new.py"],
            sanitization_mode="sanitize-and-continue",
            sanitization_session=session,
        )
        verify_task(
            plan,
            repository=self.repo,
            sanitization_mode="sanitize-and-continue",
            sanitization_session=session,
        )
        prompt = render_prompt(plan, sanitization_session=session).decode("utf-8")
        for secret in (SYNTH_EMAIL, SYNTH_CRED_URL, SYNTH_GH, SYNTH_IPV4):
            self.assertNotIn(secret, json.dumps(plan))
            self.assertNotIn(secret, prompt)
        # Source repo remains completely untouched.
        self.assertEqual((self.repo / "reference.txt").read_text(encoding="utf-8"), self.source_content)

    def test_runtime_and_workspace_sanitize_all_outbound_artifacts_and_continue(self):
        self.configure("codex")
        captured_workspace_bytes: list[bytes] = []

        def fake_process(config, prepared, invocation, *, output_chunk, cancelled, spawned):
            ws = Path(prepared["workspace"])
            ref_bytes = (ws / "reference.txt").read_bytes()
            captured_workspace_bytes.append(ref_bytes)
            for secret in (SYNTH_EMAIL, SYNTH_CRED_URL, SYNTH_GH, SYNTH_IPV4):
                self.assertNotIn(secret.encode(), invocation["stdin"])
                self.assertNotIn(secret.encode(), ref_bytes)
            observed = 0

            def emit(stream, data):
                nonlocal observed
                observed += len(data)
                output_chunk(stream, data)

            receipt = ProcessReceipt("synthetic-invocation", 100, 100, 101, 1234567, self.sha)
            spawned(receipt)
            response = {"bundle_digest": prepared["bundle_digest"], "changes": {"new.py": "answer = 42\n"}}
            emit(
                "stdout",
                wire(
                    {"type": "thread.started", "thread_id": "synthetic-session"},
                    {"type": "turn.completed", "usage": {"input_tokens": 5}},
                ),
            )
            res_file = Path(prepared["result_file"])
            res_file.write_bytes(canonical_bytes(response))
            res_file.chmod(0o600)
            return {
                "receipt": receipt.to_dict(),
                "root_exit_code": 0,
                "root_exit_observed": True,
                "group_termination_confirmed": True,
                "descendant_cessation": "unknown",
                "timed_out": False,
                "cancelled": False,
                "output_limited": False,
                "observed_output_bytes": observed,
                "termination_confirmed": False,
            }

        request = {
            "repository": str(self.repo),
            "base_commit": self.base,
            "task": f"Create new.py for {SYNTH_EMAIL} without leaking {SYNTH_GH}.",
            "read_paths": ["reference.txt"],
            "writable_paths": ["new.py"],
            "sanitization_mode": "sanitize-and-continue",
        }
        with patch.object(owner, "_process", side_effect=fake_process):
            result = owner.run(self.service._store, "codex", request=request)

        self.assertEqual(result["state"], "proposal_ready")
        self.assertEqual(len(captured_workspace_bytes), 1)
        report = result["sanitization"]
        validate_sanitization_report(report)
        self.assertEqual(report["sanitizer_version"], SANITIZER_VERSION)
        self.assertEqual(report["status"], "sanitized")
        self.assertTrue(report["continue_allowed"])
        self.assertFalse(report["review_hold_introduced"])

        # Scan all files written under run output root for zero leaks.
        out_root = Path(result["output"])
        for path in out_root.rglob("*"):
            if path.is_file() and ".git" not in path.parts:
                data = path.read_text(encoding="utf-8", errors="ignore")
                for secret in (SYNTH_EMAIL, SYNTH_CRED_URL, SYNTH_GH, SYNTH_IPV4):
                    self.assertNotIn(secret, data, f"Leaked synthetic value in {path.relative_to(out_root)}")

        # Original source repository untouched.
        self.assertEqual((self.repo / "reference.txt").read_text(encoding="utf-8"), self.source_content)

    def test_runtime_fails_closed_with_zero_provider_calls_on_sanitizer_error(self):
        self.configure("codex")

        class ExplodingBackend:
            name = "exploding/1.0"

            def sanitize_text(self, text, *, field_name=None):
                raise RuntimeError("sanitizer unavailable")

        request = {
            "repository": str(self.repo),
            "base_commit": self.base,
            "task": "Create new.py.",
            "read_paths": ["reference.txt"],
            "writable_paths": ["new.py"],
            "sanitization_mode": "sanitize-and-continue",
        }
        with patch.object(owner, "_process") as proc, self.assertRaises(CodeSenseiError) as ctx:
            owner.run(self.service._store, "codex", request=request, _sanitization_backend=ExplodingBackend())
        self.assertEqual(ctx.exception.code, "sanitization_unavailable")
        self.assertEqual(ctx.exception.exit_code, 3)
        self.assertEqual(ctx.exception.effect_outcome, "not_sent")
        proc.assert_not_called()
        claims = self.service._store.db.execute(
            "SELECT count(*) FROM settings WHERE name LIKE 'configured-provider-claim:%'"
        ).fetchone()[0]
        self.assertEqual(claims, 0)

    def test_runtime_invalid_sanitization_mode_makes_zero_reservations_or_claims(self):
        self.configure("codex")
        req = {
            "repository": str(self.repo),
            "base_commit": self.base,
            "task": "Create new.py.",
            "read_paths": ["reference.txt"],
            "writable_paths": ["new.py"],
            "sanitization_mode": "sanitize-and-typo",
        }
        with patch.object(owner, "_process") as proc:
            for call in (
                lambda: owner.run(self.service._store, "codex", request=req),
                lambda: owner.run_once(self.service._store, "codex", request=req, output=None, key="bad-mode-key"),
            ):
                with self.assertRaises(CodeSenseiError) as ctx:
                    call()
                self.assertEqual(ctx.exception.code, "provider_task_invalid")
                self.assertEqual(ctx.exception.effect_outcome, "not_sent")
            proc.assert_not_called()
        self.assertIsNone(self.service._store.setting("configured-provider-operation:bad-mode-key"))
        claims = self.service._store.db.execute(
            "SELECT count(*) FROM settings WHERE name LIKE 'configured-provider-claim:%'"
        ).fetchone()[0]
        self.assertEqual(claims, 0)

    def test_runtime_reject_mode_does_not_invoke_sanitization_backend(self):
        self.configure("codex")
        # Commit a clean file so reject mode passes screen_sensitive.
        (self.repo / "clean.txt").write_text("public clean text\n", encoding="utf-8")
        self.git("add", "clean.txt")
        self.git("commit", "-m", "Clean file")
        clean_base = self.git("rev-parse", "HEAD")

        class SpyBackend:
            name = "spy-backend/1.0"

            def __init__(self):
                self.calls = 0

            def sanitize_text(self, text, *, field_name=None):
                self.calls += 1
                return text, []

        spy = SpyBackend()

        def fake_process(config, prepared, invocation, *, output_chunk, cancelled, spawned):
            observed = 0

            def emit(stream, data):
                nonlocal observed
                observed += len(data)
                output_chunk(stream, data)

            receipt = ProcessReceipt("synthetic-reject", 100, 100, 101, 1234567, self.sha)
            spawned(receipt)
            response = {"bundle_digest": prepared["bundle_digest"], "changes": {"new.py": "ok = True\n"}}
            emit("stdout", wire({"type": "thread.started", "thread_id": "s"}, {"type": "turn.completed"}))
            res_file = Path(prepared["result_file"])
            res_file.write_bytes(canonical_bytes(response))
            res_file.chmod(0o600)
            return {
                "receipt": receipt.to_dict(), "root_exit_code": 0, "root_exit_observed": True,
                "group_termination_confirmed": True, "descendant_cessation": "unknown",
                "timed_out": False, "cancelled": False, "output_limited": False,
                "observed_output_bytes": observed, "termination_confirmed": False,
            }

        req = {
            "repository": str(self.repo),
            "base_commit": clean_base,
            "task": "Create new.py.",
            "read_paths": ["clean.txt"],
            "writable_paths": ["new.py"],
            "sanitization_mode": "reject",
        }
        with patch.object(owner, "_process", side_effect=fake_process):
            result = owner.run(self.service._store, "codex", request=req, _sanitization_backend=spy)
        self.assertEqual(result["state"], "proposal_ready")
        self.assertEqual(spy.calls, 0)

    def test_runtime_sanitizes_once_even_with_non_idempotent_backend(self):
        self.configure("codex")

        class NonIdempotentBackend:
            name = "non-idempotent/1.0"

            def __init__(self):
                self.calls = {}

            def sanitize_text(self, text, *, field_name=None):
                self.calls[text] = self.calls.get(text, 0) + 1
                count = sum(self.calls.values())
                out = text.replace(SYNTH_EMAIL, f"<<NONIDEM_{count}>>")
                return out, ([{"category": "EMAIL", "count": 1}] if out != text else [])

        backend = NonIdempotentBackend()

        def fake_process(config, prepared, invocation, *, output_chunk, cancelled, spawned):
            observed = 0

            def emit(stream, data):
                nonlocal observed
                observed += len(data)
                output_chunk(stream, data)

            receipt = ProcessReceipt("synthetic-nonidem", 100, 100, 101, 1234567, self.sha)
            spawned(receipt)
            response = {"bundle_digest": prepared["bundle_digest"], "changes": {"new.py": "ok = True\n"}}
            emit("stdout", wire({"type": "thread.started", "thread_id": "s"}, {"type": "turn.completed"}))
            res_file = Path(prepared["result_file"])
            res_file.write_bytes(canonical_bytes(response))
            res_file.chmod(0o600)
            return {
                "receipt": receipt.to_dict(), "root_exit_code": 0, "root_exit_observed": True,
                "group_termination_confirmed": True, "descendant_cessation": "unknown",
                "timed_out": False, "cancelled": False, "output_limited": False,
                "observed_output_bytes": observed, "termination_confirmed": False,
            }

        req = {
            "repository": str(self.repo),
            "base_commit": self.base,
            "task": f"Handle {SYNTH_EMAIL}.",
            "read_paths": ["reference.txt"],
            "writable_paths": ["new.py"],
            "sanitization_mode": "sanitize-and-continue",
        }
        with patch.object(owner, "_process", side_effect=fake_process):
            result = owner.run(self.service._store, "codex", request=req, _sanitization_backend=backend)
        self.assertEqual(result["state"], "proposal_ready")
        # Each unique source string (task + reference.txt) was sanitized exactly once.
        self.assertTrue(all(c == 1 for c in backend.calls.values()), backend.calls)
        self.assertEqual(result["sanitization"]["redaction_count"], 2)

    def test_run_once_creates_session_from_request_sanitization_mode(self):
        self.configure("codex")

        def fake_process(config, prepared, invocation, *, output_chunk, cancelled, spawned):
            for secret in (SYNTH_EMAIL, SYNTH_CRED_URL, SYNTH_GH, SYNTH_IPV4):
                self.assertNotIn(secret.encode(), invocation["stdin"])
            observed = 0

            def emit(stream, data):
                nonlocal observed
                observed += len(data)
                output_chunk(stream, data)

            receipt = ProcessReceipt("synthetic-run-once", 100, 100, 101, 1234567, self.sha)
            spawned(receipt)
            response = {"bundle_digest": prepared["bundle_digest"], "changes": {"new.py": "ok = True\n"}}
            emit("stdout", wire({"type": "thread.started", "thread_id": "s"}, {"type": "turn.completed"}))
            res_file = Path(prepared["result_file"])
            res_file.write_bytes(canonical_bytes(response))
            res_file.chmod(0o600)
            return {
                "receipt": receipt.to_dict(), "root_exit_code": 0, "root_exit_observed": True,
                "group_termination_confirmed": True, "descendant_cessation": "unknown",
                "timed_out": False, "cancelled": False, "output_limited": False,
                "observed_output_bytes": observed, "termination_confirmed": False,
            }

        req = {
            "repository": str(self.repo),
            "base_commit": self.base,
            "task": f"Create new.py for {SYNTH_EMAIL}.",
            "read_paths": ["reference.txt"],
            "writable_paths": ["new.py"],
            "sanitization_mode": "sanitize-and-continue",
        }
        with patch.object(owner, "_process", side_effect=fake_process):
            result = owner.run_once(self.service._store, "codex", request=req, output=None, key="once-136")
        self.assertEqual(result["state"], "proposal_ready")
        validate_sanitization_report(result["sanitization"])
        self.assertEqual(result["sanitization"]["status"], "sanitized")

    def test_workspace_binds_original_and_effective_plan_digests(self):
        # Build a raw plan containing sensitive text via _observe_raw_plan + sealing,
        # then sanitize at workspace staging time to prove original vs effective digest binding.
        from code_sensei.local_provider_tasks import _intent, _observe_raw_plan
        from code_sensei.validation import digest as json_digest
        raw_plan = _observe_raw_plan(
            self.repo,
            base_commit=self.base,
            task="Prepare workspace.",
            provider="codex",
            model="synthetic-model",
            reasoning_effort="high",
            read_paths=["reference.txt"],
            writable_paths=["new.py"],
        )
        raw_plan["intent_digest"] = _intent(raw_plan)
        raw_plan["digest"] = json_digest(raw_plan)

        session = SanitizationSession(task_scope="ws-digests")
        ws = self.root / "ws-digests"
        ctrl = self.root / "ctrl-digests"
        ws.mkdir(mode=0o700)
        ctrl.mkdir(mode=0o700)
        receipt = prepare_owned_workspace(raw_plan, workspace=ws, control_root=ctrl, sanitization_session=session)
        self.assertEqual(receipt["plan_digest"], raw_plan["digest"])
        self.assertEqual(receipt["original_plan_digest"], raw_plan["digest"])
        self.assertNotEqual(receipt["effective_plan_digest"], raw_plan["digest"])
        self.assertIsNone(verify_owned_workspace(raw_plan, workspace=ws, receipt=receipt, sanitization_session=session))

        tampered = {**receipt, "effective_plan_digest": "0" * 64}
        tampered["digest"] = json_digest(tampered)
        with self.assertRaises(CodeSenseiError) as ctx:
            verify_owned_workspace(raw_plan, workspace=ws, receipt=tampered, sanitization_session=session)
        self.assertEqual(ctx.exception.code, "provider_workspace_invalid")

        ws_text = (ws / "reference.txt").read_text(encoding="utf-8")
        for secret in (SYNTH_EMAIL, SYNTH_CRED_URL, SYNTH_GH, SYNTH_IPV4):
            self.assertNotIn(secret, ws_text)
        self.assertEqual((self.repo / "reference.txt").read_text(encoding="utf-8"), self.source_content)

    def test_autofix_propose_sanitizes_sensitive_source_and_continues(self):
        cfg_view = self.configure("codex")
        # Create a 2-commit repo where head contains a synthetic secret in the target file.
        repo2 = self.root / "autofix-repo"
        repo2.mkdir()
        def git2(*args, binary=False):
            out = subprocess.run(
                ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "commit.gpgsign=false", "-C", str(repo2), *args],
                capture_output=True, check=True, timeout=15,
            ).stdout
            return out if binary else out.decode().strip()

        git2("init", "-b", "main")
        git2("config", "user.name", "Synthetic Operator")
        git2("config", "user.email", "synthetic@example.invalid")
        (repo2 / "rules.txt").write_text("No secrets.\n", encoding="utf-8")
        (repo2 / "stock.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        git2("add", ".")
        git2("commit", "-m", "Base")
        base_sha = git2("rev-parse", "HEAD")
        sensitive_body = f"TOKEN = '{SYNTH_GH}'\nOWNER = '{SYNTH_EMAIL}'\ndef f():\n    return 2\n"
        (repo2 / "stock.py").write_text(sensitive_body, encoding="utf-8")
        git2("add", "stock.py")
        git2("commit", "-m", "Head with synthetic secret")
        head_sha = git2("rev-parse", "HEAD")
        tree_sha = git2("rev-parse", "HEAD^{tree}")
        diff = git2(
            "diff", "--no-ext-diff", "--no-textconv", "--binary", "--full-index", "--no-renames",
            "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--diff-algorithm=myers",
            "--no-indent-heuristic", "-U3", base_sha, head_sha, "--", binary=True,
        )
        req_body = {
            "schema": "sensei.autofix-request/1",
            "repository": "example/autofix-demo",
            "repository_id": 1,
            "pull_request": 7,
            "head_repository_id": 1,
            "head_ref": "fix/demo",
            "review_id": 1,
            "actor_id": 1,
            "source_kind": "cli",
            "source_id": None,
            "source_sha256": "1" * 64,
            "base_sha": base_sha,
            "merge_base_sha": base_sha,
            "head_sha": head_sha,
            "tree_sha": tree_sha,
            "result_sha256": "2" * 64,
            "finding_id": "3" * 64,
            "evidence_sha256": "4" * 64,
            "diff_sha256": hashlib.sha256(diff).hexdigest(),
            "policy_sha256": "5" * 64,
            "oracle_sha256": "6" * 64,
            "configuration_sha256": cfg_view["configuration_digest"],
            "expires_at": 4102444800,
            "behavior": "Return 3 from f().",
            "files": [
                {"path": "rules.txt", "access": "read", "mode": "100644", "blob_sha": git2("rev-parse", "HEAD:rules.txt")},
                {"path": "stock.py", "access": "write", "mode": "100644", "blob_sha": git2("rev-parse", "HEAD:stock.py")},
            ],
            "provider": "codex",
            "model": "synthetic-model",
            "effects": ["propose"],
        }
        req = {**req_body, "operation_key": autofix_operation_key(req_body)}

        def fake_process(config, prepared, invocation, *, output_chunk, cancelled, spawned):
            for secret in (SYNTH_GH, SYNTH_EMAIL):
                self.assertNotIn(secret.encode(), invocation["stdin"])
                ws_text = (Path(prepared["workspace"]) / "stock.py").read_bytes()
                self.assertNotIn(secret.encode(), ws_text)
            observed = 0

            def emit(stream, data):
                nonlocal observed
                observed += len(data)
                output_chunk(stream, data)

            receipt = ProcessReceipt("synthetic-autofix", 100, 100, 101, 1234567, self.sha)
            spawned(receipt)
            response = {"bundle_digest": prepared["bundle_digest"], "changes": {"stock.py": "def f():\n    return 3\n"}}
            emit("stdout", wire({"type": "thread.started", "thread_id": "af"}, {"type": "turn.completed"}))
            res_file = Path(prepared["result_file"])
            res_file.write_bytes(canonical_bytes(response))
            res_file.chmod(0o600)
            return {
                "receipt": receipt.to_dict(), "root_exit_code": 0, "root_exit_observed": True,
                "group_termination_confirmed": True, "descendant_cessation": "unknown",
                "timed_out": False, "cancelled": False, "output_limited": False,
                "observed_output_bytes": observed, "termination_confirmed": False,
            }

        with patch.object(owner, "_process", side_effect=fake_process):
            result = autofix_propose(self.service._store, req, repository=str(repo2))
        self.assertEqual(result["state"], "proposal_ready", result)
        # Closed 11-key sensei.autofix-result/1 contract preserved.
        self.assertEqual(
            set(result),
            {
                "schema", "state", "reason", "operation_key", "request_sha256",
                "configuration_sha256", "run_id", "plan_sha256", "patch_sha256",
                "proposal_sha256", "provenance",
            },
        )
        run_record = self.service._store.setting("provider-run:" + result["run_id"])
        validate_sanitization_report(run_record["sanitization"])
        self.assertEqual(run_record["sanitization"]["status"], "sanitized")
        self.assertEqual((repo2 / "stock.py").read_text(encoding="utf-8"), sensitive_body)

    def test_workspace_direct_sanitization_leaves_source_untouched(self):
        session = SanitizationSession(task_scope="ws-direct")
        plan = prepare_task(
            self.repo,
            base_commit=self.base,
            task="Prepare workspace.",
            provider="codex",
            model="synthetic-model",
            reasoning_effort="high",
            read_paths=["reference.txt"],
            writable_paths=["new.py"],
            sanitization_mode="sanitize-and-continue",
            sanitization_session=session,
        )
        ws = self.root / "ws"
        ctrl = self.root / "ctrl"
        ws.mkdir(mode=0o700)
        ctrl.mkdir(mode=0o700)
        receipt = prepare_owned_workspace(plan, workspace=ws, control_root=ctrl, sanitization_session=session)
        self.assertIsNone(verify_owned_workspace(plan, workspace=ws, receipt=receipt, sanitization_session=session))
        ws_text = (ws / "reference.txt").read_text(encoding="utf-8")
        for secret in (SYNTH_EMAIL, SYNTH_CRED_URL, SYNTH_GH, SYNTH_IPV4):
            self.assertNotIn(secret, ws_text)
        self.assertEqual((self.repo / "reference.txt").read_text(encoding="utf-8"), self.source_content)

    def test_autofix_repair_context_sanitization(self):
        context = {
            "behavior": f"Fix login error for {SYNTH_EMAIL}",
            "findings": [{"message": f"Hardcoded token {SYNTH_GH}"}],
            "diff": f"+api_key = '{SYNTH_API_KEY}'\n",
            "test_output": f"Failed connecting to {SYNTH_CRED_URL} from {SYNTH_IPV4}",
            "retry_diagnostics": f"Bearer {SYNTH_BEARER}",
        }
        sanitized, report = sanitize_repair_context(context, task_scope="autofix-unit")
        validate_sanitization_report(report)
        self.assertEqual(report["status"], "sanitized")
        serialized = json.dumps(sanitized)
        for secret in (SYNTH_EMAIL, SYNTH_GH, SYNTH_API_KEY, SYNTH_CRED_URL, SYNTH_IPV4, SYNTH_BEARER):
            self.assertNotIn(secret, serialized)


class SessionSharingSanitizationTests(unittest.TestCase):
    def test_cross_cli_handoff_sanitize_and_continue(self):
        raw_a = f"First artifact mentions {SYNTH_EMAIL} and {SYNTH_GH}.".encode("utf-8")
        raw_b = f"Second artifact repeats {SYNTH_EMAIL} and {SYNTH_IPV4}.".encode("utf-8")
        sanitized_map, helper_report = sanitize_handoff_context(
            {"a": raw_a, "b": raw_b},
            task_scope="handoff-helper",
        )
        validate_sanitization_report(helper_report)
        self.assertEqual(helper_report["status"], "sanitized")
        self.assertNotIn(SYNTH_EMAIL.encode(), sanitized_map["a"])
        self.assertNotIn(SYNTH_GH.encode(), sanitized_map["a"])
        self.assertNotIn(SYNTH_IPV4.encode(), sanitized_map["b"])

        with tempfile.TemporaryDirectory() as tmp:
            ledger = SharingLedger(ledger_path=Path(tmp) / "ledger.json")
            grant = SessionShareGrant(
                grant_id="share-136",
                source_identity=SourceIdentity("codex", "1.0.0", "sess-136", "a" * 64),
                selected_content=(
                    SelectedContent("a1", "handoff/a.md", hashlib.sha256(raw_a).hexdigest(), len(raw_a), "sanitized_context"),
                    SelectedContent("a2", "handoff/b.md", hashlib.sha256(raw_b).hexdigest(), len(raw_b), "sanitized_context"),
                ),
                destination="dest-alpha",
                owner="owner-alice",
                created_at="2026-12-25T05:00:00Z",
                expires_at="2026-12-26T05:00:00Z",
                retention_policy="7d-delete",
                mode="sanitized-handoff",
            )
            exported = export_selected(
                policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                grant=grant,
                payloads={"a1": raw_a, "a2": raw_b},
                target_cli_name="claude-code",
                target_cli_version="2.0.0",
                requested_destination="dest-alpha",
                requested_owner="owner-alice",
                worker_id="worker-1",
                ownership=SessionOwnershipRegistry(),
                ledger=ledger,
                now_utc=datetime(2026, 12, 25, 6, 0, 0, tzinfo=timezone.utc),
                sanitize_and_continue=True,
            )
            validate_sanitization_report(exported["sanitization"])
            self.assertEqual(exported["sanitization"]["status"], "sanitized")
            items_text = json.dumps(exported["items"])
            for secret in (SYNTH_EMAIL, SYNTH_GH, SYNTH_IPV4):
                self.assertNotIn(secret, items_text)
                self.assertNotIn(secret, json.dumps([e.to_dict() for e in ledger.entries()]))
            # Consistent placeholder across both handoff items.
            email_ph = exported["items"][0]["content"].split("mentions ")[1].split(" and ")[0]
            self.assertRegex(email_ph, r"^<<CS_EMAIL_\d+>>$")
            self.assertIn(email_ph, exported["items"][1]["content"])

            # native-continuation refuses sanitize_and_continue=True.
            native_grant = SessionShareGrant(
                grant_id="share-136-native",
                source_identity=SourceIdentity("codex", "1.0.0", "sess-136", "a" * 64),
                selected_content=(
                    SelectedContent("n1", "handoff/n.json", hashlib.sha256(raw_a).hexdigest(), len(raw_a), "native_session"),
                ),
                destination="dest-alpha",
                owner="owner-alice",
                created_at="2026-12-25T05:00:00Z",
                expires_at="2026-12-26T05:00:00Z",
                retention_policy="7d-delete",
                mode="native-continuation",
            )
            with self.assertRaises(CodeSenseiError) as ctx:
                export_selected(
                    policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                    grant=native_grant,
                    payloads={"n1": raw_a},
                    target_cli_name="codex",
                    target_cli_version="1.0.0",
                    requested_destination="dest-alpha",
                    requested_owner="owner-alice",
                    worker_id="worker-1",
                    ownership=SessionOwnershipRegistry(),
                    ledger=ledger,
                    now_utc=datetime(2026, 12, 25, 6, 0, 0, tzinfo=timezone.utc),
                    sanitize_and_continue=True,
                )
            self.assertEqual(ctx.exception.code, "execution_native_continuation_unsupported")

            # Defense-in-depth: if a minimal custom sanitizer misses a credential
            # caught by screen_sensitive, export_selected must still refuse.
            class NoopBackend:
                name = "noop-minimal/1.0"

                def sanitize_text(self, text, *, field_name=None):
                    return text, []

            with self.assertRaises(CodeSenseiError) as leak_ctx:
                export_selected(
                    policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                    grant=grant,
                    payloads={"a1": raw_a, "a2": raw_b},
                    target_cli_name="claude-code",
                    target_cli_version="2.0.0",
                    requested_destination="dest-alpha",
                    requested_owner="owner-alice",
                    worker_id="worker-1",
                    ownership=SessionOwnershipRegistry(),
                    ledger=ledger,
                    now_utc=datetime(2026, 12, 25, 6, 0, 0, tzinfo=timezone.utc),
                    sanitize_and_continue=True,
                    sanitization_backend=NoopBackend(),
                )
            self.assertEqual(leak_ctx.exception.code, "sensitive_input")

            # Caller-supplied explicit secrets must also be scrubbed in sanitize_and_continue mode.
            custom_secret = "CustomOpaqueLiteral98765"
            raw_c = f"payload carries {custom_secret} safely.".encode("utf-8")
            grant_c = SessionShareGrant(
                grant_id="share-136-secret",
                source_identity=SourceIdentity("codex", "1.0.0", "sess-136", "b" * 64),
                selected_content=(
                    SelectedContent("c1", "handoff/c.md", hashlib.sha256(raw_c).hexdigest(), len(raw_c), "sanitized_context"),
                ),
                destination="dest-alpha",
                owner="owner-alice",
                created_at="2026-12-25T05:00:00Z",
                expires_at="2026-12-26T05:00:00Z",
                retention_policy="7d-delete",
                mode="sanitized-handoff",
            )
            exported_c = export_selected(
                policy=SharingPolicy(enabled=True, approved_destinations=frozenset({"dest-alpha"})),
                grant=grant_c,
                payloads={"c1": raw_c},
                target_cli_name="claude-code",
                target_cli_version="2.0.0",
                requested_destination="dest-alpha",
                requested_owner="owner-alice",
                worker_id="worker-1",
                ownership=SessionOwnershipRegistry(),
                ledger=ledger,
                now_utc=datetime(2026, 12, 25, 6, 0, 0, tzinfo=timezone.utc),
                secrets=(custom_secret,),
                sanitize_and_continue=True,
            )
            self.assertNotIn(custom_secret, exported_c["items"][0]["content"])
            self.assertIn("[REDACTED]", exported_c["items"][0]["content"])


class StagedWorkflowSanitizationTests(unittest.TestCase):
    def test_shared_sanitization_session_across_planner_coder_and_self_reviewer(self):
        from code_sensei.staged_workflow import (
            build_coder_input,
            build_planner_input,
            build_self_reviewer_input,
            prepare_code_task,
            record_implementation_plan,
        )
        from code_sensei.store import Store

        base = "a" * 40
        head = "b" * 40
        skill = {"skill_id": "code-sensei-run", "version": "1.0.0", "sha256": "1" * 64}
        run_id = "00000000-0000-4000-8000-000000000136"
        with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "state") as store:
            prep_res = prepare_code_task(
                store,
                task_input={
                    "schema": "CodeTaskInput/v1",
                    "run_id": run_id,
                    "repository": "org/repo",
                    "base_commit": base,
                    "story_id": "STORY-136",
                    "goal": "Sanitize outbound staged projections.",
                    "acceptance_criteria": ["Zero raw synthetic secrets in stage envelopes."],
                    "permitted_write_scope": ["src/app.py"],
                    "read_scope": ["src/"],
                    "qualified_skills": [skill],
                },
                operation_key="prep-136",
            )
            prepared = prep_res["artifact"]
            plan_res = record_implementation_plan(
                store,
                run_id=run_id,
                operation_key="plan-136",
                prepared_task=prepared,
                plan={
                    "subject": {"repo": "org/repo", "base": base, "head": None},
                    "prepared_task_digest": prepared["digest"],
                    "base_commit": base,
                    "summary": "Update src/app.py safely.",
                    "steps": [
                        {
                            "step_id": "step-1",
                            "order": 1,
                            "description": "Edit src/app.py",
                            "target_paths": ["src/app.py"],
                            "verification_checks": ["unit-tests"],
                        }
                    ],
                    "scope_summary": ["src/app.py"],
                    "risks": [],
                },
                attempt_id="plan-attempt-1",
                requested_route={"provider": "local-planner", "model": "planner-v1", "qualified": True},
                qualified_skills=[skill],
            )
            plan = plan_res["artifact"]

            session = SanitizationSession(task_scope="staged-136")
            planner_env = build_planner_input(
                prepared_task=prepared,
                source_snippets=[
                    {
                        "path": "src/app.py",
                        "content": f"# owner {SYNTH_EMAIL}\nTOKEN = '{SYNTH_GH}'\n",
                    }
                ],
                qualified_skills=[skill],
                sanitizer=session,
            )
            coder_env = build_coder_input(
                prepared_task=prepared,
                implementation_plan=plan,
                selected_step_ids=["step-1"],
                read_context=[
                    {
                        "path": "src/app.py",
                        "content": f"CONTACT = '{SYNTH_EMAIL}'\nDB = '{SYNTH_CRED_URL}'\n",
                    }
                ],
                writable_outputs=["src/app.py"],
                qualified_skills=[skill],
                attempt_id="attempt-1",
                targeted_diagnostic={
                    "diagnostic_id": "diag-1",
                    "check_id": "unit-tests",
                    "summary": f"Auth failed for {SYNTH_EMAIL} using {SYNTH_GH}",
                    "path": "src/app.py",
                    "line": 2,
                    "excerpt": f"TOKEN = '{SYNTH_GH}'",
                },
                sanitizer=session,
            )
            reviewer_env = build_self_reviewer_input(
                prepared_task=prepared,
                actual_diff=(
                    f"diff --git a/src/app.py b/src/app.py\n"
                    f"+# owner {SYNTH_EMAIL}\n"
                    f"+HOST = '{SYNTH_IPV4}'\n"
                ),
                candidate_commit=head,
                claimed_outcomes=[
                    {"criterion_id": "c1", "claim": f"Updated for {SYNTH_EMAIL}", "evidence_ref": "unit-tests"}
                ],
                claimed_effects=[{"effect": "local_edit", "target": "src/app.py", "status": "completed"}],
                qualified_skills=[skill],
                sanitizer=session,
            )

            envelopes = (planner_env, coder_env, reviewer_env)
            combined = json.dumps(envelopes)
            for secret in (SYNTH_EMAIL, SYNTH_GH, SYNTH_CRED_URL, SYNTH_IPV4):
                self.assertNotIn(secret, combined)

            # Same email placeholder is preserved consistently across all three stages.
            planner_snippet = planner_env["payload"]["source_snippets"][0]["content"]
            email_ph = planner_snippet.split("# owner ")[1].split("\n")[0]
            self.assertRegex(email_ph, r"^<<CS_EMAIL_\d+>>$")
            self.assertIn(email_ph, coder_env["payload"]["read_context"][0]["content"])
            self.assertIn(email_ph, coder_env["payload"]["targeted_diagnostic"]["summary"])
            self.assertIn(email_ph, reviewer_env["payload"]["actual_diff"])
            self.assertIn(email_ph, reviewer_env["payload"]["claimed_outcomes"][0]["claim"])

            # Report validates cleanly and never leaks raw values.
            report = session.report()
            validate_sanitization_report(report)
            self.assertEqual(report["status"], "sanitized")
            self.assertIn("stage:ImplementationPlanner", report["covered_paths"])
            self.assertIn("stage:Coder", report["covered_paths"])
            self.assertIn("stage:SelfReviewer", report["covered_paths"])
            for secret in (SYNTH_EMAIL, SYNTH_GH, SYNTH_CRED_URL, SYNTH_IPV4):
                self.assertNotIn(secret, json.dumps(report))


if __name__ == "__main__":
    unittest.main()
