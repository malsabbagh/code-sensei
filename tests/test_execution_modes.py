"""Tests for default local execution, lifecycle honesty, and negative refusals."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from code_sensei import cli
from code_sensei.errors import CodeSenseiError
from code_sensei.execution_modes import (
    DEFAULT_BACKEND,
    LifecycleOutcome,
    WorkspaceLease,
    build_lifecycle_outcome,
    capability_matrix,
    reap_descendants_linux_subreaper,
    redact_secrets,
    require_compatible_cli_version,
    run_direct_local,
    select_execution_mode,
)
from code_sensei.process import ProcessReceipt, ProcessResult


def _synthetic_result(
    *,
    exit_code: int | None = 0,
    termination_confirmed: bool = True,
    group_termination_confirmed: bool = True,
    unaccounted_descendants: bool = False,
    lifetime_backend: str = "darwin-kqueue-no-fork",
    protocol_error: str | None = None,
) -> ProcessResult:
    return ProcessResult(
        exit_code=exit_code,
        stdout=b"ok",
        stderr=b"",
        timed_out=False,
        cancelled=False,
        termination_confirmed=termination_confirmed,
        group_termination_confirmed=group_termination_confirmed,
        output_limited=False,
        receipt=ProcessReceipt(
            invocation_id="inv-1",
            pid=1234,
            pgid=1234,
            supervisor_pid=100,
            started_unix_ms=1700000000000,
            executable_sha256="a" * 64,
        ),
        duration_ms=10,
        output_bytes=2,
        lifetime_backend=lifetime_backend,
        unaccounted_descendants=unaccounted_descendants,
        protocol_error=protocol_error,
    )


class ExecutionModeTests(unittest.TestCase):
    def test_default_selection_is_direct_local_without_docker_or_new_auth(self):
        sel = select_execution_mode(cli_name="codex", cli_version="1.2.0")
        self.assertEqual(sel.backend, DEFAULT_BACKEND)
        self.assertEqual(sel.backend, "direct-local")
        self.assertFalse(sel.requires_docker)
        self.assertFalse(sel.requires_new_auth)
        self.assertFalse(sel.session_sharing_enabled)
        self.assertFalse(sel.global_settings_modified)
        self.assertFalse(sel.disclosure["delivery_authorized"])
        self.assertIsNone(sel.disclosure["publication"])
        self.assertEqual(sel.disclosure["fabricated_passes"], 0)

    def test_direct_local_happy_path_and_secret_redaction(self):
        secret = "synthetic-local-secret-value-9988"
        with tempfile.TemporaryDirectory() as tmpdir:
            lease = WorkspaceLease(lease_id="lease-1", workspace_path=tmpdir)
            # Known secret literals in argv must refuse pre-launch.
            with self.assertRaises(CodeSenseiError) as ctx:
                run_direct_local(
                    [sys.executable, "-c", f"print('{secret}')"],
                    cwd=tmpdir,
                    cli_name="synthetic-cli",
                    cli_version="1.0.0",
                    secrets=[secret],
                    workspace_lease=lease,
                )
            self.assertEqual(ctx.exception.code, "execution_secret_detected")

            # Passing via stdin succeeds and output is redacted.
            result = run_direct_local(
                [sys.executable, "-c", "import sys; print('hello ' + sys.stdin.read())"],
                cwd=tmpdir,
                cli_name="synthetic-cli",
                cli_version="1.0.0",
                min_cli_version="1.0.0",
                stdin=secret.encode("utf-8"),
                secrets=[secret],
                workspace_lease=lease,
            )
        self.assertEqual(result.exit_code, 0)
        self.assertIn("hello", result.stdout)
        self.assertNotIn(secret, result.stdout)
        self.assertIn("[REDACTED]", result.stdout)
        self.assertEqual(result.lifecycle.direct_child_exit, "exited_zero")
        self.assertEqual(result.lifecycle.remote_provider_settlement, "not_applicable")
        self.assertFalse(result.disclosure["docker_used"])
        self.assertFalse(result.disclosure["new_credentials_required"])
        self.assertFalse(result.disclosure["delivery_authorized"])
        self.assertIsNone(result.disclosure["publication"])
        self.assertEqual(result.disclosure["fabricated_passes"], 0)

    def test_darwin_forked_descendant_reports_unknown_and_holds_lease(self):
        proc = _synthetic_result(
            exit_code=0,
            termination_confirmed=False,
            group_termination_confirmed=True,
            unaccounted_descendants=True,
            lifetime_backend="darwin-kqueue-no-fork",
        )
        outcome = build_lifecycle_outcome(proc, platform_name="darwin")
        self.assertEqual(outcome.direct_child_exit, "exited_zero")
        self.assertEqual(outcome.process_group_cessation, "confirmed")
        self.assertEqual(outcome.descendant_cessation, "unknown")
        self.assertEqual(outcome.remote_provider_settlement, "not_applicable")
        self.assertTrue(outcome.lease_held)
        self.assertFalse(outcome.workspace_reusable)
        self.assertFalse(outcome.replay_allowed)

        lease = WorkspaceLease(lease_id="lease-fork", workspace_path="/synthetic/ws")
        lease.acquire("inv-1")
        lease.finish(outcome)
        self.assertEqual(lease.state, "held_unknown_cessation")

        with self.assertRaises(CodeSenseiError) as ctx:
            lease.acquire("inv-2")
        self.assertEqual(ctx.exception.code, "execution_cessation_unknown")

    def test_darwin_no_fork_still_reports_unknown_and_holds_lease(self):
        proc = _synthetic_result(
            exit_code=0,
            termination_confirmed=True,
            group_termination_confirmed=True,
            unaccounted_descendants=False,
            lifetime_backend="darwin-kqueue-no-fork",
        )
        outcome = build_lifecycle_outcome(proc, fork_observed=False, platform_name="darwin")
        self.assertEqual(outcome.direct_child_exit, "exited_zero")
        self.assertEqual(outcome.descendant_cessation, "unknown")
        self.assertTrue(outcome.lease_held)
        self.assertFalse(outcome.workspace_reusable)
        self.assertFalse(outcome.replay_allowed)
        self.assertEqual(outcome.reason, "darwin_no_fork_unproven")

    def test_linux_subreaper_confirmed_releases_lease(self):
        proc = _synthetic_result(
            exit_code=0,
            termination_confirmed=True,
            group_termination_confirmed=True,
            unaccounted_descendants=False,
            lifetime_backend="linux-child-subreaper",
        )
        outcome = build_lifecycle_outcome(proc, platform_name="linux")
        self.assertEqual(outcome.descendant_cessation, "confirmed")
        self.assertFalse(outcome.lease_held)
        self.assertTrue(outcome.workspace_reusable)
        self.assertTrue(outcome.replay_allowed)

    def test_real_fork_lifecycle_matches_platform_guarantee(self):
        if sys.platform == "darwin":
            program = (
                "import os, time; pid = os.fork();\n"
                "if pid == 0:\n"
                "    time.sleep(0.05); os._exit(0)\n"
                "os.waitpid(pid, 0)\n"
                "print('fork-done')\n"
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                lease = WorkspaceLease(lease_id="lease-darwin-fork", workspace_path=tmpdir)
                result = run_direct_local(
                    [sys.executable, "-c", program],
                    cwd=tmpdir,
                    cli_name="synthetic-forker",
                    cli_version="1.0.0",
                    workspace_lease=lease,
                )
                self.assertEqual(result.lifecycle.direct_child_exit, "exited_zero")
                self.assertEqual(result.lifecycle.descendant_cessation, "unknown")
                self.assertTrue(result.lifecycle.lease_held)
                self.assertFalse(result.lifecycle.workspace_reusable)
                self.assertEqual(lease.state, "held_unknown_cessation")

                with self.assertRaises(CodeSenseiError) as ctx:
                    run_direct_local(
                        [sys.executable, "-c", "print('replay')"],
                        cwd=tmpdir,
                        cli_name="synthetic-forker",
                        cli_version="1.0.0",
                        workspace_lease=lease,
                    )
                self.assertEqual(ctx.exception.code, "execution_cessation_unknown")
        elif sys.platform == "linux":
            program = (
                "import os; pid = os.fork();\n"
                "if pid == 0:\n"
                "    os._exit(0)\n"
                "os.waitpid(pid, 0)\n"
                "print('fork-reaped')\n"
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                lease = WorkspaceLease(lease_id="lease-linux-fork", workspace_path=tmpdir)
                result = run_direct_local(
                    [sys.executable, "-c", program],
                    cwd=tmpdir,
                    cli_name="synthetic-forker",
                    cli_version="1.0.0",
                    workspace_lease=lease,
                    require_subreaper=True,
                )
                self.assertEqual(result.lifecycle.direct_child_exit, "exited_zero")
                self.assertEqual(result.lifecycle.descendant_cessation, "confirmed")
                self.assertFalse(result.lifecycle.lease_held)
                self.assertTrue(result.lifecycle.workspace_reusable)
                self.assertEqual(lease.state, "released")
        else:
            # Non-Darwin/non-Linux hosts do not claim subreaper guarantees.
            proc = _synthetic_result(
                exit_code=0,
                termination_confirmed=False,
                group_termination_confirmed=True,
                unaccounted_descendants=True,
                lifetime_backend="unsupported",
            )
            outcome = build_lifecycle_outcome(proc, platform_name=sys.platform)
            self.assertEqual(outcome.descendant_cessation, "unknown")
            self.assertTrue(outcome.lease_held)

    def test_require_subreaper_refuses_on_non_linux(self):
        if sys.platform == "linux":
            with tempfile.TemporaryDirectory() as tmpdir:
                outcome = reap_descendants_linux_subreaper(
                    [sys.executable, "-c", "print('ok')"],
                    cwd=tmpdir,
                )
                self.assertEqual(outcome.descendant_cessation, "confirmed")
            return
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(CodeSenseiError) as ctx:
                reap_descendants_linux_subreaper(
                    [sys.executable, "-c", "print('ok')"],
                    cwd=tmpdir,
                )
            self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")

    def test_negative_pre_effect_refusals(self):
        with self.assertRaises(CodeSenseiError) as ctx:
            require_compatible_cli_version("codex", "0.9.0", min_version="1.0.0")
        self.assertEqual(ctx.exception.code, "execution_cli_incompatible")

        with self.assertRaises(CodeSenseiError) as ctx:
            select_execution_mode(
                cli_name="codex",
                cli_version="1.0.0",
                backend="local-docker",
                requested_fallback_backend="direct-local",
            )
        self.assertEqual(ctx.exception.code, "execution_silent_fallback_refused")

        with self.assertRaises(CodeSenseiError) as ctx:
            select_execution_mode(
                cli_name="codex",
                cli_version="1.0.0",
                session_sharing_enabled=True,
                continuation_mode="native-continuation",
                target_cli_name="claude-code",
                target_cli_version="1.0.0",
            )
        self.assertEqual(ctx.exception.code, "execution_native_continuation_unsupported")

        with self.assertRaises(CodeSenseiError) as ctx:
            select_execution_mode(
                cli_name="codex",
                cli_version="1.0.0",
                backend="remote-docker",
                destination=None,
            )
        self.assertEqual(ctx.exception.code, "execution_destination_unapproved")

        with self.assertRaises(CodeSenseiError) as ctx:
            select_execution_mode(
                cli_name="codex",
                cli_version="1.0.0",
                continuation_mode="sanitized-handoff",
                session_sharing_enabled=False,
            )
        self.assertEqual(ctx.exception.code, "execution_sharing_unauthorized")

    def test_process_boundary_error_preserves_code_and_holds_lease(self):
        from unittest import mock
        from code_sensei.process import ProcessBoundaryError
        with tempfile.TemporaryDirectory() as tmpdir:
            lease = WorkspaceLease(lease_id="lease-pbe", workspace_path=tmpdir)
            err = ProcessBoundaryError("boom", code="custom_boundary_fault", effect_outcome="uncertain")
            with mock.patch("code_sensei.execution_modes.run_bounded", side_effect=err):
                with self.assertRaises(CodeSenseiError) as ctx:
                    run_direct_local(
                        [sys.executable, "-c", "print('x')"],
                        cwd=tmpdir,
                        cli_name="synthetic-cli",
                        cli_version="1.0.0",
                        workspace_lease=lease,
                    )
            self.assertEqual(ctx.exception.code, "custom_boundary_fault")
            self.assertEqual(ctx.exception.effect_outcome, "uncertain")
            self.assertEqual(lease.state, "held_unknown_cessation")

    def test_redact_secrets_and_cli_execution_modes(self):
        redacted = redact_secrets({"msg": "Authorization: Bearer supersecretvalue123"}, secrets=["extra"])
        self.assertNotIn("supersecretvalue123", redacted["msg"])
        self.assertIn("[REDACTED]", redacted["msg"])

        mat = capability_matrix()
        self.assertEqual(mat["default_backend"], "direct-local")
        self.assertFalse(mat["session_sharing_default"])
        self.assertFalse(mat["delivery_authorized"])
        self.assertIsNone(mat["publication"])
        self.assertEqual(mat["fabricated_passes"], 0)

        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--json", "execution-modes"])
        self.assertEqual(rc, 0)
        envelope = json.loads(buf.getvalue())
        self.assertTrue(envelope["ok"])
        self.assertEqual(envelope["data"]["default_backend"], "direct-local")
        self.assertFalse(envelope["data"]["delivery_authorized"])


if __name__ == "__main__":
    unittest.main()
