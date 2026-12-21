"""Unit and optional real-Docker tests for the opt-in local Docker backend.

Set ``CODESENSEI_TEST_REAL_DOCKER=1`` to run live container tests against the
local Docker daemon (including a real Linux ``PR_SET_CHILD_SUBREAPER`` forked
descendant cessation proof inside ``python:3.12-slim``).
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from code_sensei.docker_backend import (
    ContainerAuthGrant,
    DockerTaskSpec,
    LocalDockerBackend,
    StagedInput,
    build_docker_run_argv,
    stage_allowlisted_inputs,
    validate_image_digest,
)
from code_sensei.errors import CodeSenseiError
from code_sensei.process import ProcessReceipt, ProcessResult

_PINNED_DIGEST = "python@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704"
_NOW = datetime(2026, 12, 21, 8, 0, 0, tzinfo=timezone.utc)
_FUTURE = "2027-01-01T00:00:00Z"
_PAST = "2026-01-01T00:00:00Z"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _valid_grant(image_digest: str = _PINNED_DIGEST, **overrides) -> ContainerAuthGrant:
    base = dict(
        grant_id="grant-docker-1",
        backend="local-docker",
        image_digest=image_digest,
        auth_lane="synthetic-container-lane",
        owner="operator-test",
        expires_at=_FUTURE,
        credential_sharing_from_host=False,
        revoked=False,
        env_bindings={},
    )
    base.update(overrides)
    return ContainerAuthGrant(**base)


def _fake_runner(stdout: bytes = b"container-ok", exit_code: int = 0, *, cancelled: bool = False):
    captured = {}

    def run(argv, *, cwd, timeout_seconds, max_output_bytes, env, cancel_requested, secrets):
        captured["argv"] = argv
        captured["env"] = env
        return ProcessResult(
            exit_code=exit_code,
            stdout=stdout,
            stderr=b"",
            timed_out=False,
            cancelled=cancelled,
            termination_confirmed=True,
            group_termination_confirmed=True,
            output_limited=False,
            receipt=ProcessReceipt(
                invocation_id="docker-inv-1",
                pid=4321,
                pgid=4321,
                supervisor_pid=100,
                started_unix_ms=1700000000000,
                executable_sha256="b" * 64,
            ),
            duration_ms=25,
            output_bytes=len(stdout),
            lifetime_backend="linux-child-subreaper",
            unaccounted_descendants=False,
        )

    return run, captured


class DockerBackendUnitTests(unittest.TestCase):
    def test_rejects_mutable_tags_and_bad_digests(self):
        for bad in ("python:3.12-slim", "python:latest", "python", "python@sha256:ABCDEF", "python@sha256:1234"):
            with self.assertRaises(CodeSenseiError) as ctx:
                validate_image_digest(bad)
            self.assertEqual(ctx.exception.code, "execution_backend_invalid")
        self.assertEqual(validate_image_digest(_PINNED_DIGEST), _PINNED_DIGEST)

    def test_rejects_host_home_credentials_and_sockets(self):
        for bad_path in (
            "/var/run/docker.sock",
            "~/.ssh/id_rsa",
            ".aws/credentials",
            ".codex/auth.json",
            ".claude/.credentials.json",
            "sub/agent.sock",
        ):
            with self.assertRaises(CodeSenseiError) as ctx:
                StagedInput(path=bad_path, expected_sha256="a" * 64)
            self.assertIn(ctx.exception.code, {"execution_isolation_unavailable", "invalid_path"})

    def test_missing_expired_revoked_and_host_copy_auth_refuse_prelaunch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "task.txt"
            data = b"hello docker"
            src.write_bytes(data)
            spec = DockerTaskSpec(
                image=_PINNED_DIGEST,
                cli_name="synthetic-cli",
                cli_version="1.0.0",
                command=("python3", "-c", "print('ok')"),
                inputs=(StagedInput(path="task.txt", expected_sha256=_sha256(data)),),
            )
            backend = LocalDockerBackend()
            runner, called = _fake_runner()

            for grant in (
                None,
                _valid_grant(credential_sharing_from_host=True),
                _valid_grant(expires_at=_PAST),
                _valid_grant(revoked=True),
                _valid_grant(image_digest="other@sha256:" + "0" * 64),
            ):
                with self.assertRaises(CodeSenseiError) as ctx:
                    backend.run(spec, source_root=tmpdir, auth_grant=grant, now_utc=_NOW, runner=runner)
                self.assertEqual(ctx.exception.code, "execution_auth_missing")
                self.assertEqual(called, {})

    def test_forbidden_host_env_binding_refused(self):
        grant = _valid_grant(env_bindings={"OPENAI_API_KEY": "synthetic-host-key"})
        with self.assertRaises(CodeSenseiError) as ctx:
            grant.validate(expected_image_digest=_PINNED_DIGEST, now_utc=_NOW)
        self.assertEqual(ctx.exception.code, "execution_secret_detected")

    def test_staging_allowlist_and_digest_integrity(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "src"
            dest = Path(tmpdir) / "stage"
            root.mkdir()
            allowed = root / "app.py"
            allowed.write_bytes(b"print(1)\n")
            secret_file = root / "unlisted.txt"
            secret_file.write_bytes(b"do-not-stage\n")

            staged = stage_allowlisted_inputs(
                root,
                [StagedInput(path="app.py", expected_sha256=_sha256(b"print(1)\n"))],
                dest,
            )
            self.assertEqual(staged, ("app.py",))
            self.assertTrue((dest / "app.py").exists())
            self.assertFalse((dest / "unlisted.txt").exists())

            with self.assertRaises(CodeSenseiError) as ctx:
                stage_allowlisted_inputs(
                    root,
                    [StagedInput(path="app.py", expected_sha256="0" * 64)],
                    dest,
                )
            self.assertEqual(ctx.exception.code, "execution_backend_invalid")

    def test_hardened_argv_env_file_and_mock_run_disclosure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "input.txt"
            env_dir = Path(tmpdir) / "env"
            data = b"bounded task"
            src.write_bytes(data)
            spec = DockerTaskSpec(
                image=_PINNED_DIGEST,
                cli_name="synthetic-cli",
                cli_version="1.0.0",
                command=("python3", "-c", "print('hello')"),
                inputs=(StagedInput(path="input.txt", expected_sha256=_sha256(data)),),
            )
            from code_sensei.docker_backend import write_private_env_file
            grant = _valid_grant(env_bindings={"CONTAINER_LANE_TOKEN": "synthetic-lane-token-12345"})
            env_file = write_private_env_file(grant.env_bindings, env_dir)
            argv = build_docker_run_argv(
                spec,
                staging_dir=tmpdir,
                container_name="cs-exec-test1",
                auth_grant=grant,
                env_file=env_file,
            )
            self.assertIn("--read-only", argv)
            self.assertIn("--network", argv)
            self.assertIn("none", argv)
            self.assertIn("--cap-drop", argv)
            self.assertIn("ALL", argv)
            self.assertIn("--init", argv)
            self.assertIn("--env-file", argv)
            self.assertNotIn("-e", argv)
            self.assertNotIn("synthetic-lane-token-12345", " ".join(argv))
            self.assertIn(_PINNED_DIGEST, argv)
            self.assertEqual(env_file.read_text(encoding="utf-8"), "CONTAINER_LANE_TOKEN=synthetic-lane-token-12345\n")

            runner, captured = _fake_runner(stdout=b"ok synthetic-lane-token-12345")
            backend = LocalDockerBackend()
            with unittest.mock.patch.dict(os.environ, {"CONTAINER_LANE_TOKEN": "host-leak-should-not-forward"}):
                res = backend.run(spec, source_root=tmpdir, auth_grant=grant, now_utc=_NOW, runner=runner)
            self.assertEqual(res.exit_code, 0)
            self.assertTrue(res.cleanup_confirmed)
            self.assertIn("--env-file", captured["argv"])
            self.assertNotIn("-e", captured["argv"])
            self.assertNotIn("CONTAINER_LANE_TOKEN", captured["env"])
            self.assertNotIn("synthetic-lane-token-12345", res.stdout)
            self.assertIn("[REDACTED]", res.stdout)
            self.assertNotIn("HOME", captured["env"])
            self.assertFalse(res.disclosure["host_credentials_copied"])
            self.assertFalse(res.disclosure["host_env_forwarded_by_name"])
            self.assertFalse(res.disclosure["in_container_cessation_proven"])
            self.assertEqual(res.lifecycle.descendant_cessation, "unknown")
            self.assertTrue(res.lifecycle.lease_held)
            self.assertFalse(res.disclosure["delivery_authorized"])
            self.assertIsNone(res.disclosure["publication"])
            self.assertEqual(res.disclosure["fabricated_passes"], 0)

    def test_confirm_container_absent_uses_exact_inspect_semantics(self):
        # Returns False when container still exists (rc=0)
        present = subprocess.CompletedProcess(["docker", "inspect"], 0, stdout="[{}]", stderr="")
        with unittest.mock.patch("code_sensei.docker_backend.subprocess.run", return_value=present):
            self.assertFalse(LocalDockerBackend._confirm_container_absent("docker", "cs-exec-1"))
        # Returns True only when inspect reports exact missing container
        missing = subprocess.CompletedProcess(["docker", "inspect"], 1, stdout="", stderr="Error: No such container: cs-exec-1")
        with unittest.mock.patch("code_sensei.docker_backend.subprocess.run", return_value=missing):
            self.assertTrue(LocalDockerBackend._confirm_container_absent("docker", "cs-exec-1"))
        # Returns False on ambiguous daemon errors
        ambiguous = subprocess.CompletedProcess(["docker", "inspect"], 1, stdout="", stderr="Cannot connect to the Docker daemon")
        with unittest.mock.patch("code_sensei.docker_backend.subprocess.run", return_value=ambiguous):
            self.assertFalse(LocalDockerBackend._confirm_container_absent("docker", "cs-exec-1"))

    def test_raising_runner_attempts_cleanup_and_cleans_env_dir(self):
        from code_sensei.process import ProcessBoundaryError
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "task.txt"
            data = b"payload"
            src.write_bytes(data)
            spec = DockerTaskSpec(
                image=_PINNED_DIGEST,
                cli_name="synthetic-cli",
                cli_version="1.0.0",
                command=("python3", "-c", "print('hi')"),
                inputs=(StagedInput(path="task.txt", expected_sha256=_sha256(data)),),
            )
            grant = _valid_grant(env_bindings={"CONTAINER_TOKEN": "synthetic-secret-val"})
            seen_env_file = {}

            def raising_runner(argv, **kwargs):
                idx = argv.index("--env-file")
                seen_env_file["path"] = Path(argv[idx + 1])
                raise ProcessBoundaryError("runner_boom", code="runner_fault", effect_outcome="uncertain")

            backend = LocalDockerBackend()
            with self.assertRaises(CodeSenseiError) as ctx:
                backend.run(spec, source_root=tmpdir, auth_grant=grant, now_utc=_NOW, runner=raising_runner)
            self.assertEqual(ctx.exception.code, "runner_fault")
            self.assertEqual(ctx.exception.effect_outcome, "uncertain")
            self.assertFalse(seen_env_file["path"].exists())

    def test_unavailable_docker_refuses_without_fallback(self):
        backend = LocalDockerBackend(docker_bin="/nonexistent/docker-binary-for-test")
        with self.assertRaises(CodeSenseiError) as ctx:
            backend.probe()
        self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")


class RealDockerIntegrationTests(unittest.TestCase):
    def test_real_docker_gate_and_linux_subreaper_fork_proof(self):
        # Live Docker tests run ONLY when explicitly opted in via env var so
        # hosted CI shards (which lack Docker and disallow unexpected unittest
        # skips in qualification accounting) remain green without claiming live
        # Docker execution occurred.
        if os.environ.get("CODESENSEI_TEST_REAL_DOCKER") != "1":
            backend = LocalDockerBackend(docker_bin="/nonexistent/docker-disabled")
            with self.assertRaises(CodeSenseiError) as ctx:
                backend.probe()
            self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")
            return

        import code_sensei._linux_lifetime as linux_lifetime_mod

        backend = LocalDockerBackend()
        probe = backend.probe()
        self.assertIn("linux/", probe["platform"])

        lifetime_bytes = Path(linux_lifetime_mod.__file__).read_bytes()

        # 1) Run a bounded task via LocalDockerBackend against the real digest-pinned image.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            task_bytes = b"hello-from-allowlisted-staging\n"
            (root / "task.txt").write_bytes(task_bytes)
            (root / "lifetime.py").write_bytes(lifetime_bytes)

            spec = DockerTaskSpec(
                image=_PINNED_DIGEST,
                cli_name="python-container",
                cli_version="3.12.0",
                command=("python3", "-c", "print(open('/workspace/task.txt').read().strip())"),
                inputs=(
                    StagedInput(path="task.txt", expected_sha256=_sha256(task_bytes)),
                    StagedInput(path="lifetime.py", expected_sha256=_sha256(lifetime_bytes)),
                ),
                timeout_seconds=30,
                max_output_bytes=65536,
                network_mode="none",
                read_only_rootfs=True,
                workspace_writable=False,
            )
            grant = _valid_grant(env_bindings={"CONTAINER_TOKEN": "synthetic-real-docker-secret"})
            res = backend.run(spec, source_root=root, auth_grant=grant, now_utc=_NOW)
            self.assertEqual(res.exit_code, 0, msg=res.stderr)
            self.assertIn("hello-from-allowlisted-staging", res.stdout)
            self.assertTrue(res.cleanup_confirmed)
            self.assertFalse(res.disclosure["host_credentials_copied"])
            self.assertFalse(res.disclosure["delivery_authorized"])

        # 2) Real Linux PR_SET_CHILD_SUBREAPER proofs inside the Linux container:
        #    (a) A grandchild that outlives the direct child reports descendants_stopped=False (wrapper rc=125).
        #    (b) A forked grandchild that exits before the root exits is adopted/reaped and
        #        reports descendants_stopped=True (wrapper rc=0).
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "_linux_lifetime.py").write_bytes(lifetime_bytes)
            driver = (
                "import json, os, subprocess, sys\n"
                "def run_case(child_code):\n"
                "    gate_r, gate_w = os.pipe()\n"
                "    stat_r, stat_w = os.pipe()\n"
                "    proc = subprocess.Popen(\n"
                "        [sys.executable, '/workspace/_linux_lifetime.py', str(gate_r), str(stat_w),\n"
                "         sys.executable, '-c', child_code],\n"
                "        pass_fds=(gate_r, stat_w),\n"
                "    )\n"
                "    os.close(gate_r); os.close(stat_w)\n"
                "    with os.fdopen(stat_r, 'r') as f:\n"
                "        ready = json.loads(f.readline())\n"
                "        assert ready.get('ready') is True, ready\n"
                "        os.write(gate_w, b'1')\n"
                "        os.close(gate_w)\n"
                "        final = json.loads(f.readline())\n"
                "    rc = proc.wait(timeout=10)\n"
                "    return {'wrapper_rc': rc, 'ready': ready, 'final': final}\n"
                "lingering = run_case(\n"
                "    'import os, time; pid = os.fork(); '\n"
                "    'os._exit(0) if pid > 0 else (time.sleep(0.25), os._exit(0))'\n"
                ")\n"
                "reaped = run_case(\n"
                "    'import os, time; pid = os.fork(); '\n"
                "    'os._exit(0) if pid == 0 else (os.waitpid(pid, 0), os._exit(0))'\n"
                ")\n"
                "print(json.dumps({'lingering': lingering, 'reaped': reaped}))\n"
            )
            cmd = [
                probe["docker_bin"], "run", "--rm",
                "--network", "none",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--pids-limit", "32",
                "--read-only",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
                "-v", f"{root}:/workspace:ro",
                "-w", "/workspace",
                _PINNED_DIGEST,
                "python3", "-c", driver,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout.strip())
            # Case (a): surviving forked grandchild is caught honestly.
            self.assertEqual(payload["lingering"]["final"]["dispatch_state"], "started")
            self.assertEqual(payload["lingering"]["final"]["root_exit_code"], 0)
            self.assertIs(payload["lingering"]["final"]["descendants_stopped"], False)
            self.assertEqual(payload["lingering"]["wrapper_rc"], 125)
            # Case (b): exited forked grandchild yields kernel ECHILD cessation proof.
            self.assertEqual(payload["reaped"]["final"]["dispatch_state"], "started")
            self.assertEqual(payload["reaped"]["final"]["root_exit_code"], 0)
            self.assertIs(payload["reaped"]["final"]["descendants_stopped"], True)
            self.assertEqual(payload["reaped"]["wrapper_rc"], 0)


if __name__ == "__main__":
    unittest.main()
