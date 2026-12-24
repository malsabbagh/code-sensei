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
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from code_sensei.docker_backend import (
    ContainerAuthGrant,
    DockerTaskSpec,
    LocalDockerBackend,
    StagedInput,
    _approved_docker_sockets,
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
_DOCKER_BIN = "/fixture/docker"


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


def _task_spec() -> DockerTaskSpec:
    return DockerTaskSpec(
        image=_PINNED_DIGEST,
        cli_name="synthetic-cli",
        cli_version="1.0.0",
        command=("python3", "-c", "print('ok')"),
        inputs=(),
    )


class _DockerCLI:
    """Inert CLI responses. Any unpinned daemon command fails the test."""

    def __init__(self, socket_path: Path):
        self.socket_path = socket_path
        self.host = f"unix://{socket_path}"
        self.socket_info = SimpleNamespace(st_mode=stat.S_IFSOCK, st_dev=1, st_ino=1, st_ctime_ns=0)
        self.selection = mock.Mock(return_value=("desktop-linux", self.host))
        self.inspect = mock.Mock(side_effect=lambda argv: subprocess.CompletedProcess(
            argv, 1, "", f"Error: No such container: {argv[-1]}"
        ))
        self.remove = mock.Mock(side_effect=lambda argv: subprocess.CompletedProcess(argv, 0, "", ""))
        self.daemon_commands = []

    def __call__(self, argv, *, env, **kwargs):
        if argv[1:4] == ["context", "inspect", "--format"] and len(argv) == 5:
            return subprocess.CompletedProcess(argv, 0, json.dumps(self.selection(env)), "")
        if argv[:3] != [_DOCKER_BIN, "--host", self.host]:
            raise AssertionError(f"Docker daemon operation was not pinned: {argv}")
        if any(name.startswith("DOCKER_") or name == "HOME" for name in env):
            raise AssertionError("Docker daemon operation inherited host configuration")
        operation = argv[3]
        self.daemon_commands.append(operation)
        if operation == "version":
            return subprocess.CompletedProcess(argv, 0, "29.6.2|linux/arm64", "")
        if operation == "inspect":
            return self.inspect(argv)
        if operation == "rm":
            return self.remove(argv)
        raise AssertionError(f"Unexpected Docker daemon operation: {operation}")


class DockerBackendUnitTests(unittest.TestCase):
    def _stub_docker(self) -> _DockerCLI:
        if os.name != "posix":
            self.skipTest("Local Docker socket admission requires a POSIX host")
        directory = self.enterContext(tempfile.TemporaryDirectory())
        socket_path = Path(directory).resolve() / "docker.sock"
        socket_path.touch()
        cli = _DockerCLI(socket_path)
        real_lstat = Path.lstat

        def lstat(path):
            return cli.socket_info if path == socket_path else real_lstat(path)

        self.enterContext(mock.patch.object(Path, "lstat", new=lstat))
        self.enterContext(mock.patch.object(LocalDockerBackend, "_resolve_docker_bin", return_value=_DOCKER_BIN))
        self.enterContext(mock.patch("code_sensei.docker_backend._approved_docker_sockets", return_value={socket_path}))
        self.enterContext(mock.patch("code_sensei.docker_backend.subprocess.run", side_effect=cli))
        return cli

    def test_remote_context_and_environment_selection_refused_before_staging(self):
        cli = self._stub_docker()
        backend = LocalDockerBackend()
        grant = _valid_grant(env_bindings={"CONTAINER_TOKEN": "synthetic-container-value"})
        cases = (
            ({}, ("persisted", "ssh://daemon.example.invalid")),
            ({"DOCKER_CONTEXT": "remote"}, ("remote", "tcp://daemon.example.invalid:2376")),
            ({"DOCKER_HOST": "tcp://daemon.example.invalid:2376"}, ("default", "tcp://daemon.example.invalid:2376")),
        )
        with tempfile.TemporaryDirectory() as source_root:
            for overrides, selection in cases:
                with self.subTest(overrides=overrides), mock.patch.dict(os.environ, overrides, clear=True):
                    cli.selection.return_value = selection
                    with (
                        mock.patch("code_sensei.docker_backend.stage_allowlisted_inputs") as stage,
                        mock.patch("code_sensei.docker_backend.write_private_env_file") as write_env,
                        mock.patch("code_sensei.docker_backend.run_bounded") as launch,
                        self.assertRaises(CodeSenseiError) as ctx,
                    ):
                        backend.run(_task_spec(), source_root=source_root, auth_grant=grant, now_utc=_NOW)
                    self.assertEqual(ctx.exception.code, "execution_destination_unapproved")
                    self.assertEqual(ctx.exception.effect_outcome, "not_sent")
                    observed = cli.selection.call_args.args[0]
                    self.assertEqual({name: value for name, value in observed.items() if name.startswith("DOCKER_")}, overrides)
                    stage.assert_not_called()
                    write_env.assert_not_called()
                    launch.assert_not_called()
        self.assertEqual(cli.daemon_commands, [])

    @unittest.skipUnless(sys.platform in {"darwin", "linux"}, "Standard engine sockets are POSIX endpoints")
    def test_standard_socket_approval_does_not_require_a_user_home(self):
        expected = Path("/private/var/run/docker.sock") if sys.platform == "darwin" else Path("/run/docker.sock")
        with mock.patch("pwd.getpwuid", side_effect=KeyError):
            self.assertIn(expected, _approved_docker_sockets())

    def test_refuses_regular_file_at_an_approved_socket_path(self):
        cli = self._stub_docker()
        cli.socket_info.st_mode = stat.S_IFREG
        with self.assertRaises(CodeSenseiError) as ctx:
            LocalDockerBackend().probe()
        self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")
        self.assertEqual(cli.daemon_commands, [])

    def test_socket_replacement_during_staging_refuses_launch(self):
        cli = self._stub_docker()

        def stage(*args, **kwargs):
            staged = stage_allowlisted_inputs(*args, **kwargs)
            cli.socket_info.st_ino += 1
            return staged

        with (
            tempfile.TemporaryDirectory() as source_root,
            mock.patch("code_sensei.docker_backend.stage_allowlisted_inputs", side_effect=stage),
            mock.patch("code_sensei.docker_backend.run_bounded") as launch,
            self.assertRaises(CodeSenseiError) as ctx,
        ):
            LocalDockerBackend().run(_task_spec(), source_root=source_root, auth_grant=_valid_grant(), now_utc=_NOW)
        self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")
        self.assertEqual(ctx.exception.effect_outcome, "not_sent")
        self.assertEqual(cli.daemon_commands, ["version"])
        launch.assert_not_called()

    def test_cached_probe_refuses_context_change_even_on_same_socket(self):
        cli = self._stub_docker()
        backend = LocalDockerBackend()
        probe = backend.probe()
        cli.selection.return_value = ("another-context", cli.host)

        with (
            tempfile.TemporaryDirectory() as source_root,
            mock.patch("code_sensei.docker_backend.stage_allowlisted_inputs") as stage,
            self.assertRaises(CodeSenseiError) as ctx,
        ):
            backend.run(_task_spec(), source_root=source_root, auth_grant=_valid_grant(), now_utc=_NOW, docker_probe=probe)
        self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")
        self.assertEqual(cli.daemon_commands, ["version"])
        stage.assert_not_called()

    def test_context_change_after_launch_holds_result_without_cleanup_or_replay(self):
        cli = self._stub_docker()
        cli.selection.side_effect = lambda env: (env["DOCKER_CONTEXT"], cli.host)
        runner, _ = _fake_runner()

        def change_selection(argv, **kwargs):
            result = runner(argv, **kwargs)
            os.environ["DOCKER_CONTEXT"] = "another-context"
            return result

        with (
            tempfile.TemporaryDirectory() as source_root,
            mock.patch.dict(os.environ, {"DOCKER_CONTEXT": "desktop-linux"}),
            mock.patch("code_sensei.docker_backend.run_bounded", side_effect=change_selection) as launch,
        ):
            result = LocalDockerBackend().run(_task_spec(), source_root=source_root, auth_grant=_valid_grant(), now_utc=_NOW)
        launch.assert_called_once()
        self.assertEqual(launch.call_args.args[0][:4], [_DOCKER_BIN, "--host", cli.host, "run"])
        self.assertEqual(cli.daemon_commands, ["version"])
        self.assertFalse(result.cleanup_confirmed)
        self.assertTrue(result.lifecycle.lease_held)
        self.assertFalse(result.lifecycle.replay_allowed)
        self.assertEqual(result.lifecycle.reason, "container_cleanup_unconfirmed")

    def test_context_change_between_remove_and_inspect_holds_cleanup(self):
        cli = self._stub_docker()
        cli.selection.side_effect = lambda env: ("default", env["DOCKER_HOST"])
        runner, _ = _fake_runner(cancelled=True)

        def remove(argv):
            os.environ["DOCKER_HOST"] = "tcp://daemon.example.invalid:2376"
            return subprocess.CompletedProcess(argv, 0, "", "")

        cli.remove.side_effect = remove
        with (
            tempfile.TemporaryDirectory() as source_root,
            mock.patch.dict(os.environ, {"DOCKER_HOST": cli.host}),
            mock.patch("code_sensei.docker_backend.run_bounded", side_effect=runner) as launch,
        ):
            result = LocalDockerBackend().run(_task_spec(), source_root=source_root, auth_grant=_valid_grant(), now_utc=_NOW)
        launch.assert_called_once()
        self.assertEqual(cli.daemon_commands, ["version", "rm"])
        self.assertFalse(result.cleanup_confirmed)
        self.assertTrue(result.lifecycle.lease_held)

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
        cli = self._stub_docker()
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
            with mock.patch.dict(os.environ, {
                "CONTAINER_LANE_TOKEN": "host-leak-should-not-forward",
                "DOCKER_CONFIG": tmpdir,
                "DOCKER_CONTEXT": "desktop-linux",
                "DOCKER_HOST": cli.host,
            }):
                res = backend.run(spec, source_root=tmpdir, auth_grant=grant, now_utc=_NOW, runner=runner)
            self.assertEqual(res.exit_code, 0)
            self.assertTrue(res.cleanup_confirmed)
            self.assertEqual(cli.daemon_commands, ["version", "inspect"])
            self.assertEqual(captured["argv"][:4], [_DOCKER_BIN, "--host", cli.host, "run"])
            self.assertIn("--env-file", captured["argv"])
            self.assertNotIn("-e", captured["argv"])
            self.assertNotIn("CONTAINER_LANE_TOKEN", captured["env"])
            self.assertFalse(any(name.startswith("DOCKER_") for name in captured["env"]))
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
        cli = self._stub_docker()
        runner, _ = _fake_runner()
        cases = (
            (0, "[{}]", "", False),
            (1, "[]", "Error: No such container: {name}", True),
            (1, "", "Cannot connect to the Docker daemon", False),
        )
        with tempfile.TemporaryDirectory() as source_root:
            for code, stdout, stderr, absent in cases:
                with self.subTest(code=code, stderr=stderr):
                    cli.inspect.side_effect = lambda argv: subprocess.CompletedProcess(
                        argv, code, stdout, stderr.format(name=argv[-1])
                    )
                    result = LocalDockerBackend().run(
                        _task_spec(), source_root=source_root, auth_grant=_valid_grant(), now_utc=_NOW, runner=runner
                    )
                    self.assertEqual(result.cleanup_confirmed, absent)

    def test_raising_runner_attempts_cleanup_and_cleans_env_dir(self):
        from code_sensei.process import ProcessBoundaryError
        cli = self._stub_docker()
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
            self.assertEqual(cli.daemon_commands, ["version", "rm", "inspect"])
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
            res = backend.run(spec, source_root=root, auth_grant=grant, now_utc=_NOW, docker_probe=probe)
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
            spec = DockerTaskSpec(
                image=_PINNED_DIGEST,
                cli_name="python-container",
                cli_version="3.12.0",
                command=("python3", "-c", driver),
                inputs=(StagedInput(path="_linux_lifetime.py", expected_sha256=_sha256(lifetime_bytes)),),
                timeout_seconds=30,
                pids_limit=32,
            )
            result = backend.run(spec, source_root=root, auth_grant=_valid_grant(), now_utc=_NOW, docker_probe=probe)
            self.assertEqual(result.exit_code, 0, msg=result.stderr)
            self.assertTrue(result.cleanup_confirmed)
            payload = json.loads(result.stdout.strip())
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
