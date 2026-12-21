"""Tests for remote Docker backend contract and parallel multi-job isolation."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import tempfile
import threading
import unittest

from code_sensei.docker_backend import StagedInput
from code_sensei.errors import CodeSenseiError
from code_sensei.remote_backend import (
    RemoteAuthGrant,
    RemoteDockerBackend,
    RemoteHostPolicy,
    RemoteJobSpec,
)

_PINNED_DIGEST = "python@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704"
_NOW = datetime(2026, 12, 21, 8, 0, 0, tzinfo=timezone.utc)
_ISSUED = "2026-12-21T07:00:00Z"
_EXPIRES = "2026-12-22T07:00:00Z"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _grant(job_id: str, host_id: str = "host-approved-1", **overrides) -> RemoteAuthGrant:
    base = dict(
        grant_id=f"rgrant-{job_id}",
        host_id=host_id,
        job_id=job_id,
        owner="operator-test",
        scopes=frozenset({"docker:run"}),
        issued_at=_ISSUED,
        expires_at=_EXPIRES,
        revoked=False,
    )
    base.update(overrides)
    return RemoteAuthGrant(**base)


class RemoteBackendTests(unittest.TestCase):
    def setUp(self):
        self.backend = RemoteDockerBackend(RemoteHostPolicy(approved_hosts=frozenset({"host-approved-1"})))

    def tearDown(self):
        self.backend.close()

    def test_parallel_jobs_cannot_access_siblings_or_controller_state(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            file_a = root / "a.txt"
            file_b = root / "b.txt"
            file_a.write_bytes(b"payload-a")
            file_b.write_bytes(b"payload-b")

            spec_a = RemoteJobSpec(
                job_id="job-a",
                host_id="host-approved-1",
                image=_PINNED_DIGEST,
                cli_name="codex",
                cli_version="1.0.0",
                inputs=(StagedInput(path="a.txt", expected_sha256=_sha(b"payload-a")),),
                secret_env={"JOB_SECRET": "secret-a-value-12345"},
            )
            spec_b = RemoteJobSpec(
                job_id="job-b",
                host_id="host-approved-1",
                image=_PINNED_DIGEST,
                cli_name="codex",
                cli_version="1.0.0",
                inputs=(StagedInput(path="b.txt", expected_sha256=_sha(b"payload-b")),),
                secret_env={"JOB_SECRET": "secret-b-value-67890"},
            )
            barrier = threading.Barrier(2)

            def worker(sandbox, is_cancelled):
                barrier.wait(timeout=5)
                # Controller state must be blocked.
                with self.assertRaises(CodeSenseiError) as ctx:
                    sandbox.probe_cross_access(sandbox.controller_root / "secret.db")
                self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")

                # Sibling workspace/session must be blocked.
                for other_id, other_root in sandbox.all_job_roots.items():
                    if other_id != sandbox.job_id:
                        with self.assertRaises(CodeSenseiError) as ctx:
                            sandbox.probe_cross_access(other_root / "workspace")
                        self.assertEqual(ctx.exception.code, "execution_isolation_unavailable")

                own_file = "a.txt" if sandbox.job_id == "job-a" else "b.txt"
                content = sandbox.read_workspace_file(own_file)
                return content + b" " + sandbox.secret_values["JOB_SECRET"].encode()

            with ThreadPoolExecutor(max_workers=2) as pool:
                fa = pool.submit(
                    self.backend.run_job, spec_a, source_root=root, auth_grant=_grant("job-a"),
                    worker_fn=worker, now_utc=_NOW,
                )
                fb = pool.submit(
                    self.backend.run_job, spec_b, source_root=root, auth_grant=_grant("job-b"),
                    worker_fn=worker, now_utc=_NOW,
                )
                res_a, res_b = fa.result(), fb.result()

        for res, expected_payload, secret in (
            (res_a, "payload-a", "secret-a-value-12345"),
            (res_b, "payload-b", "secret-b-value-67890"),
        ):
            self.assertEqual(res.status, "completed")
            self.assertEqual(res.cleanup_state, "cleaned")
            self.assertIn(expected_payload, res.output)
            self.assertNotIn(secret, res.output)
            self.assertIn("[REDACTED]", res.output)
            self.assertEqual(res.lifecycle.remote_provider_settlement, "settled")
            self.assertFalse(res.disclosure["live_remote_deployment"])
            self.assertFalse(res.disclosure["delivery_authorized"])
            self.assertIsNone(res.disclosure["publication"])
            self.assertEqual(res.disclosure["fabricated_passes"], 0)
            self.assertIn("not proof of privacy", res.operator_visibility_disclosure)

    def test_unapproved_host_and_bad_auth_refuse_pre_dispatch(self):
        with self.assertRaises(CodeSenseiError) as ctx:
            RemoteJobSpec(
                job_id="../../escape",
                host_id="host-approved-1",
                image=_PINNED_DIGEST,
                cli_name="codex",
                cli_version="1.0.0",
                inputs=(),
            )
        self.assertEqual(ctx.exception.code, "execution_backend_invalid")

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "ok.txt").write_bytes(b"ok")
            spec = RemoteJobSpec(
                job_id="job-bad",
                host_id="host-unapproved",
                image=_PINNED_DIGEST,
                cli_name="codex",
                cli_version="1.0.0",
                inputs=(StagedInput(path="ok.txt", expected_sha256=_sha(b"ok")),),
            )
            with self.assertRaises(CodeSenseiError) as ctx:
                self.backend.run_job(
                    spec, source_root=root, auth_grant=_grant("job-bad", host_id="host-unapproved"),
                    worker_fn=lambda s, c: b"never", now_utc=_NOW,
                )
            self.assertEqual(ctx.exception.code, "execution_destination_unapproved")

            good_spec = RemoteJobSpec(
                job_id="job-auth",
                host_id="host-approved-1",
                image=_PINNED_DIGEST,
                cli_name="codex",
                cli_version="1.0.0",
                inputs=(StagedInput(path="ok.txt", expected_sha256=_sha(b"ok")),),
            )
            for bad_grant in (
                None,
                _grant("job-auth", revoked=True),
                _grant("job-auth", expires_at="2026-12-21T07:30:00Z"),
                _grant("wrong-job-id"),
                _grant("job-auth", scopes=frozenset({"other:scope"})),
            ):
                with self.assertRaises(CodeSenseiError) as ctx:
                    self.backend.run_job(
                        good_spec, source_root=root, auth_grant=bad_grant,
                        worker_fn=lambda s, c: b"never", now_utc=_NOW,
                    )
                self.assertEqual(ctx.exception.code, "execution_auth_missing")

    def test_cancellation_bounded_output_and_cleanup_on_failure_and_interrupt(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "ok.txt").write_bytes(b"ok")
            spec = RemoteJobSpec(
                job_id="job-ops",
                host_id="host-approved-1",
                image=_PINNED_DIGEST,
                cli_name="codex",
                cli_version="1.0.0",
                inputs=(StagedInput(path="ok.txt", expected_sha256=_sha(b"ok")),),
                max_output_bytes=10,
            )

            # Bounded output truncation
            res_trunc = self.backend.run_job(
                spec, source_root=root, auth_grant=_grant("job-ops"),
                worker_fn=lambda s, c: b"0123456789ABCDEFGH", now_utc=_NOW,
            )
            self.assertEqual(res_trunc.output, "0123456789")
            self.assertTrue(res_trunc.output_truncated)
            self.assertEqual(res_trunc.cleanup_state, "cleaned")

            # Cancellation
            ev = threading.Event()
            ev.set()
            res_cancel = self.backend.run_job(
                spec, source_root=root, auth_grant=_grant("job-ops"),
                worker_fn=lambda s, c: b"never", cancel_event=ev, now_utc=_NOW,
            )
            self.assertEqual(res_cancel.status, "cancelled")
            self.assertTrue(res_cancel.lifecycle.cancelled)
            self.assertEqual(res_cancel.cleanup_state, "cleaned")

            # Failure cleanup
            def boom(s, c):
                raise RuntimeError("worker crashed")

            res_fail = self.backend.run_job(
                spec, source_root=root, auth_grant=_grant("job-ops"),
                worker_fn=boom, now_utc=_NOW,
            )
            self.assertEqual(res_fail.status, "failed")
            self.assertEqual(res_fail.cleanup_state, "cleaned")

            # Interruption cleanup holds lease honestly (unsettled)
            def interrupt(s, c):
                raise KeyboardInterrupt()

            res_int = self.backend.run_job(
                spec, source_root=root, auth_grant=_grant("job-ops"),
                worker_fn=interrupt, now_utc=_NOW,
            )
            self.assertEqual(res_int.status, "interrupted")
            self.assertEqual(res_int.cleanup_state, "cleaned")
            self.assertEqual(res_int.lifecycle.remote_provider_settlement, "unsettled")
            self.assertTrue(res_int.lifecycle.lease_held)

    def test_mid_run_cancellation_and_timeout_bound_blocking_workers(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "ok.txt").write_bytes(b"ok")

            # Mid-run cancellation interrupts wait loop promptly.
            cancel_ev = threading.Event()
            started_ev = threading.Event()
            release_ev = threading.Event()

            def blocking_worker(s, is_cancelled):
                started_ev.set()
                release_ev.wait(timeout=5)
                return b"late"

            spec_cancel = RemoteJobSpec(
                job_id="job-cancel-live",
                host_id="host-approved-1",
                image=_PINNED_DIGEST,
                cli_name="codex",
                cli_version="1.0.0",
                inputs=(StagedInput(path="ok.txt", expected_sha256=_sha(b"ok")),),
                timeout_seconds=10,
            )
            timer = threading.Timer(0.05, cancel_ev.set)
            timer.start()
            try:
                res_c = self.backend.run_job(
                    spec_cancel, source_root=root, auth_grant=_grant("job-cancel-live"),
                    worker_fn=blocking_worker, cancel_event=cancel_ev, now_utc=_NOW,
                )
            finally:
                timer.cancel()
                release_ev.set()
            self.assertTrue(started_ev.is_set())
            self.assertEqual(res_c.status, "cancelled")
            self.assertTrue(res_c.lifecycle.cancelled)
            self.assertEqual(res_c.lifecycle.remote_provider_settlement, "unsettled")
            self.assertTrue(res_c.lifecycle.lease_held)
            self.assertEqual(res_c.cleanup_state, "quarantined_worker_alive")

            # Mid-run timeout bounds a blocking worker promptly.
            release_ev2 = threading.Event()
            spec_to = RemoteJobSpec(
                job_id="job-timeout-live",
                host_id="host-approved-1",
                image=_PINNED_DIGEST,
                cli_name="codex",
                cli_version="1.0.0",
                inputs=(StagedInput(path="ok.txt", expected_sha256=_sha(b"ok")),),
                timeout_seconds=0.1,
            )
            try:
                res_to = self.backend.run_job(
                    spec_to, source_root=root, auth_grant=_grant("job-timeout-live"),
                    worker_fn=lambda s, c: (release_ev2.wait(timeout=5), b"too-late")[1],
                    now_utc=_NOW,
                )
            finally:
                release_ev2.set()
            self.assertEqual(res_to.status, "timed_out")
            self.assertTrue(res_to.lifecycle.timed_out)
            self.assertEqual(res_to.lifecycle.remote_provider_settlement, "unsettled")
            self.assertTrue(res_to.lifecycle.lease_held)
            self.assertEqual(res_to.cleanup_state, "quarantined_worker_alive")


if __name__ == "__main__":
    unittest.main()
