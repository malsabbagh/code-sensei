"""Opt-in remote Docker backend contract and multi-job isolation harness.

Issue #30 does NOT authorize live remote infrastructure deployment, service
creation, or remote credential grants. This module provides:
  - Strict pre-dispatch admission (approved host allowlist, digest-pinned image,
    allowlist-only input transmission, scoped/expiring/revocable auth grant).
  - Explicit disclosure of remote host/operator visibility (Docker alone is not
    proof of privacy).
  - A deterministic multi-job isolation harness proving parallel jobs cannot
    access each other's workspaces, sessions, secrets, or controller state.
  - Bounded runtime enforcement: worker execution runs on a supervised daemon
    thread with active deadline and cancellation polling; if a worker blocks
    past deadline or cancellation, settlement is honestly marked ``unsettled``
    and the lease remains held.
  - Explicit cleanup verification after success, failure, and interruption.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import uuid

from .docker_backend import StagedInput, validate_image_digest
from .execution_modes import (
    LifecycleOutcome,
    base_disclosure,
    redact_secrets,
    refuse,
    select_execution_mode,
)
from .paths import contained_path
from .validation import digest, screen_sensitive


_SAFE_JOB_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SAFE_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")


def _parse_utc(value: str, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        refuse("execution_auth_missing", f"{field_name} must be an ISO-8601 UTC timestamp ending in Z.")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        refuse("execution_auth_missing", f"{field_name} is not a valid ISO-8601 UTC timestamp.")
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        refuse("execution_auth_missing", f"{field_name} must use UTC offset zero.")
    return parsed


@dataclass(frozen=True, slots=True)
class RemoteHostPolicy:
    """Operator-approved remote host allowlist and operator-visibility disclosure."""

    approved_hosts: frozenset[str]
    operator_visibility_disclosure: str = (
        "The remote host operator can inspect container metadata, mounted staging files, and runtime output; "
        "selecting Docker alone is not proof of privacy."
    )


@dataclass(frozen=True, slots=True)
class RemoteAuthGrant:
    """Scoped, expiring, revocable authorization for a single remote job."""

    grant_id: str
    host_id: str
    job_id: str
    owner: str
    scopes: frozenset[str]
    issued_at: str
    expires_at: str
    revoked: bool = False

    def validate(
        self,
        *,
        expected_host_id: str,
        expected_job_id: str,
        required_scope: str = "docker:run",
        now_utc: datetime | None = None,
    ) -> None:
        if not self.grant_id or not self.owner:
            refuse("execution_auth_missing", "Remote auth grant requires grant_id and owner.")
        if self.revoked:
            refuse("execution_auth_missing", "Remote auth grant has been revoked.")
        if self.host_id != expected_host_id:
            refuse("execution_destination_unapproved", "Remote auth grant host_id does not match the target host.")
        if self.job_id != expected_job_id:
            refuse("execution_auth_missing", "Remote auth grant job_id does not match the dispatched job.")
        if required_scope not in self.scopes:
            refuse("execution_auth_missing", "Remote auth grant lacks the required job scope.")
        issued = _parse_utc(self.issued_at, "issued_at")
        expires = _parse_utc(self.expires_at, "expires_at")
        if expires <= issued:
            refuse("execution_auth_missing", "Remote auth grant expires_at must be strictly after issued_at.")
        current = datetime.now(timezone.utc) if now_utc is None else now_utc
        if current >= expires:
            refuse("execution_auth_missing", "Remote auth grant has expired.")


@dataclass(frozen=True, slots=True)
class RemoteJobSpec:
    """Allowlisted remote Docker job specification."""

    job_id: str
    host_id: str
    image: str
    cli_name: str
    cli_version: str
    inputs: tuple[StagedInput, ...]
    max_output_bytes: int = 65536
    timeout_seconds: int | float = 60
    secret_env: Mapping[str, str] = field(default_factory=dict)
    backend: str = "remote-docker"

    def __post_init__(self) -> None:
        if self.backend != "remote-docker":
            refuse("execution_backend_invalid", "RemoteJobSpec requires backend='remote-docker'.")
        if not isinstance(self.job_id, str) or not _SAFE_JOB_ID_RE.fullmatch(self.job_id):
            refuse("execution_backend_invalid", "Remote job_id must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ (path separators forbidden).")
        validate_image_digest(self.image)
        for key, value in self.secret_env.items():
            if not isinstance(key, str) or not _SAFE_ENV_NAME_RE.fullmatch(key) or not isinstance(value, str):
                refuse("execution_secret_detected", "Remote secret_env requires valid env var names and string values.")
        if type(self.max_output_bytes) is not int or not 1 <= self.max_output_bytes <= 16 * 1024 * 1024:
            refuse("execution_backend_invalid", "max_output_bytes must be a positive bounded integer.")
        if not isinstance(self.timeout_seconds, (int, float)) or isinstance(self.timeout_seconds, bool) or not 0 < self.timeout_seconds <= 1440:
            refuse("execution_backend_invalid", "timeout_seconds must be a positive number up to 1440.")
        seen: set[str] = set()
        for item in self.inputs:
            if item.path in seen:
                refuse("execution_backend_invalid", "Duplicate input path in remote job manifest.")
            seen.add(item.path)


@dataclass(slots=True)
class RemoteJobSandbox:
    """Per-job isolated sandbox rooted under the harness temp root."""

    job_id: str
    root: Path
    workspace_dir: Path
    session_dir: Path
    controller_root: Path
    transmitted_files: tuple[str, ...]
    secret_values: dict[str, str]
    all_job_roots: Mapping[str, Path]

    def read_workspace_file(self, relative_path: str) -> bytes:
        target = contained_path(self.workspace_dir, relative_path)
        return target.read_bytes()

    def write_session_marker(self, name: str, data: bytes) -> Path:
        target = contained_path(self.session_dir, name)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(data)
        os.chmod(target, 0o600)
        return target

    def probe_cross_access(self, target_path: str | Path) -> None:
        """Guard simulating strict per-job namespace isolation inside the harness."""
        candidate = Path(target_path).resolve(strict=False)
        if candidate.is_relative_to(self.controller_root.resolve(strict=False)):
            refuse(
                "execution_isolation_unavailable",
                "Remote job attempted to access controller state; blocked by isolation boundary.",
            )
        for other_id, other_root in self.all_job_roots.items():
            if other_id != self.job_id and candidate.is_relative_to(other_root.resolve(strict=False)):
                refuse(
                    "execution_isolation_unavailable",
                    "Remote job attempted to access a sibling job's workspace, session, or secrets.",
                )
        if not candidate.is_relative_to(self.root.resolve(strict=False)):
            refuse(
                "execution_isolation_unavailable",
                "Remote job attempted to escape its isolated job root.",
            )


@dataclass(frozen=True, slots=True)
class RemoteJobResult:
    """Result record for a remote Docker contract/harness execution."""

    job_id: str
    host_id: str
    image_digest: str
    auth_grant_id: str
    status: str
    transmitted_files: tuple[str, ...]
    output: str
    output_bytes: int
    output_truncated: bool
    cleanup_state: str
    lifecycle: LifecycleOutcome
    operator_visibility_disclosure: str
    disclosure: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["transmitted_files"] = list(self.transmitted_files)
        payload["lifecycle"] = self.lifecycle.to_dict()
        return payload


class RemoteDockerBackend:
    """Remote Docker backend contract and parallel multi-job isolation harness."""

    def __init__(self, host_policy: RemoteHostPolicy) -> None:
        self._host_policy = host_policy
        self._lock = threading.Lock()
        self._harness_root = Path(tempfile.mkdtemp(prefix="cs-remote-harness-"))
        self._controller_root = self._harness_root / "controller-state"
        self._controller_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._job_roots: dict[str, Path] = {}
        self._job_sessions: dict[str, Path] = {}

    @property
    def controller_root(self) -> Path:
        return self._controller_root

    def close(self) -> None:
        shutil.rmtree(self._harness_root, ignore_errors=True)

    def _stage_manifest(self, source_root: str | Path, inputs: Sequence[StagedInput], dest_dir: Path) -> tuple[str, ...]:
        root = Path(source_root).resolve(strict=True)
        dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        transmitted: list[str] = []
        for item in inputs:
            # contained_path rejects symlink components along the relative path.
            src = contained_path(root, item.path)
            info = src.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                refuse("execution_isolation_unavailable", "Only regular non-symlink files may be transmitted to a remote job.")
            if info.st_size > item.max_bytes:
                refuse("execution_backend_invalid", "Remote job input exceeds declared max_bytes limit.")
            data = src.read_bytes()
            if hashlib.sha256(data).hexdigest() != item.expected_sha256:
                refuse("execution_backend_invalid", "Remote job input SHA-256 digest mismatch.")
            screen_sensitive({"path": item.path, "content": data.decode("utf-8", "replace")})
            target = dest_dir / item.path
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes(data)
            os.chmod(target, 0o400)
            transmitted.append(item.path)
        return tuple(transmitted)

    def run_job(
        self,
        spec: RemoteJobSpec,
        *,
        source_root: str | Path,
        auth_grant: RemoteAuthGrant | None,
        worker_fn: Callable[[RemoteJobSandbox, Callable[[], bool]], bytes],
        cancel_event: threading.Event | None = None,
        now_utc: datetime | None = None,
    ) -> RemoteJobResult:
        """Validate, isolate, execute with bounded wait/cancel, collect output, and clean up."""
        select_execution_mode(
            cli_name=spec.cli_name,
            cli_version=spec.cli_version,
            backend="remote-docker",
            image_digest=spec.image,
            destination=spec.host_id,
        )
        if spec.host_id not in self._host_policy.approved_hosts:
            refuse(
                "execution_destination_unapproved",
                "Remote Docker host is not in the approved destination allowlist.",
            )
        if auth_grant is None:
            refuse(
                "execution_auth_missing",
                "Remote Docker execution requires a scoped, expiring RemoteAuthGrant.",
            )
        auth_grant.validate(
            expected_host_id=spec.host_id,
            expected_job_id=spec.job_id,
            now_utc=now_utc,
        )

        job_root = self._harness_root / f"job-{spec.job_id}-{uuid.uuid4().hex[:8]}"
        if not job_root.resolve(strict=False).is_relative_to(self._harness_root.resolve(strict=False)):
            refuse("execution_isolation_unavailable", "Remote job root escaped harness root.")
        workspace_dir = job_root / "workspace"
        session_dir = job_root / "session"
        job_root.mkdir(mode=0o700, parents=True, exist_ok=False)
        session_dir.mkdir(mode=0o700, parents=True, exist_ok=False)

        with self._lock:
            self._job_roots[spec.job_id] = job_root
            self._job_sessions[spec.job_id] = session_dir
            roots_snapshot = dict(self._job_roots)

        def is_cancelled() -> bool:
            return cancel_event is not None and cancel_event.is_set()

        all_secrets = tuple(spec.secret_env.values())
        raw_output = b""
        status = "failed"
        cancelled = False
        timed_out = False
        settlement = "unknown"
        cleanup_state = "cleanup_failed"
        transmitted: tuple[str, ...] = ()
        worker_still_alive = False
        quarantine_state = {"defer_cleanup": False, "thread_exited": False, "cleanup_started": False, "cleanup_result": "cleanup_failed"}
        deadline = time.monotonic() + spec.timeout_seconds

        def _cleanup_job_dir() -> str:
            with self._lock:
                if quarantine_state["cleanup_started"]:
                    return quarantine_state["cleanup_result"]
                quarantine_state["cleanup_started"] = True
            try:
                if job_root.exists():
                    shutil.rmtree(job_root)
                ok = (not job_root.exists() and not session_dir.exists())
                res = "cleaned" if ok else "cleanup_failed"
            except OSError:
                res = "cleanup_failed"
            finally:
                with self._lock:
                    quarantine_state["cleanup_result"] = res
                    self._job_roots.pop(spec.job_id, None)
                    self._job_sessions.pop(spec.job_id, None)
            return res

        try:
            transmitted = self._stage_manifest(source_root, spec.inputs, workspace_dir)
            sandbox = RemoteJobSandbox(
                job_id=spec.job_id,
                root=job_root,
                workspace_dir=workspace_dir,
                session_dir=session_dir,
                controller_root=self._controller_root,
                transmitted_files=transmitted,
                secret_values=dict(spec.secret_env),
                all_job_roots=roots_snapshot,
            )
            if is_cancelled():
                cancelled = True
                status = "cancelled"
                settlement = "settled"
            else:
                outcome_box: dict[str, Any] = {}
                done = threading.Event()

                def _target() -> None:
                    try:
                        outcome_box["result"] = worker_fn(sandbox, is_cancelled)
                    except BaseException as exc:  # noqa: BLE001
                        outcome_box["exc"] = exc
                    finally:
                        with self._lock:
                            quarantine_state["thread_exited"] = True
                            should_clean = quarantine_state["defer_cleanup"]
                        done.set()
                        if should_clean:
                            _cleanup_job_dir()

                worker_thread = threading.Thread(target=_target, name=f"cs-remote-{spec.job_id}", daemon=True)
                worker_thread.start()

                while not done.is_set():
                    if is_cancelled():
                        cancelled = True
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break
                    done.wait(timeout=min(0.02, remaining))

                if not done.is_set():
                    # Worker did not finish before deadline or cancellation; give it a
                    # short grace join so cooperative workers exit before sampling.
                    worker_thread.join(timeout=0.05 if cancelled else 0.0)
                    worker_still_alive = worker_thread.is_alive()
                    status = "cancelled" if cancelled else "timed_out"
                    settlement = "unsettled" if worker_still_alive else "settled"
                else:
                    worker_thread.join(timeout=0.1)
                    if "exc" in outcome_box:
                        exc = outcome_box["exc"]
                        if isinstance(exc, KeyboardInterrupt):
                            cancelled = True
                            status = "interrupted"
                            settlement = "unsettled"
                        else:
                            status = "failed"
                            settlement = "settled"
                    else:
                        result_bytes = outcome_box["result"]
                        raw_output = result_bytes if isinstance(result_bytes, bytes) else bytes(result_bytes)
                        status = "completed"
                        settlement = "settled"
        finally:
            if worker_still_alive:
                # Never delete a workspace while a daemon worker thread may still
                # read/write it; quarantine until _target finishes and cleans up.
                with self._lock:
                    if quarantine_state["thread_exited"]:
                        clean_now = True
                    else:
                        quarantine_state["defer_cleanup"] = True
                        clean_now = False
                cleanup_state = _cleanup_job_dir() if clean_now else "quarantined_worker_alive"
            else:
                cleanup_state = _cleanup_job_dir()

        truncated = len(raw_output) > spec.max_output_bytes
        bounded = raw_output[:spec.max_output_bytes]
        text = redact_secrets(bounded.decode("utf-8", "replace"), secrets=all_secrets)
        lease_held = worker_still_alive or (cleanup_state != "cleaned") or (settlement in {"unsettled", "unknown"})

        lifecycle = LifecycleOutcome(
            direct_child_exit="exited_zero" if status == "completed" else ("not_started" if status == "cancelled" and not transmitted else "unknown"),
            direct_child_exit_code=0 if status == "completed" else None,
            process_group_cessation="confirmed" if (cleanup_state == "cleaned" and not worker_still_alive) else "unconfirmed",
            descendant_cessation="unknown",
            remote_provider_settlement=settlement,  # type: ignore[arg-type]
            lifetime_backend="remote-docker-harness",
            fork_observed=False,
            timed_out=timed_out,
            cancelled=cancelled,
            output_limited=truncated,
            lease_held=lease_held,
            workspace_reusable=not lease_held,
            replay_allowed=not lease_held,
            reason=None if not lease_held else f"remote_{status}_or_cleanup_incomplete",
            disclosure=base_disclosure() | {"support_tier": "contract_and_isolated_harness"},
        )

        return RemoteJobResult(
            job_id=spec.job_id,
            host_id=spec.host_id,
            image_digest=spec.image,
            auth_grant_id=auth_grant.grant_id,
            status=status,
            transmitted_files=transmitted,
            output=text,
            output_bytes=len(bounded),
            output_truncated=truncated,
            cleanup_state=cleanup_state,
            lifecycle=lifecycle,
            operator_visibility_disclosure=self._host_policy.operator_visibility_disclosure,
            disclosure=base_disclosure() | {
                "live_remote_deployment": False,
                "support_tier": "contract_and_isolated_harness",
                "output_sha256": digest(text),
            },
        )
