"""Optional local Docker execution backend (explicit opt-in only).

Enforces:
  - Explicit ``backend="local-docker"`` selection (never default, never fallback).
  - One verified local Docker socket for the probe, launch, and cleanup.
  - Immutable image digest pinning (``@sha256:<64 hex>``).
  - Allowlisted disposable workspace staging (refuses host home mounts, native
    credential stores, controller sockets, symlinks, and digest mismatches).
  - Separate explicit container auth grant passed via an isolated ``0o600``
    ``--env-file`` outside the mounted workspace (never ``-e KEY`` host env
    forwarding, never values in argv/logs, never copies host credentials).
  - Bounded wall-clock, memory, CPU, PID, and output limits.
  - Explicit cancellation, ``try/finally`` container removal and exact
    ``docker inspect`` absence verification, and honest lifecycle disclosure.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable, Mapping, Sequence
import uuid

from .errors import CodeSenseiError
from .execution_modes import (
    LifecycleOutcome,
    base_disclosure,
    build_lifecycle_outcome,
    redact_secrets,
    refuse,
    select_execution_mode,
)
from .paths import contained_path, safe_relative
from .process import ProcessBoundaryError, ProcessResult, minimal_environment, run_bounded
from .validation import digest, screen_sensitive

_IMAGE_DIGEST_RE = re.compile(r"^[a-z0-9][a-z0-9._/:+-]*@sha256:[a-f0-9]{64}$")
_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
_SAFE_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")

_DOCKER_CONTEXT_ENV = ("HOME", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY")
_DOCKER_CONTEXT_FORMAT = "[{{json .Name}},{{json .Endpoints.docker.Host}}]"

_FORBIDDEN_HOST_ENV = frozenset({
    "HOME",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "SSH_AUTH_SOCK",
    "DOCKER_HOST",
    "DOCKER_CERT_PATH",
    "DOCKER_CONFIG",
    "KUBECONFIG",
})

_FORBIDDEN_PATH_TOKENS = (
    "docker.sock",
    "podman.sock",
    "ssh_auth_sock",
    ".ssh",
    ".aws",
    ".gnupg",
    ".docker",
    ".codex",
    ".claude",
    ".code-sensei",
    ".config/gcloud",
    "keychain",
    "credentials.json",
    "auth.json",
)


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


def validate_image_digest(image: str) -> str:
    """Require an immutable ``repo@sha256:<64 hex>`` image reference."""
    if not isinstance(image, str) or not _IMAGE_DIGEST_RE.fullmatch(image):
        refuse(
            "execution_backend_invalid",
            "Local Docker requires an image pinned by immutable @sha256:<64-hex> digest (mutable tags are rejected).",
        )
    return image


def _reject_forbidden_mount_or_path(raw: str, *, label: str) -> None:
    lowered = raw.replace("\\", "/").lower()
    if lowered.startswith("~") or lowered.startswith("/users/") or lowered.startswith("/home/") or lowered == "/root" or lowered.startswith("/root/"):
        refuse(
            "execution_isolation_unavailable",
            f"Refusing {label}: host home directories may not be mounted or staged into Docker.",
        )
    if lowered.endswith(".sock") or "/var/run/" in lowered:
        refuse(
            "execution_isolation_unavailable",
            f"Refusing {label}: controller sockets may not be mounted or staged into Docker.",
        )
    for token in _FORBIDDEN_PATH_TOKENS:
        if token in lowered:
            refuse(
                "execution_isolation_unavailable",
                f"Refusing {label}: native credential store or protected path is forbidden.",
            )


@dataclass(frozen=True, slots=True)
class StagedInput:
    """Allowlisted repository-relative file reference with integrity pin."""

    path: str
    expected_sha256: str
    max_bytes: int = 1024 * 1024

    def __post_init__(self) -> None:
        _reject_forbidden_mount_or_path(self.path, label="staged input")
        safe_relative(self.path)
        if not isinstance(self.expected_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", self.expected_sha256):
            refuse("execution_backend_invalid", "Staged input requires an exact lowercase SHA-256 hex digest.")
        if type(self.max_bytes) is not int or not 1 <= self.max_bytes <= 16 * 1024 * 1024:
            refuse("execution_backend_invalid", "Staged input max_bytes must be a positive bounded integer.")


@dataclass(frozen=True, slots=True)
class ContainerAuthGrant:
    """Explicit, non-host-copied authentication grant for a container task."""

    grant_id: str
    backend: str
    image_digest: str
    auth_lane: str
    owner: str
    expires_at: str
    credential_sharing_from_host: bool = False
    revoked: bool = False
    env_bindings: Mapping[str, str] = field(default_factory=dict)

    def validate(self, *, expected_image_digest: str, now_utc: datetime | None = None) -> None:
        if self.backend != "local-docker":
            refuse("execution_auth_missing", "Container auth grant backend does not match 'local-docker'.")
        if self.credential_sharing_from_host:
            refuse(
                "execution_auth_missing",
                "Copying host credentials into Docker containers is forbidden; supply a separate container auth grant.",
            )
        if not self.grant_id or not self.auth_lane or not self.owner:
            refuse("execution_auth_missing", "Container auth grant requires grant_id, auth_lane, and owner.")
        if self.revoked:
            refuse("execution_auth_missing", "Container auth grant has been revoked.")
        if self.image_digest != expected_image_digest:
            refuse("execution_auth_missing", "Container auth grant is not bound to the requested image digest.")
        expires = _parse_utc(self.expires_at, "expires_at")
        current = datetime.now(timezone.utc) if now_utc is None else now_utc
        if current >= expires:
            refuse("execution_auth_missing", "Container auth grant has expired.")
        for key, value in self.env_bindings.items():
            if not _SAFE_ENV_NAME_RE.fullmatch(key) or key in _FORBIDDEN_HOST_ENV:
                refuse(
                    "execution_secret_detected",
                    "Container auth grant env binding name is invalid or attempts to forward a forbidden host credential.",
                )
            if not isinstance(value, str) or any(ch in value for ch in ("\n", "\r", "\0")):
                refuse(
                    "execution_secret_detected",
                    "Container auth grant env binding value must be single-line text without NUL bytes.",
                )

    def redacted_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "backend": self.backend,
            "image_digest": self.image_digest,
            "auth_lane": self.auth_lane,
            "owner": self.owner,
            "expires_at": self.expires_at,
            "credential_sharing_from_host": self.credential_sharing_from_host,
            "revoked": self.revoked,
            "env_binding_keys": sorted(self.env_bindings.keys()),
        }


@dataclass(frozen=True, slots=True)
class DockerTaskSpec:
    """Explicit opt-in task specification for a local Docker container."""

    image: str
    cli_name: str
    cli_version: str
    command: tuple[str, ...]
    inputs: tuple[StagedInput, ...]
    timeout_seconds: int = 60
    max_output_bytes: int = 1024 * 1024
    memory_limit: str = "512m"
    cpus: str = "1.0"
    pids_limit: int = 64
    network_mode: str = "none"
    read_only_rootfs: bool = True
    workspace_writable: bool = False
    extra_mounts: tuple[str, ...] = ()
    backend: str = "local-docker"
    min_cli_version: str | None = None

    def __post_init__(self) -> None:
        if self.backend != "local-docker":
            refuse("execution_backend_invalid", "DockerTaskSpec requires backend='local-docker'.")
        validate_image_digest(self.image)
        if not self.command or any(not isinstance(part, str) or "\0" in part for part in self.command):
            refuse("execution_backend_invalid", "Docker task command must be a non-empty tuple of strings.")
        if type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= 1440:
            refuse("execution_backend_invalid", "timeout_seconds must be an integer between 1 and 1440.")
        if type(self.max_output_bytes) is not int or not 1 <= self.max_output_bytes <= 64 * 1024 * 1024:
            refuse("execution_backend_invalid", "max_output_bytes must be a positive bounded integer.")
        if type(self.pids_limit) is not int or not 4 <= self.pids_limit <= 4096:
            refuse("execution_backend_invalid", "pids_limit must be an integer between 4 and 4096.")
        if self.network_mode not in {"none", "bridge"}:
            refuse("execution_isolation_unavailable", "Unsupported container network mode (host network is forbidden).")
        if self.extra_mounts:
            for mount in self.extra_mounts:
                _reject_forbidden_mount_or_path(mount, label="extra mount")
            refuse(
                "execution_isolation_unavailable",
                "Arbitrary host mounts are not allowed; use allowlisted inputs only.",
            )
        seen: set[str] = set()
        for item in self.inputs:
            if item.path in seen:
                refuse("execution_backend_invalid", "Duplicate staged input path is not allowed.")
            seen.add(item.path)


@dataclass(frozen=True, slots=True)
class DockerRunResult:
    """Bounded result and honest disclosure for a local Docker task."""

    invocation_id: str
    container_name: str
    image_digest: str
    cli_name: str
    cli_version: str
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    output_bytes: int
    output_limited: bool
    staged_files: tuple[str, ...]
    auth_grant_id: str
    cleanup_confirmed: bool
    lifecycle: LifecycleOutcome
    docker_version: str | None
    platform: str | None
    disclosure: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["staged_files"] = list(self.staged_files)
        payload["lifecycle"] = self.lifecycle.to_dict()
        return payload


def stage_allowlisted_inputs(
    source_root: str | Path,
    inputs: Sequence[StagedInput],
    dest_dir: str | Path,
    *,
    writable: bool = False,
) -> tuple[str, ...]:
    """Copy only allowlisted, hash-verified regular files into a private staging dir."""
    root = Path(source_root).resolve(strict=True)
    dest = Path(dest_dir)
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(dest, 0o700)

    staged: list[str] = []
    seen: set[str] = set()
    for item in inputs:
        if item.path in seen:
            refuse("execution_backend_invalid", "Duplicate staged input path is not allowed.")
        seen.add(item.path)
        source_file = contained_path(root, item.path)
        info = source_file.lstat()
        if not stat.S_ISREG(info.st_mode):
            refuse("execution_isolation_unavailable", "Only regular files may be staged into Docker.")
        if info.st_size > item.max_bytes:
            refuse("execution_backend_invalid", "Staged input exceeds its declared max_bytes limit.")
        data = source_file.read_bytes()
        if len(data) > item.max_bytes:
            refuse("execution_backend_invalid", "Staged input exceeds its declared max_bytes limit.")
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != item.expected_sha256:
            refuse("execution_backend_invalid", "Staged input SHA-256 digest does not match the pinned manifest.")
        target = dest / item.path
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(data)
        os.chmod(target, 0o600 if writable else 0o400)
        staged.append(item.path)
    return tuple(staged)


def write_private_env_file(env_bindings: Mapping[str, str], env_dir: str | Path) -> Path:
    """Write explicit container grant env bindings to a private 0o600 env file.

    Using ``--env-file`` prevents ``docker run -e KEY`` from forwarding a
    same-named variable from the host docker client environment AND keeps
    secret values out of argv and process lists.
    """
    target_dir = Path(env_dir)
    target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(target_dir, 0o700)
    env_file = target_dir / "container.env"
    lines: list[str] = []
    for key in sorted(env_bindings.keys()):
        if not _SAFE_ENV_NAME_RE.fullmatch(key) or key in _FORBIDDEN_HOST_ENV:
            refuse("execution_secret_detected", "Refusing to write forbidden host credential env var.")
        value = env_bindings[key]
        if not isinstance(value, str) or any(ch in value for ch in ("\n", "\r", "\0")):
            refuse("execution_secret_detected", "Container env binding value must be single-line text without NUL bytes.")
        lines.append(f"{key}={value}\n")
    fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, "".join(lines).encode("utf-8"))
    finally:
        os.close(fd)
    return env_file


def build_docker_run_argv(
    spec: DockerTaskSpec,
    *,
    staging_dir: str | Path,
    container_name: str,
    auth_grant: ContainerAuthGrant,
    env_file: str | Path | None = None,
    docker_bin: str = "docker",
) -> list[str]:
    """Construct a hardened, digest-pinned ``docker run`` invocation."""
    validate_image_digest(spec.image)
    if not _SAFE_NAME_RE.fullmatch(container_name):
        refuse("execution_backend_invalid", "Invalid container name.")
    screen_sensitive(list(spec.command))
    mount_mode = "rw" if spec.workspace_writable else "ro"
    staging_str = str(Path(staging_dir).resolve(strict=True))
    argv = [
        docker_bin,
        "run",
        "--rm",
        "--init",
        "--name", container_name,
        "--network", spec.network_mode,
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", str(spec.pids_limit),
        "--memory", spec.memory_limit,
        "--cpus", spec.cpus,
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "-v", f"{staging_str}:/workspace:{mount_mode}",
        "-w", "/workspace",
    ]
    if spec.read_only_rootfs:
        argv.append("--read-only")
    if auth_grant.env_bindings:
        if env_file is None:
            refuse(
                "execution_auth_missing",
                "Container env bindings require an explicit private --env-file (host -e forwarding is forbidden).",
            )
        argv.extend(["--env-file", str(Path(env_file).resolve(strict=True))])
    argv.append(spec.image)
    argv.extend(spec.command)
    return argv


@dataclass(frozen=True, slots=True)
class _DockerEndpoint:
    context: str
    configured_host: str
    host: str
    device: int
    inode: int
    changed_ns: int

    def argv(self, docker_bin: str, *args: str) -> list[str]:
        return [docker_bin, "--host", self.host, *args]


def _approved_docker_sockets() -> set[Path]:
    if sys.platform not in {"darwin", "linux"}:
        return set()
    import pwd

    uid = os.getuid()
    if sys.platform == "darwin":
        approved = {Path("/private/var/run/docker.sock")}
    else:
        approved = {Path("/run/docker.sock"), Path("/var/run/docker.sock"), Path(f"/run/user/{uid}/docker.sock")}
    try:
        home = Path(pwd.getpwuid(uid).pw_dir)
        if not home.is_absolute():
            return approved
        home = home.resolve(strict=True)
    except (KeyError, OSError, RuntimeError):
        return approved
    approved.add(home / ".docker/run/docker.sock")
    if sys.platform == "linux":
        approved.add(home / ".docker/desktop/docker.sock")
    return approved


def _resolve_docker_endpoint(docker_bin: str) -> _DockerEndpoint:
    # Inspect selection locally with Docker's own context precedence. Daemon
    # commands use an explicit host and never receive these environment variables.
    context_env = minimal_environment()
    for name in _DOCKER_CONTEXT_ENV:
        value = os.environ.get(name)
        if value is not None:
            context_env[name] = value
    try:
        proc = subprocess.run(
            [docker_bin, "context", "inspect", "--format", _DOCKER_CONTEXT_FORMAT],
            env=context_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        selection = json.loads(proc.stdout) if proc.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, ValueError):
        selection = None
    if not isinstance(selection, list) or len(selection) != 2 or not all(isinstance(value, str) and value for value in selection):
        refuse("execution_isolation_unavailable", "Unable to determine the effective Docker context and endpoint.")

    context, configured_host = selection
    if not configured_host.startswith("unix:///"):
        refuse("execution_destination_unapproved", "Local Docker requires an approved local Unix socket.")
    try:
        socket_path = Path(configured_host.removeprefix("unix://")).resolve(strict=True)
        if socket_path not in _approved_docker_sockets():
            refuse("execution_destination_unapproved", "Local Docker requires an approved local Unix socket.")
        info = socket_path.lstat()
    except (OSError, RuntimeError, ValueError):
        refuse("execution_isolation_unavailable", "Unable to verify the selected local Docker socket.")
    if not stat.S_ISSOCK(info.st_mode):
        refuse("execution_isolation_unavailable", "The selected Docker endpoint is not a Unix socket.")
    return _DockerEndpoint(context, configured_host, f"unix://{socket_path}", info.st_dev, info.st_ino, info.st_ctime_ns)


def _require_same_endpoint(docker_bin: str, endpoint: _DockerEndpoint) -> None:
    if _resolve_docker_endpoint(docker_bin) != endpoint:
        refuse("execution_isolation_unavailable", "The selected Docker context or socket changed during the operation.")


def _run_docker_command(docker_bin: str, endpoint: _DockerEndpoint, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        endpoint.argv(docker_bin, *args),
        env=minimal_environment(),
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


class LocalDockerBackend:
    """Optional local Docker backend with strict pre-launch checks and cleanup."""

    def __init__(self, *, docker_bin: str | None = None) -> None:
        self._docker_bin = docker_bin

    def _resolve_docker_bin(self) -> str:
        candidate = shutil.which(self._docker_bin or "docker")
        if not candidate:
            refuse(
                "execution_isolation_unavailable",
                "Docker executable is unavailable on this host; refusing silent fallback to direct-local.",
            )
        return str(Path(candidate).absolute())

    def probe(self) -> dict[str, Any]:
        """Inspect local Docker daemon version and platform without launching a task."""
        docker_bin = self._resolve_docker_bin()
        endpoint = _resolve_docker_endpoint(docker_bin)
        version, platform_str = self._probe_daemon(docker_bin, endpoint)
        return {"docker_bin": docker_bin, "version": version, "platform": platform_str, "endpoint": asdict(endpoint)}

    @staticmethod
    def _probe_daemon(docker_bin: str, endpoint: _DockerEndpoint) -> tuple[str, str]:
        try:
            proc = _run_docker_command(
                docker_bin, endpoint, "version", "--format", "{{.Server.Version}}|{{.Server.Os}}/{{.Server.Arch}}"
            )
        except (OSError, subprocess.SubprocessError, UnicodeError):
            refuse(
                "execution_isolation_unavailable",
                "Unable to communicate with local Docker daemon; refusing silent fallback to direct-local.",
            )
        if proc.returncode != 0 or "|" not in proc.stdout:
            refuse(
                "execution_isolation_unavailable",
                "Local Docker daemon is not ready; refusing silent fallback to direct-local.",
            )
        version, platform_str = proc.stdout.strip().split("|", 1)
        _require_same_endpoint(docker_bin, endpoint)
        return version, platform_str

    def run(
        self,
        spec: DockerTaskSpec,
        *,
        source_root: str | Path,
        auth_grant: ContainerAuthGrant | None,
        secrets: Sequence[str | bytes] = (),
        cancel_requested: Callable[[], bool] | None = None,
        now_utc: datetime | None = None,
        runner: Callable[..., ProcessResult] | None = None,
        docker_probe: dict[str, Any] | None = None,
    ) -> DockerRunResult:
        """Execute a bounded task inside an isolated local Docker container."""
        select_execution_mode(
            cli_name=spec.cli_name,
            cli_version=spec.cli_version,
            backend="local-docker",
            image_digest=spec.image,
            min_cli_version=spec.min_cli_version,
        )
        if auth_grant is None:
            refuse(
                "execution_auth_missing",
                "Local Docker execution requires a separate explicit ContainerAuthGrant; host credentials are never copied.",
            )
        auth_grant.validate(expected_image_digest=spec.image, now_utc=now_utc)

        docker_bin = self._resolve_docker_bin()
        endpoint = _resolve_docker_endpoint(docker_bin)
        if docker_probe is not None and (
            docker_probe.get("docker_bin") != docker_bin or docker_probe.get("endpoint") != asdict(endpoint)
        ):
            refuse("execution_isolation_unavailable", "The prior Docker probe does not match the selected Docker endpoint.")
        docker_version, docker_platform = self._probe_daemon(docker_bin, endpoint)

        invocation_id = str(uuid.uuid4())
        container_name = f"cs-exec-{invocation_id[:12]}"
        staging_root = Path(tempfile.mkdtemp(prefix="cs-docker-stage-"))
        env_root: Path | None = None
        launch_attempted = False
        cleanup_attempted = False
        cleanup_confirmed = False
        all_secrets = tuple(secrets) + tuple(auth_grant.env_bindings.values())

        try:
            staged_files = stage_allowlisted_inputs(source_root, spec.inputs, staging_root, writable=spec.workspace_writable)
            env_file: Path | None = None
            if auth_grant.env_bindings:
                env_root = Path(tempfile.mkdtemp(prefix="cs-docker-env-"))
                env_file = write_private_env_file(auth_grant.env_bindings, env_root)
            argv = build_docker_run_argv(
                spec,
                staging_dir=staging_root,
                container_name=container_name,
                auth_grant=auth_grant,
                env_file=env_file,
                docker_bin=docker_bin,
            )
            # Clean host environment strictly; grant bindings enter ONLY via --env-file.
            env = dict(minimal_environment())

            exec_fn = run_bounded if runner is None else runner
            _require_same_endpoint(docker_bin, endpoint)
            launch_attempted = True
            try:
                proc_result = exec_fn(
                    endpoint.argv(docker_bin, *argv[1:]),
                    cwd=staging_root,
                    timeout_seconds=spec.timeout_seconds,
                    max_output_bytes=spec.max_output_bytes,
                    env=env,
                    cancel_requested=cancel_requested,
                    secrets=all_secrets,
                )
            except ProcessBoundaryError as exc:
                cleanup_attempted = True
                cleanup_confirmed = self._force_remove_container(docker_bin, endpoint, container_name)
                refuse(
                    exc.code or "execution_cessation_unknown",
                    "Docker client invocation failed at the process boundary; container cleanup attempted.",
                    exit_code=5 if (not cleanup_confirmed or exc.effect_outcome == "uncertain") else 3,
                    effect_outcome="uncertain" if (not cleanup_confirmed or exc.effect_outcome == "uncertain") else exc.effect_outcome,
                    recovery=[{
                        "action": "verify_container_absent",
                        "container_name": container_name,
                        "cleanup_confirmed": cleanup_confirmed,
                    }],
                )

            cleanup_attempted = True
            if proc_result.timed_out or proc_result.cancelled or not proc_result.termination_confirmed:
                cleanup_confirmed = self._force_remove_container(docker_bin, endpoint, container_name)
            else:
                cleanup_confirmed = self._confirm_container_absent(docker_bin, endpoint, container_name)

            # Host docker CLI exit + container inspect absence do NOT prove
            # in-container forked-descendant cessation unless a container-internal
            # PR_SET_CHILD_SUBREAPER witness is threaded separately.
            lifecycle = build_lifecycle_outcome(
                proc_result,
                remote_provider_settlement="not_applicable",
                platform_name="linux" if docker_platform.startswith("linux") else None,
                in_container_cessation_proven=False,
            )
            if not cleanup_confirmed:
                lifecycle = LifecycleOutcome(
                    direct_child_exit=lifecycle.direct_child_exit,
                    direct_child_exit_code=lifecycle.direct_child_exit_code,
                    process_group_cessation=lifecycle.process_group_cessation,
                    descendant_cessation="unknown",
                    remote_provider_settlement="not_applicable",
                    lifetime_backend=lifecycle.lifetime_backend,
                    fork_observed=lifecycle.fork_observed,
                    timed_out=lifecycle.timed_out,
                    cancelled=lifecycle.cancelled,
                    output_limited=lifecycle.output_limited,
                    lease_held=True,
                    workspace_reusable=False,
                    replay_allowed=False,
                    reason="container_cleanup_unconfirmed",
                    disclosure=lifecycle.disclosure,
                )

            stdout = redact_secrets(proc_result.stdout.decode("utf-8", "replace"), secrets=all_secrets)
            stderr = redact_secrets(proc_result.stderr.decode("utf-8", "replace"), secrets=all_secrets)

            return DockerRunResult(
                invocation_id=invocation_id,
                container_name=container_name,
                image_digest=spec.image,
                cli_name=spec.cli_name,
                cli_version=spec.cli_version,
                exit_code=proc_result.exit_code,
                stdout=stdout,
                stderr=stderr,
                duration_ms=proc_result.duration_ms,
                output_bytes=proc_result.output_bytes,
                output_limited=proc_result.output_limited,
                staged_files=staged_files,
                auth_grant_id=auth_grant.grant_id,
                cleanup_confirmed=cleanup_confirmed,
                lifecycle=lifecycle,
                docker_version=docker_version,
                platform=docker_platform,
                disclosure=base_disclosure() | {
                    "host_credentials_copied": False,
                    "host_env_forwarded_by_name": False,
                    "host_home_mounted": False,
                    "controller_socket_mounted": False,
                    "silent_fallback_used": False,
                    "in_container_cessation_proven": False,
                    "candidate_sha256": digest({
                        "invocation_id": invocation_id,
                        "image_digest": spec.image,
                        "stdout_sha256": digest(stdout),
                        "exit_code": proc_result.exit_code,
                    }),
                },
            )
        finally:
            if launch_attempted and not cleanup_attempted:
                self._force_remove_container(docker_bin, endpoint, container_name)
            shutil.rmtree(staging_root, ignore_errors=True)
            if env_root is not None:
                shutil.rmtree(env_root, ignore_errors=True)

    @staticmethod
    def _force_remove_container(docker_bin: str, endpoint: _DockerEndpoint, container_name: str) -> bool:
        if not isinstance(container_name, str) or not _SAFE_NAME_RE.fullmatch(container_name):
            return False
        try:
            _require_same_endpoint(docker_bin, endpoint)
            _run_docker_command(docker_bin, endpoint, "rm", "-f", container_name)
        except (CodeSenseiError, OSError, subprocess.SubprocessError, UnicodeError):
            return False
        return LocalDockerBackend._confirm_container_absent(docker_bin, endpoint, container_name)

    @staticmethod
    def _confirm_container_absent(docker_bin: str, endpoint: _DockerEndpoint, container_name: str) -> bool:
        """Use exact ``docker inspect`` rather than substring ``docker ps --filter``."""
        if not isinstance(container_name, str) or not _SAFE_NAME_RE.fullmatch(container_name):
            return False
        try:
            _require_same_endpoint(docker_bin, endpoint)
            proc = _run_docker_command(docker_bin, endpoint, "inspect", "--type", "container", container_name)
            _require_same_endpoint(docker_bin, endpoint)
        except (CodeSenseiError, OSError, subprocess.SubprocessError, UnicodeError):
            return False
        if proc.returncode == 0:
            # Exact container still exists.
            return False
        err = (proc.stderr or "").lower()
        out = (proc.stdout or "").strip()
        target = f"no such container: {container_name.lower()}"
        return (out in {"", "[]"}) and (target in err)
