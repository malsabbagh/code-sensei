"""Execution-mode selection, honest lifecycle outcomes, and direct-local default.

Direct execution on the current host is always the default backend. Local
Docker, remote Docker, and session sharing require explicit opt-in and never
trigger silent fallback across backends, CLIs, models, accounts, or billing
routes.

This module enforces separate typed lifecycle facts:
  - direct_child_exit
  - process_group_cessation
  - descendant_cessation
  - remote_provider_settlement

On Linux, descendant cessation is proven via the existing PR_SET_CHILD_SUBREAPER
wrapper in ``code_sensei._linux_lifetime``. On Darwin, ``darwin-kqueue-no-fork``
cannot prove a target did not fork before kqueue attached and cannot report
child PIDs on ``NOTE_FORK``; therefore descendant cessation is honestly reported
as ``"unknown"`` on Darwin and any workspace lease remains held against unsafe
replay or workspace reuse.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
import sys
from typing import Any, Callable, Literal, Mapping, NoReturn, Sequence
import uuid

from .errors import CodeSenseiError
from .process import ProcessBoundaryError, ProcessResult, minimal_environment, run_bounded
from .validation import canonical_bytes, digest, screen_sensitive

DEFAULT_BACKEND = "direct-local"
BACKEND_KINDS = ("direct-local", "local-docker", "remote-docker")

DirectChildExit = Literal["exited_zero", "exited_nonzero", "signaled", "not_started", "unknown"]
CessationState = Literal["confirmed", "unconfirmed", "not_applicable", "unknown"]
SettlementState = Literal["settled", "unsettled", "not_applicable", "unknown"]
ContinuationMode = Literal["none", "native-continuation", "sanitized-handoff"]

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z._-]+)?$")
_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b"),
    re.compile(r"(?i)\b(?:authorization\s*:\s*bearer|(?:password|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[=:])\s*[^\s\"']{8,}"),
    re.compile(r"https?://[^\s/@:]+:[^\s/@]+@"),
)
_DISCLOSURE_BASE: dict[str, Any] = {
    "delivery_authorized": False,
    "publication": None,
    "fabricated_passes": 0,
}


def base_disclosure() -> dict[str, Any]:
    """Return a fresh copy of the mandatory non-authorizing disclosure fields."""
    return dict(_DISCLOSURE_BASE)


def refuse(
    code: str,
    message: str,
    *,
    exit_code: int = 3,
    effect_outcome: str = "not_sent",
    recovery: list[dict[str, Any]] | None = None,
) -> NoReturn:
    """Raise a typed pre-effect CodeSenseiError with safe operator text."""
    raise CodeSenseiError(
        code,
        message,
        exit_code=exit_code,
        retryable=False,
        effect_outcome=effect_outcome,
        recovery=recovery,
    )


def redact_secrets(value: Any, secrets: Sequence[str | bytes] = ()) -> Any:
    """Deterministically redact known secret patterns and explicit secret values."""
    literals = [
        item.decode("utf-8", "ignore") if isinstance(item, bytes) else item
        for item in secrets
        if item
    ]
    if isinstance(value, str):
        text = value
        for secret in sorted(set(literals), key=len, reverse=True):
            if secret:
                text = text.replace(secret, "[REDACTED]")
        for pattern in _SECRET_PATTERNS:
            text = pattern.sub("[REDACTED]", text)
        return text
    if isinstance(value, bytes):
        text = redact_secrets(value.decode("utf-8", "replace"), secrets=secrets)
        return text.encode("utf-8")
    if isinstance(value, list):
        return [redact_secrets(item, secrets=secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_secrets(item, secrets=secrets) for item in value)
    if isinstance(value, dict):
        return {str(k): redact_secrets(v, secrets=secrets) for k, v in value.items()}
    return value


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    if not isinstance(version, str):
        return None
    match = _SEMVER_RE.fullmatch(version.strip())
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def require_compatible_cli_version(
    cli_name: str,
    observed_version: str,
    *,
    min_version: str | None = None,
    max_version_exclusive: str | None = None,
    exact_version: str | None = None,
) -> tuple[int, int, int]:
    """Validate CLI version compatibility before launching any task."""
    observed = _parse_semver(observed_version)
    if observed is None:
        refuse(
            "execution_cli_incompatible",
            f"CLI '{cli_name}' reported an unrecognized version format.",
        )
    if exact_version is not None:
        expected = _parse_semver(exact_version)
        if expected is None or observed != expected:
            refuse(
                "execution_cli_incompatible",
                f"CLI '{cli_name}' version does not match the required exact pin.",
            )
    if min_version is not None:
        minimum = _parse_semver(min_version)
        if minimum is None or observed < minimum:
            refuse(
                "execution_cli_incompatible",
                f"CLI '{cli_name}' version is below the minimum supported version.",
            )
    if max_version_exclusive is not None:
        maximum = _parse_semver(max_version_exclusive)
        if maximum is None or observed >= maximum:
            refuse(
                "execution_cli_incompatible",
                f"CLI '{cli_name}' version is outside the supported upper bound.",
            )
    return observed


@dataclass(frozen=True, slots=True)
class LifecycleOutcome:
    """Distinct typed lifecycle facts; never collapse exit into cessation."""

    direct_child_exit: DirectChildExit
    direct_child_exit_code: int | None
    process_group_cessation: CessationState
    descendant_cessation: CessationState
    remote_provider_settlement: SettlementState
    lifetime_backend: str
    fork_observed: bool
    timed_out: bool
    cancelled: bool
    output_limited: bool
    lease_held: bool
    workspace_reusable: bool
    replay_allowed: bool
    reason: str | None = None
    disclosure: dict[str, Any] = field(default_factory=base_disclosure)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["disclosure"] = base_disclosure() | dict(self.disclosure)
        return payload


def _exit_classification(exit_code: int | None) -> DirectChildExit:
    if exit_code is None:
        return "unknown"
    if exit_code == 0:
        return "exited_zero"
    if exit_code < 0:
        return "signaled"
    return "exited_nonzero"


def build_lifecycle_outcome(
    result: ProcessResult,
    *,
    remote_provider_settlement: SettlementState = "not_applicable",
    fork_observed: bool | None = None,
    platform_name: str | None = None,
    in_container_cessation_proven: bool | None = None,
) -> LifecycleOutcome:
    """Project a ProcessResult into explicit, honest lifecycle guarantees."""
    plat = sys.platform if platform_name is None else platform_name
    exit_state = _exit_classification(result.exit_code)
    pg_state: CessationState = "confirmed" if result.group_termination_confirmed else "unconfirmed"
    observed_fork = bool(result.unaccounted_descendants) if fork_observed is None else bool(fork_observed)

    if in_container_cessation_proven is False:
        # Host docker CLI exit + container removal does not witness whether an
        # in-container process forked before removal completed.
        desc_state: CessationState = "unknown"
        reason: str | None = "container_descendant_cessation_unproven"
    elif plat == "linux" and result.lifetime_backend == "linux-child-subreaper":
        if result.termination_confirmed and not result.unaccounted_descendants and result.protocol_error is None:
            desc_state = "confirmed"
            reason = None
        elif result.unaccounted_descendants:
            desc_state = "unconfirmed"
            reason = "subreaper_descendants_still_alive"
        else:
            desc_state = "unknown"
            reason = result.protocol_error or "subreaper_cessation_unproven"
    elif plat == "darwin" or result.lifetime_backend == "darwin-kqueue-no-fork":
        # XNU kqueue cannot prove a target did not fork before NOTE_FORK attached
        # and reports NOTE_FORK without child PIDs (NOTE_TRACK is rejected).
        # Keep descendant cessation strictly "unknown" on Darwin until a stronger
        # OS-level witness exists.
        desc_state = "unknown"
        reason = (
            "darwin_fork_descendant_cessation_unknown"
            if (observed_fork or result.unaccounted_descendants or not result.termination_confirmed)
            else "darwin_no_fork_unproven"
        )
    else:
        desc_state = "unknown"
        reason = "descendant_cessation_unproven"

    settlement_holds = remote_provider_settlement in {"unsettled", "unknown"}
    lease_held = (
        pg_state != "confirmed"
        or desc_state != "confirmed"
        or settlement_holds
    )
    if reason is None and lease_held:
        reason = "lifecycle_cessation_or_settlement_unconfirmed"

    return LifecycleOutcome(
        direct_child_exit=exit_state,
        direct_child_exit_code=result.exit_code,
        process_group_cessation=pg_state,
        descendant_cessation=desc_state,
        remote_provider_settlement=remote_provider_settlement,
        lifetime_backend=result.lifetime_backend,
        fork_observed=observed_fork,
        timed_out=result.timed_out,
        cancelled=result.cancelled,
        output_limited=result.output_limited,
        lease_held=lease_held,
        workspace_reusable=not lease_held,
        replay_allowed=not lease_held,
        reason=reason,
        disclosure=base_disclosure() | {
            "platform": plat,
            "lifetime_backend": result.lifetime_backend,
        },
    )


@dataclass(slots=True)
class WorkspaceLease:
    """Tracks exclusive workspace ownership and holds it on unknown cessation."""

    lease_id: str
    workspace_path: str
    state: Literal["available", "active", "held_unknown_cessation", "released"] = "available"
    holder_invocation_id: str | None = None
    reason: str | None = None
    last_outcome: LifecycleOutcome | None = None

    def acquire(self, invocation_id: str) -> None:
        if self.state == "held_unknown_cessation":
            refuse(
                "execution_cessation_unknown",
                "Workspace lease is held because prior descendant cessation is unknown; replay and reuse are refused.",
                exit_code=5,
                effect_outcome="uncertain",
            )
        if self.state == "active":
            refuse(
                "execution_isolation_unavailable",
                "Workspace lease is currently active for another invocation.",
                exit_code=4,
            )
        self.state = "active"
        self.holder_invocation_id = invocation_id
        self.reason = None

    def finish(self, outcome: LifecycleOutcome) -> None:
        self.last_outcome = outcome
        if outcome.workspace_reusable and not outcome.lease_held:
            self.state = "released"
            self.holder_invocation_id = None
            self.reason = None
        else:
            self.state = "held_unknown_cessation"
            self.reason = outcome.reason or "cessation_unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "workspace_path": self.workspace_path,
            "state": self.state,
            "holder_invocation_id": self.holder_invocation_id,
            "reason": self.reason,
            "last_outcome": self.last_outcome.to_dict() if self.last_outcome else None,
        }


@dataclass(frozen=True, slots=True)
class ExecutionModeSelection:
    """Resolved, non-falling-back execution mode binding."""

    backend: str
    cli_name: str
    cli_version: str
    target_cli_name: str | None
    target_cli_version: str | None
    continuation_mode: ContinuationMode
    image_digest: str | None
    destination: str | None
    session_sharing_enabled: bool
    requires_new_auth: bool
    requires_docker: bool
    global_settings_modified: bool
    support_tier: str
    selection_digest: str
    disclosure: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def select_execution_mode(
    *,
    cli_name: str,
    cli_version: str,
    backend: str | None = None,
    requested_fallback_backend: str | None = None,
    min_cli_version: str | None = None,
    max_cli_version_exclusive: str | None = None,
    exact_cli_version: str | None = None,
    continuation_mode: ContinuationMode = "none",
    target_cli_name: str | None = None,
    target_cli_version: str | None = None,
    image_digest: str | None = None,
    destination: str | None = None,
    session_sharing_enabled: bool = False,
) -> ExecutionModeSelection:
    """Resolve an execution mode explicitly with zero silent fallback."""
    if not isinstance(cli_name, str) or not cli_name.strip():
        refuse("execution_backend_invalid", "A non-empty CLI name is required.")
    if requested_fallback_backend is not None:
        refuse(
            "execution_silent_fallback_refused",
            "Automatic fallback between execution backends is disabled.",
        )

    chosen = DEFAULT_BACKEND if backend is None else backend
    if chosen not in BACKEND_KINDS:
        refuse(
            "execution_backend_invalid",
            "Unsupported execution backend selection.",
        )

    require_compatible_cli_version(
        cli_name,
        cli_version,
        min_version=min_cli_version,
        max_version_exclusive=max_cli_version_exclusive,
        exact_version=exact_cli_version,
    )

    if continuation_mode not in {"none", "native-continuation", "sanitized-handoff"}:
        refuse(
            "execution_native_continuation_unsupported",
            "Unsupported session continuation mode.",
        )
    if continuation_mode == "native-continuation":
        if not session_sharing_enabled:
            refuse(
                "execution_sharing_unauthorized",
                "Native continuation requires explicit session sharing opt-in.",
            )
        if not target_cli_name or not target_cli_version:
            refuse(
                "execution_native_continuation_unsupported",
                "Native continuation requires explicit target CLI name and version.",
            )
        if target_cli_name != cli_name or target_cli_version != cli_version:
            refuse(
                "execution_native_continuation_unsupported",
                "Cross-CLI or mismatched-version native continuation is unsupported; use sanitized-handoff instead.",
            )
    elif continuation_mode == "sanitized-handoff" and not session_sharing_enabled:
        refuse(
            "execution_sharing_unauthorized",
            "Sanitized cross-CLI handoff requires explicit session sharing opt-in.",
        )

    if chosen == "direct-local":
        if image_digest is not None:
            refuse(
                "execution_backend_invalid",
                "Direct local execution does not accept a Docker image digest.",
            )
        if destination is not None:
            refuse(
                "execution_destination_unapproved",
                "Direct local execution does not accept a remote destination.",
            )
        requires_docker = False
        requires_new_auth = False
        support_tier = "experimental_default"
    elif chosen == "local-docker":
        if destination is not None:
            refuse(
                "execution_destination_unapproved",
                "Local Docker execution cannot target a remote destination.",
            )
        requires_docker = True
        requires_new_auth = True
        support_tier = "opt_in_local_container"
    else:
        if not destination:
            refuse(
                "execution_destination_unapproved",
                "Remote Docker execution requires an explicit approved destination.",
            )
        requires_docker = True
        requires_new_auth = True
        support_tier = "opt_in_remote_contract"

    body = {
        "backend": chosen,
        "cli_name": cli_name,
        "cli_version": cli_version,
        "target_cli_name": target_cli_name,
        "target_cli_version": target_cli_version,
        "continuation_mode": continuation_mode,
        "image_digest": image_digest,
        "destination": destination,
        "session_sharing_enabled": bool(session_sharing_enabled),
        "requires_new_auth": requires_new_auth,
        "requires_docker": requires_docker,
        "global_settings_modified": False,
        "support_tier": support_tier,
    }
    return ExecutionModeSelection(
        **body,
        selection_digest=digest(body),
        disclosure=base_disclosure() | {
            "default_backend": DEFAULT_BACKEND,
            "silent_fallback_allowed": False,
            "session_sharing_default": False,
        },
    )


@dataclass(frozen=True, slots=True)
class DirectLocalRunResult:
    """Bounded result of a direct local CLI invocation."""

    invocation_id: str
    selection: ExecutionModeSelection
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    output_bytes: int
    output_limited: bool
    lifecycle: LifecycleOutcome
    lease_state: str | None
    disclosure: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "invocation_id": self.invocation_id,
            "selection": self.selection.to_dict(),
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
            "output_bytes": self.output_bytes,
            "output_limited": self.output_limited,
            "lifecycle": self.lifecycle.to_dict(),
            "lease_state": self.lease_state,
            "disclosure": self.disclosure,
        }


def run_direct_local(
    argv: Sequence[str],
    *,
    cwd: str | Path,
    cli_name: str,
    cli_version: str,
    timeout_seconds: int | float = 60,
    max_output_bytes: int = 1024 * 1024,
    env: Mapping[str, str] | None = None,
    stdin: bytes = b"",
    cancel_requested: Callable[[], bool] | None = None,
    secrets: Sequence[str | bytes] = (),
    workspace_lease: WorkspaceLease | None = None,
    min_cli_version: str | None = None,
    require_subreaper: bool = False,
) -> DirectLocalRunResult:
    """Run a bounded direct local CLI task using the existing process supervisor."""
    if require_subreaper and sys.platform != "linux":
        refuse(
            "execution_isolation_unavailable",
            "Strict PR_SET_CHILD_SUBREAPER descendant reaping requires Linux.",
        )

    selection = select_execution_mode(
        cli_name=cli_name,
        cli_version=cli_version,
        backend=DEFAULT_BACKEND,
        min_cli_version=min_cli_version,
    )
    if not argv or not Path(argv[0]).is_absolute():
        refuse("execution_backend_invalid", "Direct local execution requires an absolute executable path.")
    screen_sensitive(list(argv))
    for secret in secrets:
        secret_text = secret.decode("utf-8", "ignore") if isinstance(secret, bytes) else secret
        if secret_text and any(secret_text in str(arg) for arg in argv):
            refuse("execution_secret_detected", "Known secret literal must not appear in process argv.")

    invocation_id = str(uuid.uuid4())
    if workspace_lease is not None:
        workspace_lease.acquire(invocation_id)

    effective_env = dict(minimal_environment()) if env is None else dict(env)
    observations: dict[str, Any] = {}
    try:
        proc_result = run_bounded(
            argv,
            cwd=cwd,
            stdin=stdin,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            env=effective_env,
            cancel_requested=cancel_requested,
            secrets=secrets,
            _lifetime_observations=observations,
        )
    except ProcessBoundaryError as exc:
        if workspace_lease is not None:
            unknown = LifecycleOutcome(
                direct_child_exit="unknown",
                direct_child_exit_code=None,
                process_group_cessation="unknown",
                descendant_cessation="unknown",
                remote_provider_settlement="not_applicable",
                lifetime_backend="unknown",
                fork_observed=True,
                timed_out=False,
                cancelled=False,
                output_limited=False,
                lease_held=True,
                workspace_reusable=False,
                replay_allowed=False,
                reason=exc.code,
                disclosure=base_disclosure(),
            )
            workspace_lease.finish(unknown)
        refuse(
            exc.code or "execution_cessation_unknown",
            "Direct local invocation failed at the process boundary; lease preserved if uncertain.",
            exit_code=5 if exc.effect_outcome == "uncertain" else 3,
            effect_outcome=exc.effect_outcome,
        )

    lifecycle = build_lifecycle_outcome(proc_result)
    if workspace_lease is not None:
        workspace_lease.finish(lifecycle)

    stdout = redact_secrets(proc_result.stdout.decode("utf-8", "replace"), secrets=secrets)
    stderr = redact_secrets(proc_result.stderr.decode("utf-8", "replace"), secrets=secrets)

    return DirectLocalRunResult(
        invocation_id=invocation_id,
        selection=selection,
        exit_code=proc_result.exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_ms=proc_result.duration_ms,
        output_bytes=proc_result.output_bytes,
        output_limited=proc_result.output_limited,
        lifecycle=lifecycle,
        lease_state=workspace_lease.state if workspace_lease is not None else None,
        disclosure=base_disclosure() | {
            "platform": sys.platform,
            "docker_used": False,
            "new_credentials_required": False,
            "global_settings_modified": False,
            "candidate_sha256": digest({
                "invocation_id": invocation_id,
                "stdout_sha256": digest(stdout),
                "exit_code": proc_result.exit_code,
            }),
            "receipt_bytes": len(canonical_bytes(lifecycle.to_dict())),
        },
    )


def reap_descendants_linux_subreaper(
    argv: Sequence[str],
    *,
    cwd: str | Path,
    timeout_seconds: int | float = 30,
    max_output_bytes: int = 1024 * 1024,
    env: Mapping[str, str] | None = None,
    cancel_requested: Callable[[], bool] | None = None,
    secrets: Sequence[str | bytes] = (),
) -> LifecycleOutcome:
    """Prove forked-descendant cessation on Linux via PR_SET_CHILD_SUBREAPER."""
    result = run_direct_local(
        argv,
        cwd=cwd,
        cli_name="subreaper-check",
        cli_version="1.0.0",
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        env=env,
        cancel_requested=cancel_requested,
        secrets=secrets,
        require_subreaper=True,
    )
    return result.lifecycle


def capability_matrix(*, platform_name: str | None = None) -> dict[str, Any]:
    """Return honest capability rows disclosing experimental vs qualified status."""
    plat = sys.platform if platform_name is None else platform_name
    darwin_gap = plat == "darwin"
    return {
        "kind": "execution_mode_capabilities",
        "schema_version": "1.0",
        "platform": plat,
        "default_backend": DEFAULT_BACKEND,
        "session_sharing_default": False,
        "silent_fallback_allowed": False,
        "backends": [
            {
                "backend": "direct-local",
                "default": True,
                "enabled_by_default": True,
                "requires_docker": False,
                "requires_new_auth": False,
                "support_tier": "experimental",
                "descendant_cessation": (
                    "unknown_on_darwin_lease_held" if darwin_gap else "linux_pr_set_child_subreaper"
                ),
                "known_limitations": (
                    ["darwin_kqueue_no_fork: XNU NOTE_FORK cannot prove no pre-attach fork and omits child PIDs; descendant_cessation stays 'unknown' and holds the workspace lease."]
                    if darwin_gap
                    else ["Direct host processes do not provide container filesystem isolation."]
                ),
            },
            {
                "backend": "local-docker",
                "default": False,
                "enabled_by_default": False,
                "requires_docker": True,
                "requires_new_auth": True,
                "support_tier": "experimental_opt_in",
                "descendant_cessation": "unknown_without_in_container_subreaper_witness",
                "known_limitations": [
                    "Requires explicit pinned image digest (@sha256:...) and separate container auth grant.",
                    "Host supervision observes the docker CLI client and verifies exact container absence via docker inspect; LifecycleOutcome reports descendant_cessation='unknown' and holds the lease until an in-container PR_SET_CHILD_SUBREAPER witness is threaded separately.",
                    "Never copies host credentials, home directory, or controller sockets.",
                ],
            },
            {
                "backend": "remote-docker",
                "default": False,
                "enabled_by_default": False,
                "requires_docker": True,
                "requires_new_auth": True,
                "support_tier": "contract_and_isolated_harness",
                "descendant_cessation": "remote_settlement_tracked_separately",
                "known_limitations": [
                    "Issue #30 does not authorize live remote infrastructure deployment.",
                    "Host operator visibility remains a documented trust boundary.",
                ],
            },
        ],
        "session_sharing": {
            "default": False,
            "requires_explicit_grant": True,
            "credential_sharing": False,
            "tool_approval": False,
            "publication_authority": False,
            "same_cli_native_continuation": "requires_exact_cli_and_version_match_plus_exclusive_ownership",
            "cross_cli_handoff": "sanitized_artifacts_only_fresh_consumer_session",
            "revocation_semantics": "Revocation prevents subsequent authorized access when checked against a durable SharingLedger(ledger_path=...); it does not retract already-delivered copies.",
        },
        **base_disclosure(),
    }
