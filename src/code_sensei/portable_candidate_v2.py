"""Additive portable ``sensei.candidate/2.0`` projections and validators (#79).

Separates portable source identity (``SourceSubject``) and verification rules
(``VerificationContract``) from workspace path and runtime execution facts
(``ExecutionBinding``) without modifying ``sensei.candidate/1.0`` or any
historical v1 receipt, validator, or store.

Global invariants:
- ``delivery_authorized`` is always ``False``.
- ``publication`` is always ``None``.
- ``fabricated_passes`` is always ``0``.
- Zero peer package imports, zero credentials, zero filesystem writes, and zero
  process launches outside read-only Git inspection helpers.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .errors import CodeSenseiError
from .local_provider_tasks import _repository
from .validation import canonical_bytes
from .workspace import _git, git

SOURCE_SUBJECT_SCHEMA = "sensei.source-subject/2.0"
VERIFICATION_CONTRACT_SCHEMA = "sensei.verification-contract/2.0"
EXECUTION_BINDING_SCHEMA = "sensei.execution-binding/2.0"
CANDIDATE_V2_SCHEMA = "sensei.candidate/2.0"
CANDIDATE_V1_SCHEMA = "sensei.candidate/1.0"

EMPTY_UNTRACKED_SHA256 = hashlib.sha256(b"[]").hexdigest()
ALLOWED_ROLES = ("code", "manager", "qa", "review")
_ALLOWED_ROLE_SET = frozenset(ALLOWED_ROLES)

_SOURCE_SUBJECT_KEYS = frozenset({
    "schema",
    "repository_id",
    "base_commit",
    "merge_base_commit",
    "commit",
    "tree",
    "diff_sha256",
    "dirty",
    "untracked_sha256",
})
_VERIFICATION_CONTRACT_KEYS = frozenset({
    "schema",
    "policy_sha256",
    "suite_id",
    "oracle_sha256",
    "fixture_sha256",
    "required_roles",
})
_EXECUTION_BINDING_KEYS = frozenset({
    "schema",
    "component",
    "execution_id",
    "workspace_digest",
    "environment_sha256",
    "tool_version",
    "generation_profile",
})
_CANDIDATE_V2_KEYS = frozenset({
    "schema",
    "source_subject",
    "source_subject_sha256",
    "verification_contract",
    "verification_contract_sha256",
    "portable_identity_sha256",
    "execution_binding",
    "execution_binding_sha256",
    "v1_projection_sha256",
})
_CANDIDATE_V1_KEYS = frozenset({
    "schema",
    "repository",
    "base_commit",
    "commit",
    "tree",
    "diff_sha256",
    "dirty",
    "untracked_sha256",
    "fixture_sha256",
    "environment_sha256",
})

_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_WIN_DRIVE = re.compile(r"^[A-Za-z]:(?:[/\\]|$)")
_ALLOWED_URI_SCHEMES = frozenset({"https", "http", "ssh", "git"})
_MAX_TEXT_BYTES = 512


def _refuse(code: str, message: str) -> None:
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome="not_sent")


def canonical_json(obj: Any) -> bytes:
    """Return canonical UTF-8 JSON bytes matching the shared v2 contract."""
    return canonical_bytes(obj)


def canonical_sha256(obj: Any) -> str:
    """Return lowercase 64-hex SHA-256 of canonical JSON bytes."""
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def _require_hex(value: Any, pattern: re.Pattern[str], field: str, code: str) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        _refuse(code, f"{field} must be exact lowercase hexadecimal.")
    return value


def _require_text(value: Any, field: str, code: str, *, max_bytes: int = _MAX_TEXT_BYTES) -> str:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value.encode("utf-8")) > max_bytes
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        _refuse(code, f"{field} must be bounded nonempty printable text.")
    return value


def validate_repository_id(value: Any) -> str:
    """Validate that ``repository_id`` is a logical slug or URI, never a local path."""
    repo_id = _require_text(value, "repository_id", "candidate_v2_repository_id_invalid")
    if (
        any(ch.isspace() for ch in repo_id)
        or "\\" in repo_id
        or "?" in repo_id
        or "#" in repo_id
        or repo_id.startswith(("/", "~", "./", "../"))
        or repo_id in {".", ".."}
        or repo_id.lower().startswith("file:")
        or _WIN_DRIVE.match(repo_id) is not None
    ):
        _refuse(
            "candidate_v2_repository_id_invalid",
            "repository_id must be a logical repository slug or URI, never a local path.",
        )

    if "://" in repo_id:
        parts = urlsplit(repo_id)
        if (
            parts.scheme.lower() not in _ALLOWED_URI_SCHEMES
            or not parts.hostname
            or parts.password is not None
            or not parts.path
            or parts.path == "/"
            or any(seg in {".", ".."} for seg in parts.path.split("/") if seg)
        ):
            _refuse(
                "candidate_v2_repository_id_invalid",
                "repository_id URI must use an allowed remote scheme without credentials or traversal.",
            )
        return repo_id

    if repo_id.startswith("git@"):
        host_and_path = repo_id[4:]
        if ":" not in host_and_path:
            _refuse("candidate_v2_repository_id_invalid", "repository_id SCP form must include host:path.")
        host, path = host_and_path.split(":", 1)
        if (
            not host
            or "/" in host
            or not path
            or path.startswith("/")
            or any(seg in {".", ".."} for seg in path.split("/"))
        ):
            _refuse("candidate_v2_repository_id_invalid", "repository_id SCP form is invalid.")
        return repo_id

    segments = repo_id.split("/")
    if any(not seg or seg in {".", ".."} for seg in segments):
        _refuse(
            "candidate_v2_repository_id_invalid",
            "repository_id logical slug must not contain empty or traversal path segments.",
        )
    return repo_id


def workspace_path_digest(workspace: str | Path) -> str:
    """Hash a workspace path/identity for ``ExecutionBinding.workspace_digest``."""
    raw = str(Path(workspace).resolve()).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def portable_identity_digest(source_subject_sha256: str, verification_contract_sha256: str) -> str:
    """Compute ``portable_identity_sha256`` from subject and contract digests."""
    src = _require_hex(source_subject_sha256, _HEX64, "source_subject_sha256", "candidate_v2_invalid")
    vc = _require_hex(
        verification_contract_sha256,
        _HEX64,
        "verification_contract_sha256",
        "candidate_v2_invalid",
    )
    return canonical_sha256({
        "source_subject_sha256": src,
        "verification_contract_sha256": vc,
    })


def validate_source_subject(value: Any) -> dict[str, Any]:
    """Validate and copy a closed ``sensei.source-subject/2.0`` document."""
    if type(value) is not dict or set(value) != _SOURCE_SUBJECT_KEYS:
        _refuse("candidate_v2_source_subject_invalid", "SourceSubject must match closed v2 keys.")
    if value["schema"] != SOURCE_SUBJECT_SCHEMA:
        _refuse("candidate_v2_source_subject_invalid", "SourceSubject schema must be sensei.source-subject/2.0.")
    if value["dirty"] is not False:
        _refuse("candidate_v2_source_dirty", "SourceSubject dirty must be literally false.")
    untracked_sha256 = _require_hex(
        value["untracked_sha256"], _HEX64, "untracked_sha256", "candidate_v2_source_subject_invalid"
    )
    if untracked_sha256 != EMPTY_UNTRACKED_SHA256:
        _refuse(
            "candidate_v2_source_dirty",
            "SourceSubject untracked_sha256 must match the empty untracked manifest digest.",
        )
    repository_id = validate_repository_id(value["repository_id"])
    return {
        "schema": SOURCE_SUBJECT_SCHEMA,
        "repository_id": repository_id,
        "base_commit": _require_hex(value["base_commit"], _HEX40, "base_commit", "candidate_v2_source_subject_invalid"),
        "merge_base_commit": _require_hex(
            value["merge_base_commit"], _HEX40, "merge_base_commit", "candidate_v2_source_subject_invalid"
        ),
        "commit": _require_hex(value["commit"], _HEX40, "commit", "candidate_v2_source_subject_invalid"),
        "tree": _require_hex(value["tree"], _HEX40, "tree", "candidate_v2_source_subject_invalid"),
        "diff_sha256": _require_hex(value["diff_sha256"], _HEX64, "diff_sha256", "candidate_v2_source_subject_invalid"),
        "dirty": False,
        "untracked_sha256": untracked_sha256,
    }


def build_source_subject(
    *,
    repository_id: str,
    base_commit: str,
    merge_base_commit: str,
    commit: str,
    tree: str,
    diff_sha256: str,
    dirty: bool = False,
    untracked_sha256: str = EMPTY_UNTRACKED_SHA256,
) -> dict[str, Any]:
    """Construct a validated closed ``sensei.source-subject/2.0`` document."""
    return validate_source_subject({
        "schema": SOURCE_SUBJECT_SCHEMA,
        "repository_id": repository_id,
        "base_commit": base_commit,
        "merge_base_commit": merge_base_commit,
        "commit": commit,
        "tree": tree,
        "diff_sha256": diff_sha256,
        "dirty": dirty,
        "untracked_sha256": untracked_sha256,
    })


def _check_git_clean(repository: str | Path) -> tuple[Path, dict[str, str]]:
    root = Path(repository).absolute()
    observed = _repository(root)
    staged = _git(
        root,
        "diff",
        "--cached",
        "--quiet",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=all",
        "--",
        check=False,
    )
    if staged.returncode != 0:
        _refuse("candidate_v2_source_dirty", "Staged changes must be reconciled before projecting v2 source.")
    untracked = git(
        root,
        "ls-files",
        "--others",
        "--exclude-standard",
        "-z",
        binary=True,
        failure_code="candidate_v2_source_mismatch",
    )
    if untracked:
        _refuse("candidate_v2_source_dirty", "Untracked files must be absent for a clean v2 SourceSubject.")
    return root, observed


def project_source_subject_from_git(
    *,
    repository: str | Path,
    repository_id: str,
    base_commit: str,
    commit: str | None = None,
) -> dict[str, Any]:
    """Project a clean Git worktree into a portable ``sensei.source-subject/2.0``."""
    validated_repo_id = validate_repository_id(repository_id)
    base = _require_hex(base_commit, _HEX40, "base_commit", "candidate_v2_source_subject_invalid")
    expected_commit = (
        None
        if commit is None
        else _require_hex(commit, _HEX40, "commit", "candidate_v2_source_subject_invalid")
    )
    try:
        root, observed = _check_git_clean(repository)
    except CodeSenseiError as exc:
        if exc.code == "provider_task_repository_dirty":
            _refuse("candidate_v2_source_dirty", "Tracked changes must be reconciled before projecting v2 source.")
        raise
    head = observed["head"]
    if expected_commit is not None and head != expected_commit:
        _refuse("candidate_v2_source_mismatch", "Checkout HEAD does not match expected commit.")
    tree = git(root, "rev-parse", f"{head}^{{tree}}", failure_code="candidate_v2_source_mismatch")
    merge_base = git(root, "merge-base", base, head, failure_code="candidate_v2_source_mismatch")
    diff_bytes = git(
        root,
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--binary",
        base,
        head,
        "--",
        binary=True,
        failure_code="candidate_v2_source_mismatch",
    )
    if _repository(root) != observed:
        _refuse("candidate_v2_source_mismatch", "Repository state changed during v2 source projection.")
    return build_source_subject(
        repository_id=validated_repo_id,
        base_commit=base,
        merge_base_commit=merge_base,
        commit=head,
        tree=tree,
        diff_sha256=hashlib.sha256(diff_bytes).hexdigest(),
        dirty=False,
        untracked_sha256=EMPTY_UNTRACKED_SHA256,
    )


def validate_verification_contract(value: Any) -> dict[str, Any]:
    """Validate and copy a closed ``sensei.verification-contract/2.0`` document."""
    if type(value) is not dict or set(value) != _VERIFICATION_CONTRACT_KEYS:
        _refuse(
            "candidate_v2_verification_contract_invalid",
            "VerificationContract must match closed v2 keys.",
        )
    if value["schema"] != VERIFICATION_CONTRACT_SCHEMA:
        _refuse(
            "candidate_v2_verification_contract_invalid",
            "VerificationContract schema must be sensei.verification-contract/2.0.",
        )
    roles = value["required_roles"]
    if (
        type(roles) is not list
        or not roles
        or any(type(role) is not str or role not in _ALLOWED_ROLE_SET for role in roles)
        or roles != sorted(set(roles))
    ):
        _refuse(
            "candidate_v2_verification_contract_invalid",
            "required_roles must be a sorted nonempty unique subset of code, manager, qa, review.",
        )
    return {
        "schema": VERIFICATION_CONTRACT_SCHEMA,
        "policy_sha256": _require_hex(
            value["policy_sha256"], _HEX64, "policy_sha256", "candidate_v2_verification_contract_invalid"
        ),
        "suite_id": _require_text(value["suite_id"], "suite_id", "candidate_v2_verification_contract_invalid"),
        "oracle_sha256": _require_hex(
            value["oracle_sha256"], _HEX64, "oracle_sha256", "candidate_v2_verification_contract_invalid"
        ),
        "fixture_sha256": _require_hex(
            value["fixture_sha256"], _HEX64, "fixture_sha256", "candidate_v2_verification_contract_invalid"
        ),
        "required_roles": list(roles),
    }


def build_verification_contract(
    *,
    policy_sha256: str,
    suite_id: str,
    oracle_sha256: str,
    fixture_sha256: str,
    required_roles: Iterable[str],
) -> dict[str, Any]:
    """Construct a validated ``sensei.verification-contract/2.0`` document."""
    roles = list(required_roles)
    if not roles or any(type(role) is not str or role not in _ALLOWED_ROLE_SET for role in roles):
        _refuse(
            "candidate_v2_verification_contract_invalid",
            "required_roles must be a nonempty subset of code, manager, qa, review.",
        )
    if len(set(roles)) != len(roles):
        _refuse(
            "candidate_v2_verification_contract_invalid",
            "required_roles must not contain duplicates.",
        )
    return validate_verification_contract({
        "schema": VERIFICATION_CONTRACT_SCHEMA,
        "policy_sha256": policy_sha256,
        "suite_id": suite_id,
        "oracle_sha256": oracle_sha256,
        "fixture_sha256": fixture_sha256,
        "required_roles": sorted(roles),
    })


def validate_execution_binding(value: Any) -> dict[str, Any]:
    """Validate and copy a closed ``sensei.execution-binding/2.0`` document."""
    if type(value) is not dict or set(value) != _EXECUTION_BINDING_KEYS:
        _refuse("candidate_v2_execution_binding_invalid", "ExecutionBinding must match closed v2 keys.")
    if value["schema"] != EXECUTION_BINDING_SCHEMA:
        _refuse(
            "candidate_v2_execution_binding_invalid",
            "ExecutionBinding schema must be sensei.execution-binding/2.0.",
        )
    component = value["component"]
    if type(component) is not str or component not in _ALLOWED_ROLE_SET:
        _refuse(
            "candidate_v2_execution_binding_invalid",
            "component must be one of manager, code, qa, review.",
        )
    return {
        "schema": EXECUTION_BINDING_SCHEMA,
        "component": component,
        "execution_id": _require_text(value["execution_id"], "execution_id", "candidate_v2_execution_binding_invalid"),
        "workspace_digest": _require_hex(
            value["workspace_digest"], _HEX64, "workspace_digest", "candidate_v2_execution_binding_invalid"
        ),
        "environment_sha256": _require_hex(
            value["environment_sha256"], _HEX64, "environment_sha256", "candidate_v2_execution_binding_invalid"
        ),
        "tool_version": _require_text(value["tool_version"], "tool_version", "candidate_v2_execution_binding_invalid"),
        "generation_profile": _require_text(
            value["generation_profile"], "generation_profile", "candidate_v2_execution_binding_invalid"
        ),
    }


def build_execution_binding(
    *,
    component: str = "code",
    execution_id: str,
    workspace_digest: str,
    environment_sha256: str,
    tool_version: str,
    generation_profile: str,
) -> dict[str, Any]:
    """Construct a validated ``sensei.execution-binding/2.0`` document."""
    return validate_execution_binding({
        "schema": EXECUTION_BINDING_SCHEMA,
        "component": component,
        "execution_id": execution_id,
        "workspace_digest": workspace_digest,
        "environment_sha256": environment_sha256,
        "tool_version": tool_version,
        "generation_profile": generation_profile,
    })


def build_portable_candidate_v2(
    *,
    source_subject: Mapping[str, Any],
    verification_contract: Mapping[str, Any],
    execution_binding: Mapping[str, Any],
    v1_projection_sha256: str | None = None,
) -> dict[str, Any]:
    """Build a closed, self-verifying ``sensei.candidate/2.0`` envelope."""
    src = validate_source_subject(dict(source_subject))
    vc = validate_verification_contract(dict(verification_contract))
    eb = validate_execution_binding(dict(execution_binding))
    if v1_projection_sha256 is not None:
        v1_projection_sha256 = _require_hex(
            v1_projection_sha256, _HEX64, "v1_projection_sha256", "candidate_v2_v1_projection_mismatch"
        )
    src_sha = canonical_sha256(src)
    vc_sha = canonical_sha256(vc)
    eb_sha = canonical_sha256(eb)
    portable_sha = portable_identity_digest(src_sha, vc_sha)
    return {
        "schema": CANDIDATE_V2_SCHEMA,
        "source_subject": src,
        "source_subject_sha256": src_sha,
        "verification_contract": vc,
        "verification_contract_sha256": vc_sha,
        "portable_identity_sha256": portable_sha,
        "execution_binding": eb,
        "execution_binding_sha256": eb_sha,
        "v1_projection_sha256": v1_projection_sha256,
    }


def _validate_v1_candidate_shape(v1_candidate: Mapping[str, Any]) -> dict[str, Any]:
    if type(v1_candidate) is not dict or set(v1_candidate) != _CANDIDATE_V1_KEYS:
        _refuse("candidate_v2_v1_projection_invalid", "v1 candidate must match closed sensei.candidate/1.0 keys.")
    if v1_candidate["schema"] != CANDIDATE_V1_SCHEMA:
        _refuse("candidate_v2_v1_projection_invalid", "v1 candidate schema must be sensei.candidate/1.0.")
    if v1_candidate["dirty"] is not False:
        _refuse("candidate_v2_source_dirty", "v1 candidate dirty must be false before projecting to v2.")
    _require_text(v1_candidate["repository"], "repository", "candidate_v2_v1_projection_invalid", max_bytes=4096)
    for key in ("base_commit", "commit", "tree"):
        _require_hex(v1_candidate[key], _HEX40, key, "candidate_v2_v1_projection_invalid")
    for key in ("diff_sha256", "untracked_sha256", "fixture_sha256", "environment_sha256"):
        _require_hex(v1_candidate[key], _HEX64, key, "candidate_v2_v1_projection_invalid")
    return dict(v1_candidate)


def project_from_v1_candidate(
    v1_candidate: Mapping[str, Any],
    *,
    repository_id: str,
    merge_base_commit: str,
    verification_contract: Mapping[str, Any],
    execution_id: str,
    tool_version: str,
    generation_profile: str,
    component: str = "code",
) -> dict[str, Any]:
    """Additively project a ``sensei.candidate/1.0`` into ``sensei.candidate/2.0``.

    Moves local ``repository`` path out of portable source identity by hashing it
    into ``ExecutionBinding.workspace_digest``, and preserves the exact canonical
    digest of the v1 input in ``v1_projection_sha256``. Does not rewrite v1.
    """
    v1 = _validate_v1_candidate_shape(v1_candidate)
    vc = validate_verification_contract(dict(verification_contract))
    if vc["fixture_sha256"] != v1["fixture_sha256"]:
        _refuse(
            "candidate_v2_verification_contract_mismatch",
            "VerificationContract fixture_sha256 does not match the v1 candidate fixture_sha256.",
        )
    src = build_source_subject(
        repository_id=repository_id,
        base_commit=v1["base_commit"],
        merge_base_commit=merge_base_commit,
        commit=v1["commit"],
        tree=v1["tree"],
        diff_sha256=v1["diff_sha256"],
        dirty=False,
        untracked_sha256=v1["untracked_sha256"],
    )
    eb = build_execution_binding(
        component=component,
        execution_id=execution_id,
        workspace_digest=hashlib.sha256(v1["repository"].encode("utf-8")).hexdigest(),
        environment_sha256=v1["environment_sha256"],
        tool_version=tool_version,
        generation_profile=generation_profile,
    )
    return build_portable_candidate_v2(
        source_subject=src,
        verification_contract=vc,
        execution_binding=eb,
        v1_projection_sha256=canonical_sha256(v1),
    )


def verify_portable_candidate_v2(
    envelope: Any,
    *,
    expected_source_subject_sha256: str | None = None,
    expected_verification_contract_sha256: str | None = None,
    expected_portable_identity_sha256: str | None = None,
    expected_execution_binding_sha256: str | None = None,
    expected_v1_projection_sha256: str | None = None,
    repository: str | Path | None = None,
) -> dict[str, Any]:
    """Verify a closed ``sensei.candidate/2.0`` envelope and optional bindings."""
    if type(envelope) is not dict or set(envelope) != _CANDIDATE_V2_KEYS:
        _refuse("candidate_v2_invalid", "Envelope must match closed sensei.candidate/2.0 keys.")
    if envelope["schema"] != CANDIDATE_V2_SCHEMA:
        _refuse("candidate_v2_invalid", "Envelope schema must be sensei.candidate/2.0.")

    src = validate_source_subject(envelope["source_subject"])
    vc = validate_verification_contract(envelope["verification_contract"])
    eb = validate_execution_binding(envelope["execution_binding"])

    v1_sha = envelope["v1_projection_sha256"]
    if v1_sha is not None:
        v1_sha = _require_hex(v1_sha, _HEX64, "v1_projection_sha256", "candidate_v2_v1_projection_mismatch")

    src_sha = _require_hex(
        envelope["source_subject_sha256"], _HEX64, "source_subject_sha256", "candidate_v2_source_mismatch"
    )
    vc_sha = _require_hex(
        envelope["verification_contract_sha256"],
        _HEX64,
        "verification_contract_sha256",
        "candidate_v2_verification_contract_mismatch",
    )
    eb_sha = _require_hex(
        envelope["execution_binding_sha256"],
        _HEX64,
        "execution_binding_sha256",
        "candidate_v2_execution_binding_mismatch",
    )
    portable_sha = _require_hex(
        envelope["portable_identity_sha256"],
        _HEX64,
        "portable_identity_sha256",
        "candidate_v2_portable_identity_mismatch",
    )

    if canonical_sha256(src) != src_sha:
        _refuse("candidate_v2_source_mismatch", "source_subject_sha256 does not match SourceSubject.")
    if canonical_sha256(vc) != vc_sha:
        _refuse(
            "candidate_v2_verification_contract_mismatch",
            "verification_contract_sha256 does not match VerificationContract.",
        )
    if canonical_sha256(eb) != eb_sha:
        _refuse(
            "candidate_v2_execution_binding_mismatch",
            "execution_binding_sha256 does not match ExecutionBinding.",
        )
    if portable_identity_digest(src_sha, vc_sha) != portable_sha:
        _refuse(
            "candidate_v2_portable_identity_mismatch",
            "portable_identity_sha256 does not match source and verification contract digests.",
        )

    if expected_source_subject_sha256 is not None and src_sha != expected_source_subject_sha256:
        _refuse("candidate_v2_source_mismatch", "SourceSubject digest does not match expected source.")
    if (
        expected_verification_contract_sha256 is not None
        and vc_sha != expected_verification_contract_sha256
    ):
        _refuse(
            "candidate_v2_verification_contract_mismatch",
            "VerificationContract digest does not match expected contract.",
        )
    if expected_portable_identity_sha256 is not None and portable_sha != expected_portable_identity_sha256:
        _refuse(
            "candidate_v2_portable_identity_mismatch",
            "Portable identity digest does not match expected candidate.",
        )
    if expected_execution_binding_sha256 is not None and eb_sha != expected_execution_binding_sha256:
        _refuse(
            "candidate_v2_execution_binding_mismatch",
            "ExecutionBinding digest does not match expected binding.",
        )
    if expected_v1_projection_sha256 is not None and v1_sha != expected_v1_projection_sha256:
        _refuse(
            "candidate_v2_v1_projection_mismatch",
            "v1_projection_sha256 does not match expected v1 projection.",
        )

    if repository is not None:
        observed = project_source_subject_from_git(
            repository=repository,
            repository_id=src["repository_id"],
            base_commit=src["base_commit"],
            commit=src["commit"],
        )
        if observed != src:
            _refuse("candidate_v2_source_mismatch", "Checkout does not match SourceSubject.")

    return {
        "schema": CANDIDATE_V2_SCHEMA,
        "source_subject": src,
        "source_subject_sha256": src_sha,
        "verification_contract": vc,
        "verification_contract_sha256": vc_sha,
        "portable_identity_sha256": portable_sha,
        "execution_binding": eb,
        "execution_binding_sha256": eb_sha,
        "v1_projection_sha256": v1_sha,
    }


def compare_portable_candidates(first: Any, second: Any) -> dict[str, Any]:
    """Compare two ``sensei.candidate/2.0`` envelopes without granting acceptance."""
    left = verify_portable_candidate_v2(first)
    right = verify_portable_candidate_v2(second)
    return {
        "same_source_subject": left["source_subject_sha256"] == right["source_subject_sha256"],
        "same_verification_contract": (
            left["verification_contract_sha256"] == right["verification_contract_sha256"]
        ),
        "same_portable_identity": left["portable_identity_sha256"] == right["portable_identity_sha256"],
        "same_execution_binding": left["execution_binding_sha256"] == right["execution_binding_sha256"],
        "same_workspace_digest": (
            left["execution_binding"]["workspace_digest"]
            == right["execution_binding"]["workspace_digest"]
        ),
        "delivery_authorized": False,
        "publication": None,
        "fabricated_passes": 0,
    }


def portable_candidate_v2_policy() -> dict[str, Any]:
    """Read-only descriptor of the additive v2 contract invariants."""
    return {
        "schema": CANDIDATE_V2_SCHEMA,
        "v1_modified": False,
        "delivery_authorized": False,
        "publication": None,
        "fabricated_passes": 0,
        "allowed_roles": list(ALLOWED_ROLES),
        "canonical_json": "json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')",
    }
