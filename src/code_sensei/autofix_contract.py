"""Closed data-only contract for one localized PR repair.

The host selects State and the source checkout. A document cannot supply an
executable, a command, a destination, a permission or a local control path.
"""
from __future__ import annotations

from pathlib import Path
import re
import time

from .artifact_io import read_regular
from .errors import CodeSenseiError
from .local_provider_runtime import PROVIDERS
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest, loads, screen_sensitive

REQUEST = "sensei.autofix-request/1"
RESULT = "sensei.autofix-result/1"
_IDS = frozenset({"repository_id", "pull_request", "head_repository_id", "review_id", "actor_id", "expires_at"})
_OIDS = frozenset({"base_sha", "merge_base_sha", "head_sha", "tree_sha"})
_DIGESTS = frozenset({"result_sha256", "finding_id", "evidence_sha256", "diff_sha256", "source_sha256",
                      "policy_sha256", "oracle_sha256", "configuration_sha256", "operation_key"})
_FIELDS = _IDS | _OIDS | _DIGESTS | {"schema", "repository", "head_ref", "source_kind", "source_id",
                                     "behavior", "files", "provider", "model", "effects"}
_PROTECTED = {"agents.md", "gemini.md", "claude.md", "codeowners"}
EVENT_FIELDS = frozenset({"source_id", "source_sha256", "operation_key"})


def _invalid(code="autofix_invalid_request"):
    raise CodeSenseiError(code, "Use the original, complete, bounded autofix request.", exit_code=3)


def _matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _positive(value):
    return type(value) is int and 0 < value < 2**53


def _files(files):
    if type(files) is not list or not 1 <= len(files) <= 52:
        _invalid()
    paths = []
    writes = 0
    for item in files:
        if (type(item) is not dict or set(item) != {"access", "mode", "path", "blob_sha"}
                or item["access"] not in ("read", "write") or item["mode"] not in ("100644", "100755")
                or not _matches(item["blob_sha"], "[a-f0-9]{40}")):
            _invalid()
        path = item["path"]
        if (not _matches(path, "[a-zA-Z0-9_./-]{1,4096}")
                or any(not part or len(part) > 255 or part.startswith(".") or part.casefold() in _PROTECTED
                       for part in path.split("/"))):
            _invalid("autofix_protected_path")
        paths.append(path)
        writes += item["access"] == "write"
    folded = {path.casefold() for path in paths}
    if (not 1 <= writes <= 20 or len(files) - writes > 32 or paths != sorted(paths)
            or len(folded) != len(paths) or any(a.startswith(b + "/") for a in folded for b in folded)):
        _invalid("autofix_invalid_scope")


def operation_key(request):
    return digest({key: value for key, value in request.items() if key not in {"operation_key", "expires_at"}},
                  exclude_digest=False)


def request_digest(request):
    return digest(request, exclude_digest=False)


def require_fresh(request):
    if request["expires_at"] <= time.time():
        _invalid("autofix_expired")


def validate_request(request):
    """Validate immutable identity independently of time for read-only recovery."""
    return _validate(request, template=False)


def validate_host_case(case):
    """An unsubmitted case has no event identity and cannot be a request."""
    return _validate(case, template=True)


def _validate(request, *, template):
    canonical_bytes(request)
    omitted = EVENT_FIELDS if template else set()
    if (type(request) is not dict or set(request) != _FIELDS - omitted or request["schema"] != REQUEST
            or request["effects"] != ["propose"] or not all(_positive(request[key]) for key in _IDS)
            or not all(_matches(request[key], "[a-f0-9]{40}") for key in _OIDS)
            or not all(_matches(request[key], "[a-f0-9]{64}") for key in _DIGESTS - omitted)
            or not _matches(request["repository"], "[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}")
            or request["repository"].split("/")[1] in {".", ".."}):
        _invalid()
    ref = request["head_ref"]
    if (not _matches(ref, "[a-zA-Z0-9._/-]{1,255}") or ref.startswith("-") or ref.endswith(".")
            or ".." in ref or any(not p or p.startswith(".") or p.endswith(".lock") for p in ref.split("/"))):
        _invalid()
    if request["source_kind"] not in ("cli", "issue_comment"):
        _invalid()
    if not template and not (request["source_kind"] == "cli" and request["source_id"] is None
                             or request["source_kind"] == "issue_comment" and _positive(request["source_id"])):
        _invalid()
    if type(request["provider"]) is not str or request["provider"] not in PROVIDERS:
        _invalid("provider_keyed_run_unsupported")
    for name, limit in (("model", 256), ("behavior", 4096)):
        value = request[name]
        if (type(value) is not str or not value.strip() or len(value.encode()) > limit
                or any(not c.isprintable() and c not in "\n\t" for c in value)):
            _invalid()
    if not _matches(request["model"], "[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,255}"):
        _invalid()
    _files(request["files"])
    if not template and request["operation_key"] != operation_key(request):
        _invalid("autofix_request_mismatch")
    screen_sensitive(request)
    return request


def load_request(path):
    path = Path(path).absolute()
    return validate_request(loads(read_regular(path.parent, path.name, max_bytes=MAX_DOCUMENT_BYTES)))
