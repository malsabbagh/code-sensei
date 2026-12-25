"""Frozen operator checks. No import, shell, interpreter or test from the PR."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

from .artifact_io import read_regular
from .errors import CodeSenseiError
from .process import minimal_environment, run_bounded
from .provider_evidence import refuse
from .validation import canonical_bytes, digest, loads

# Exact independently qualified, historical-only report. The corrected source
# exceeded the approved finding scope. It is not an authorized candidate.
_HISTORICAL = "98615b7060f56f6109857add598fb9b581b236e46b9fc01eb7fb39d17f9210fc"
_CONTROL = "RS-D4B29F"
_DEFECT = "RS-AE245B"
_LIMIT = 65536
_BEFORE_KEY = re.compile(r"[ \r\t\n,]*")
_BEFORE_VALUE = re.compile(r"[ \r\t\n:]*")
_PROTECTED = re.compile(r"(^|[./_-])(polic(?:ies|y)|workflows?|codeowners)([./_-]|$)", re.IGNORECASE)
_CHECK_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_CHECK_PATH = re.compile(r"[A-Za-z0-9_./-]{1,512}")
_CHECK_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*")
_SHELL_META = re.compile(r"[;&|`$<>\r\n\0]")
_CHECK_FLAGS = frozenset({"-B", "-S", "-u"})
_REQUIRED_CHECK_KEYS = frozenset({"id", "argv", "before_exit_code", "expected_exit_code",
                                  "timeout_seconds", "max_output_bytes"})
_OPTIONAL_CHECK_KEYS = frozenset({"before_stdout_substring", "expected_stdout_substring"})
_ALLOWED_CHECK_KEYS = _REQUIRED_CHECK_KEYS | _OPTIONAL_CHECK_KEYS
_OBS_KEYS = frozenset({"id", "exit_code", "timed_out", "output_limited",
                       "stdout_sha256", "stderr_sha256", "before_matched", "expected_matched"})


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _validate_fields(oracle, request):
    if (set(oracle) != {"schema", "kind", "checks"} or type(oracle["checks"]) is not list
            or not 2 <= len(oracle["checks"]) <= 32):
        refuse("autofix_invalid_oracle")
    seen = set()
    allowed = {item["path"]: item["access"] for item in request["files"]}
    # This check can verify exactly one changed scalar. Both consumers require
    # every declared write to change, so other inputs must be read-only.
    if sum(access == "write" for access in allowed.values()) != 1:
        refuse("autofix_invalid_oracle")
    for index, check in enumerate(oracle["checks"]):
        if (type(check) is not dict or set(check) != {"path", "field", "before", "expected"}
                or type(check["path"]) is not str or check["path"] not in allowed
                or not check["path"].endswith(".json") or type(check["field"]) is not str
                or not 1 <= len(check["field"]) <= 256 or not check["field"].isprintable()
                or (check["path"], check["field"]) in seen
                or any(type(check[key]) not in (str, int, bool, type(None)) for key in ("before", "expected"))
                or (canonical_bytes(check["before"]) == canonical_bytes(check["expected"])) != (index > 0)
                or index == 0 and (allowed[check["path"]] != "write" or _PROTECTED.search(check["path"]))):
            refuse("autofix_invalid_oracle")
        seen.add((check["path"], check["field"]))


def _historical_case(oracle, request):
    # The pinned file is canonical JSON with one final LF. Recheck the
    # parsed snapshot too, including both original reasons and the control.
    if request["oracle_sha256"] != _HISTORICAL or _sha(canonical_bytes(oracle) + b"\n") != _HISTORICAL:
        refuse("autofix_fixture_mismatch")
    original = oracle["subjects"]["original"]
    if (request["repository"] != "malsabbagh/review-sensei"
            or any(request[k] != oracle[k] for k in ("repository_id", "pull_request", "review_id"))
            or request["head_sha"] != original["commit"] or request["tree_sha"] != original["tree"]
            or [item["path"] for item in request["files"] if item["access"] == "write"]
            != oracle["reference_scope"]["allowed_paths"]):
        refuse("autofix_fixture_mismatch")
    for row in original["findings"]:
        if row["instance"] == request["finding_id"]:
            return row
    refuse("autofix_fixture_mismatch")


def _check_relpath(path):
    if (type(path) is not str or not _CHECK_PATH.fullmatch(path)
            or path.startswith("/") or "\\" in path
            or any(not part or part in (".", "..") or part.startswith(".")
                   for part in path.split("/"))
            or _PROTECTED.search(path)):
        refuse("autofix_invalid_oracle")


def _no_repo_symlink(repository, rel_path):
    current = Path(repository)
    if current.is_symlink():
        refuse("autofix_invalid_oracle")
    for part in rel_path.split("/"):
        current = current / part
        if current.is_symlink():
            refuse("autofix_invalid_oracle")


def _validate_substring(value):
    if (type(value) is not str or not value
            or len(value.encode("utf-8", errors="ignore")) > 1024
            or any(not ch.isprintable() and ch not in "\n\t" for ch in value)):
        refuse("autofix_invalid_oracle")


def _validate_argv(argv, allowed, repository):
    if type(argv) is not list or not 3 <= len(argv) <= 64:
        refuse("autofix_invalid_oracle")
    if argv[0] != "python3" or argv[1] != "-I":
        refuse("autofix_invalid_oracle")
    for arg in argv:
        if (type(arg) is not str or not arg or len(arg.encode("utf-8", errors="ignore")) > 4096
                or _SHELL_META.search(arg) or "\\" in arg):
            refuse("autofix_invalid_oracle")
        try:
            arg.encode("utf-8", errors="strict")
        except UnicodeError:
            refuse("autofix_invalid_oracle")
        if arg.startswith("/") or _PROTECTED.search(arg) or any(part == ".." for part in arg.split("/")):
            refuse("autofix_invalid_oracle")
        if arg.startswith("-") and "=" in arg:
            refuse("autofix_invalid_oracle")
    pos = 2
    while pos < len(argv) and argv[pos] in _CHECK_FLAGS:
        pos += 1
    if pos >= len(argv):
        refuse("autofix_invalid_oracle")
    token = argv[pos]
    if token == "-c":
        if pos + 1 >= len(argv) or not argv[pos + 1].strip():
            refuse("autofix_invalid_oracle")
        rest = argv[pos + 2:]
    elif token == "-m":
        if pos + 1 >= len(argv) or not _CHECK_MODULE.fullmatch(argv[pos + 1]):
            refuse("autofix_invalid_oracle")
        rest = argv[pos + 2:]
    elif token.startswith("-"):
        refuse("autofix_invalid_oracle")
    else:
        _check_relpath(token)
        if token not in allowed:
            refuse("autofix_invalid_oracle")
        _no_repo_symlink(repository, token)
        rest = argv[pos + 1:]
    for extra in rest:
        if extra.startswith("-"):
            if "=" in extra:
                refuse("autofix_invalid_oracle")
            continue
        _check_relpath(extra)
        if extra not in allowed:
            refuse("autofix_invalid_oracle")
        _no_repo_symlink(repository, extra)


def _validate_contained(oracle, request, repository):
    if (set(oracle) != {"schema", "kind", "checks"} or type(oracle["checks"]) is not list
            or not 2 <= len(oracle["checks"]) <= 32):
        refuse("autofix_invalid_oracle")
    files = request.get("files")
    if type(files) is not list or not files:
        refuse("autofix_invalid_oracle")
    allowed = {}
    for item in files:
        if type(item) is not dict or "path" not in item or "access" not in item or "mode" not in item:
            refuse("autofix_invalid_oracle")
        path = item["path"]
        _check_relpath(path)
        _no_repo_symlink(repository, path)
        if item["access"] not in ("read", "write") or item["mode"] not in ("100644", "100755") or path in allowed:
            refuse("autofix_invalid_oracle")
        allowed[path] = item["access"]
    if not any(access == "write" for access in allowed.values()):
        refuse("autofix_invalid_oracle")
    seen_ids = set()
    for index, check in enumerate(oracle["checks"]):
        if type(check) is not dict:
            refuse("autofix_invalid_oracle")
        keys = set(check)
        if not _REQUIRED_CHECK_KEYS <= keys or not keys <= _ALLOWED_CHECK_KEYS:
            refuse("autofix_invalid_oracle")
        cid = check["id"]
        if type(cid) is not str or not _CHECK_ID.fullmatch(cid) or cid in seen_ids:
            refuse("autofix_invalid_oracle")
        seen_ids.add(cid)
        _validate_argv(check["argv"], allowed, repository)
        before_rc = check["before_exit_code"]
        expected_rc = check["expected_exit_code"]
        if (type(before_rc) is not int or type(expected_rc) is not int
                or not 0 <= before_rc <= 255 or not 0 <= expected_rc <= 255):
            refuse("autofix_invalid_oracle")
        if index == 0:
            if before_rc == 0 or expected_rc != 0:
                refuse("autofix_invalid_oracle")
        elif before_rc != 0 or expected_rc != 0:
            refuse("autofix_invalid_oracle")
        timeout = check["timeout_seconds"]
        max_out = check["max_output_bytes"]
        if (type(timeout) is not int or not 1 <= timeout <= 30
                or type(max_out) is not int or not 1024 <= max_out <= 262144):
            refuse("autofix_invalid_oracle")
        for opt in _OPTIONAL_CHECK_KEYS:
            if opt in check:
                _validate_substring(check[opt])


def frozen_oracle(path, request, repository):
    source = Path(path)
    if not source.is_absolute() or source.resolve().is_relative_to(Path(repository).resolve()):
        refuse("autofix_unsafe_oracle")
    raw = read_regular(source.parent, source.name, max_bytes=_LIMIT, expected_sha256=request["oracle_sha256"])
    oracle = loads(raw, max_bytes=_LIMIT)
    if oracle.get("schema") == "sensei.autofix-oracle/1" and oracle.get("kind") == "json-fields":
        _validate_fields(oracle, request)
    elif oracle.get("schema") == "sensei.autofix-oracle/2" and oracle.get("kind") == "contained-checks":
        _validate_contained(oracle, request, repository)
    elif oracle.get("schema") == "autofix-offline-controls/1" and _sha(raw) == _HISTORICAL:
        _historical_case(oracle, request)
    else:
        # An execution request is never degraded to a weaker content check.
        refuse("autofix_sandbox_unavailable")
    return oracle, raw


def environment(oracle, git_version):
    # Bind implementation and dependencies without emitting local usernames,
    # checkout paths, selected environment variables or installed package paths.
    names = ("autofix_verify.py", "autofix_oracle.py", "autofix_tree.py", "validation.py")
    if oracle.get("schema") == "sensei.autofix-oracle/2":
        names = (*names, "process.py")
        return {
            "format": "autofix-contained-checks/2",
            "oracle_schema": oracle["schema"],
            "oracle_kind": oracle["kind"],
            "python": list(sys.version_info[:3]),
            "implementation": sys.implementation.name, "git": git_version,
            "files": {name: _sha(Path(__file__).with_name(name).read_bytes()) for name in names},
            "historical": oracle.get("environment"),
        }
    return {
        "format": "autofix-data-only/1", "python": list(sys.version_info[:3]),
        "implementation": sys.implementation.name, "git": git_version,
        "files": {name: _sha(Path(__file__).with_name(name).read_bytes()) for name in names},
        "historical": oracle.get("environment"),
    }


def _expected_bytes(data, field, expected, *, before):
    """Locate one scalar in a complete, strictly parsed object and preserve all other bytes."""
    document = loads(data)
    if field not in document or type(document[field]) not in (str, int, bool, type(None)):
        refuse("autofix_observation_mismatch")
    text = data.decode("utf-8")
    decoder = json.JSONDecoder()
    # loads rejects duplicates, invalid separators and trailing content. Follow
    # its top-level keys in source order, skipping each complete value token.
    index = text.index("{") + 1
    for name in document:
        index = _BEFORE_KEY.match(text, index).end()
        key, index = decoder.raw_decode(text, index)
        if key != name:
            refuse("autofix_observation_mismatch")
        index = _BEFORE_VALUE.match(text, index).end()
        value, end = decoder.raw_decode(text, index)
        if key == field:
            # JSON object names were decoded before duplicate detection. Use
            # canonical bytes here so true and 1 cannot share a preimage.
            if canonical_bytes(value) != canonical_bytes(before):
                refuse("autofix_observation_mismatch")
            return text[:index].encode() + canonical_bytes(expected) + text[end:].encode()
        index = end
    refuse("autofix_observation_mismatch")


def _outside_all(candidate, excluded):
    resolved = candidate.resolve()
    return not any(resolved.is_relative_to(root) for root in excluded)


def _make_workdir(exclude_roots):
    excluded = [Path(root).resolve() for root in exclude_roots if root is not None]
    candidates = []
    for base in (tempfile.gettempdir(), "/var/tmp", "/tmp"):
        path = Path(base)
        if path.is_dir() and str(path) not in {str(c) for c in candidates}:
            candidates.append(path)
    for base in candidates:
        workdir = Path(tempfile.mkdtemp(prefix="code-autofix-check-", dir=base))
        os.chmod(workdir, 0o700)
        if _outside_all(workdir, excluded):
            return workdir
        shutil.rmtree(workdir)
    refuse("autofix_unsafe_verification")


def _check_script_paths(oracle, allowed):
    paths = set()
    for check in oracle["checks"]:
        argv = check["argv"]
        pos = 2
        while pos < len(argv) and argv[pos] in _CHECK_FLAGS:
            pos += 1
        if pos < len(argv):
            token = argv[pos]
            if token in ("-c", "-m"):
                rest = argv[pos + 2:]
            else:
                if token in allowed:
                    paths.add(token)
                rest = argv[pos + 1:]
            for extra in rest:
                if not extra.startswith("-") and extra in allowed:
                    paths.add(extra)
    return paths


def _read_workdir_file(workdir, rel):
    _check_relpath(rel)
    parts = rel.split("/")
    root_fd = os.open(workdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    opened_fds = []
    try:
        dir_fd = root_fd
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            opened_fds.append(next_fd)
            dir_fd = next_fd
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                refuse("autofix_observation_mismatch")
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > 16 * 1024 * 1024:
                    refuse("autofix_observation_mismatch")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
    except OSError:
        refuse("autofix_observation_mismatch")
    finally:
        for fd in reversed(opened_fds):
            os.close(fd)
        os.close(root_fd)


def _materialize_workdir(workdir, request, files_map):
    modes = {}
    for item in request["files"]:
        if type(item) is not dict or "path" not in item or "mode" not in item or item["mode"] not in ("100644", "100755"):
            refuse("autofix_invalid_oracle")
        modes[item["path"]] = item["mode"]
    root_fd = os.open(workdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for rel in sorted(modes):
            if rel not in files_map:
                continue
            _check_relpath(rel)
            parts = rel.split("/")
            dir_fd = root_fd
            opened_fds = []
            try:
                for part in parts[:-1]:
                    try:
                        os.mkdir(part, 0o700, dir_fd=dir_fd)
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                    opened_fds.append(next_fd)
                    dir_fd = next_fd
                file_mode = 0o700 if modes[rel] == "100755" else 0o600
                fd = os.open(parts[-1], os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                             file_mode, dir_fd=dir_fd)
                try:
                    data = files_map[rel]
                    offset = 0
                    while offset < len(data):
                        written = os.write(fd, data[offset:])
                        if written <= 0:
                            refuse("autofix_materialization_failed")
                        offset += written
                finally:
                    os.close(fd)
            finally:
                for fd in reversed(opened_fds):
                    os.close(fd)
    finally:
        os.close(root_fd)


def _observe_contained(oracle, request, original, candidate, exclude_roots):
    subject = candidate or original
    if subject is None:
        refuse("autofix_observation_mismatch")
    allowed = {}
    for item in request["files"]:
        if (type(item) is not dict or "path" not in item or "access" not in item or "mode" not in item
                or item["access"] not in ("read", "write") or item["mode"] not in ("100644", "100755")):
            refuse("autofix_invalid_oracle")
        allowed[item["path"]] = item["access"]
    declared = set(allowed)
    scope = True
    if candidate is not None:
        if original is None or set(candidate.files) != declared or set(original.files) != declared:
            scope = False
        else:
            changed = {p for p in declared if candidate.files[p] != original.files[p]}
            scope = bool(changed) and all(allowed.get(p) == "write" and not _PROTECTED.search(p)
                                          for p in changed)
    # Never materialize candidate-modified read-only files or extra undeclared paths.
    files_to_write = {}
    for rel in declared:
        if allowed[rel] == "read":
            if original is not None and rel in original.files:
                files_to_write[rel] = original.files[rel]
            elif rel in subject.files:
                files_to_write[rel] = subject.files[rel]
        elif rel in subject.files:
            files_to_write[rel] = subject.files[rel]
    script_paths = _check_script_paths(oracle, allowed)
    workdir = _make_workdir(exclude_roots)
    try:
        _materialize_workdir(workdir, request, files_to_write)
        if (workdir / ".git").exists() or (workdir / ".git").is_symlink():
            refuse("autofix_unsafe_verification")
        # Re-read every read-access file and allowlisted argv script path directly
        # from the materialized workdir (O_NOFOLLOW, regular file) before executing.
        verify_paths = {rel for rel, access in allowed.items() if access == "read"} | script_paths
        for rel in sorted(verify_paths):
            if rel not in files_to_write:
                continue
            expected_bytes = (
                original.files[rel]
                if allowed[rel] == "read" and original is not None and rel in original.files
                else files_to_write[rel]
            )
            actual_bytes = _read_workdir_file(workdir, rel)
            if _sha(actual_bytes) != _sha(expected_bytes):
                refuse("autofix_observation_mismatch")
        results = []
        env = minimal_environment()
        for check in oracle["checks"]:
            res = run_bounded(
                [sys.executable, "-I", *check["argv"][2:]],
                cwd=workdir,
                timeout_seconds=check["timeout_seconds"],
                max_output_bytes=check["max_output_bytes"],
                env=env,
            )
            stdout_text = res.stdout.decode("utf-8", "replace")
            base_ok = (not res.timed_out) and (not res.output_limited) and (res.exit_code is not None)
            before_ok = base_ok and res.exit_code == check["before_exit_code"]
            if "before_stdout_substring" in check:
                before_ok = before_ok and check["before_stdout_substring"] in stdout_text
            expected_ok = base_ok and res.exit_code == check["expected_exit_code"]
            if "expected_stdout_substring" in check:
                expected_ok = expected_ok and check["expected_stdout_substring"] in stdout_text
            results.append({
                "id": check["id"],
                "exit_code": res.exit_code,
                "timed_out": res.timed_out,
                "output_limited": res.output_limited,
                "stdout_sha256": _sha(res.stdout),
                "stderr_sha256": _sha(res.stderr),
                "before_matched": before_ok,
                "expected_matched": expected_ok,
            })
    finally:
        shutil.rmtree(workdir)
    return {"checks": results, "scope": scope}


def observe(oracle, request, original, candidate, *, exclude_roots=()):
    """Run the independently selected procedure once. The reader never calls this."""
    if oracle["schema"] == "sensei.autofix-oracle/2":
        return _observe_contained(oracle, request, original, candidate, exclude_roots)
    subject = candidate or original
    if oracle["schema"] == "autofix-offline-controls/1":
        # The pinned report is evidence only for its authentic original. The
        # correction exceeded scope and no new tree has been qualified here.
        if candidate is not None:
            return {"historical": None}
        if original is None or original.tree != request["tree_sha"]:
            refuse("autofix_fixture_mismatch")
        return {"historical": _historical_case(oracle, request)}
    try:
        parsed = {path: loads(subject.files[path]) for path in {row["path"] for row in oracle["checks"]}}
    except CodeSenseiError:
        return {"invalid_input": True}
    values = []
    for check in oracle["checks"]:
        obj = parsed[check["path"]]
        field = check["field"]
        values.append(digest({"value": obj[field]}) if field in obj else None)
    scope = True
    if candidate is not None:
        first = oracle["checks"][0]
        path = first["path"]
        expected = _expected_bytes(original.files[path], first["field"], first["expected"], before=first["before"])
        scope = candidate.files == original.files | {path: expected}
    return {"values": values, "scope": scope}


def _classify_contained(oracle, observed, *, candidate):
    checks = oracle["checks"]
    if (set(observed) != {"checks", "scope"} or type(observed["scope"]) is not bool
            or not candidate and not observed["scope"]
            or type(observed["checks"]) is not list or len(observed["checks"]) != len(checks)):
        refuse("autofix_observation_mismatch")
    for row, check in zip(observed["checks"], checks):
        if (type(row) is not dict or set(row) != _OBS_KEYS or row["id"] != check["id"]
                or (row["exit_code"] is not None and type(row["exit_code"]) is not int)
                or any(type(row[key]) is not bool
                       for key in ("timed_out", "output_limited", "before_matched", "expected_matched"))
                or any(type(row[key]) is not str or not re.fullmatch("[a-f0-9]{64}", row[key])
                       for key in ("stdout_sha256", "stderr_sha256"))):
            refuse("autofix_observation_mismatch")
        base_ok = (not row["timed_out"]) and (not row["output_limited"]) and (row["exit_code"] is not None)
        if not base_ok:
            if row["before_matched"] or row["expected_matched"]:
                refuse("autofix_observation_mismatch")
        else:
            if row["before_matched"] and row["exit_code"] != check["before_exit_code"]:
                refuse("autofix_observation_mismatch")
            if row["expected_matched"] and row["exit_code"] != check["expected_exit_code"]:
                refuse("autofix_observation_mismatch")
            if "before_stdout_substring" not in check and row["before_matched"] != (
                row["exit_code"] == check["before_exit_code"]
            ):
                refuse("autofix_observation_mismatch")
            if "expected_stdout_substring" not in check and row["expected_matched"] != (
                row["exit_code"] == check["expected_exit_code"]
            ):
                refuse("autofix_observation_mismatch")
    if candidate and not observed["scope"]:
        return "failure", "regression"
    target, *regressions = observed["checks"]
    if not all(row["expected_matched"] for row in regressions):
        return ("failure", "regression") if candidate else ("inconclusive", "unrelated_failure")
    if target["before_matched"]:
        return "failure", "expected_failure"
    if target["expected_matched"]:
        return "pass", "expected_behavior"
    return ("failure", "regression") if candidate else ("inconclusive", "unrelated_failure")


def classify(oracle, request, observed, *, candidate):
    """Validate a private observation and derive the only permitted public verdict."""
    if type(observed) is not dict:
        refuse("autofix_observation_mismatch")
    if oracle["schema"] == "sensei.autofix-oracle/2":
        return _classify_contained(oracle, observed, candidate=candidate)
    if oracle["schema"] == "autofix-offline-controls/1":
        row = _historical_case(oracle, request)
        if observed != {"historical": None if candidate else row}:
            refuse("autofix_observation_mismatch")
        if candidate:
            return "inconclusive", "unqualified_subject"
        if row["case"] == _DEFECT and row["verdict"] == "defect":
            return "failure", "expected_failure"
        if row["case"] == _CONTROL and row["verdict"] == "pass":
            return "pass", "expected_behavior"
        refuse("autofix_fixture_mismatch")
    if set(observed) == {"invalid_input"} and observed["invalid_input"] is True:
        return "inconclusive", "invalid_input"
    checks = oracle["checks"]
    if (set(observed) != {"values", "scope"} or type(observed["scope"]) is not bool
            or not candidate and not observed["scope"]
            or type(observed["values"]) is not list or len(observed["values"]) != len(checks)
            or any(v is not None and (type(v) is not str or not re.fullmatch("[a-f0-9]{64}", v))
                   for v in observed["values"])):
        refuse("autofix_observation_mismatch")
    target, *regressions = observed["values"]
    if regressions != [digest({"value": row["expected"]}) for row in checks[1:]]:
        return ("failure", "regression") if candidate else ("inconclusive", "unrelated_failure")
    if target == digest({"value": checks[0]["before"]}):
        return "failure", "expected_failure"
    if target != digest({"value": checks[0]["expected"]}):
        return ("failure", "regression") if candidate else ("inconclusive", "unrelated_failure")
    if not observed["scope"]:
        return "failure", "regression"
    return "pass", "expected_behavior"
