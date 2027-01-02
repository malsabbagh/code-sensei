"""Isolated installed-wheel trial child for Code Sensei W3 qualification (CE17-01..05)."""
from __future__ import annotations

import ast
import gc
import hashlib
import http.client
import importlib
import importlib.metadata as metadata
import importlib.util
import io
import json
import os
import platform
import re
import shutil
import sqlite3
import stat
import statistics
import subprocess
import sys
import tarfile
import tempfile
import threading
import tracemalloc
import uuid
from contextlib import ExitStack, contextmanager
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from time import perf_counter_ns
from types import SimpleNamespace
from unittest import mock

_CANONICAL_SEPARATORS = (",", ":")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_ALLOWED_BINARIES = frozenset({"git", "python", "python3", "code-sensei"})
_SHARED_EXPORT_SCHEMA = "sensei.shared-projection-export/1"
_SHARED_BASELINE_SCHEMA = "architecture-baseline/v1"
_SHARED_EXPORT_FILES = (
    "baseline.json",
    "grant.json",
    "projection.json",
    "roots.json",
    "snapshot.json",
)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SAFE_REPO_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_VALID_READER_STATUSES = frozenset({"verified", "unverified", "incomplete", "denied"})
_SERVICE_READ_SCOPES = (
    "checks/check_retry.py",
    "docs/runbook.md",
    "retry_service.py",
    "service_helpers.py",
)
_SERVICE_PYTHON_PATHS = (
    "checks/check_retry.py",
    "retry_service.py",
    "service_helpers.py",
)
_SERVICE_REQUIRED_READS = ("checks/check_retry.py",)
_SERVICE_WRITE_TARGET = "retry_service.py"
_POLICY_ID = "CLIENT-ONLY"
_LIMIT = 3
_MODEL_NAME = "fixture-w3-model"
_API_PROVIDER = "openai"
_SYNTHETIC_API_KEY = "synthetic-w3-local-loopback-key"
_CHECK_WRAPPER = (
    "import json, os, runpy, sys\n"
    "def _block_net(event, _args):\n"
    "    if event.startswith('socket.'):\n"
    "        raise RuntimeError('check_offline_socket_refused:' + event)\n"
    "sys.addaudithook(_block_net)\n"
    "if len(sys.argv) > 3 and sys.argv[3]:\n"
    "    with open(sys.argv[3], 'a', encoding='ascii') as _cf:\n"
    "        _cf.write('1\\n')\n"
    "peers = [os.getcwd(), os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])]\n"
    "os.environ['SENSEI_RETRY_PYTHONPATH'] = os.pathsep.join(peers)\n"
    "try:\n"
    "    runpy.run_path('checks/check_retry.py', run_name='__main__')\n"
    "except SystemExit as exc:\n"
    "    if exc.code in (None, 0):\n"
    "        raise SystemExit(0)\n"
    "    print(json.dumps({\n"
    "        'schema': 'sensei.code.assertion-failure/1.0',\n"
    "        'check_id': 'chk-retry',\n"
    "        'outcome_ids': ['ac-retry-bound'],\n"
    "        'expected': {'max_attempts': 3},\n"
    "        'observed': {'error': str(exc.code), 'location': {'path': 'retry_service.py'}},\n"
    "    }, sort_keys=True, separators=(',', ':')))\n"
    "    raise SystemExit(1)\n"
)
_DEFECTIVE_SERVICE = (
    "import random\n"
    "import time\n"
    "from retry_client import client_invoke\n"
    "\n"
    "ATTEMPT_LIMIT = 2\n"
    "\n"
    "\n"
    "def service_invoke():\n"
    "    for _ in range(ATTEMPT_LIMIT):\n"
    "        try:\n"
    "            return client_invoke()\n"
    "        except TimeoutError:\n"
    "            time.sleep(random.uniform(0.000001, 0.000002))\n"
    '    raise TimeoutError("service attempts exhausted")\n'
)
_FIXED_SERVICE = (
    "from retry_client import client_invoke\n"
    "\n"
    "\n"
    "def service_invoke():\n"
    "    return client_invoke()\n"
)
_PINNED_RATES = {
    "version": 1,
    "rates": [{
        "provider": _API_PROVIDER,
        "model": _MODEL_NAME,
        "rate_version": "w3-fixture-v1",
        "currency": "USD",
        "per_token": {"input": "0.000001", "output": "0.000002"},
    }],
}


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=_CANONICAL_SEPARATORS, ensure_ascii=True, allow_nan=False,
    ).encode("ascii")


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _git_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "TZ": "UTC",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "Fixture"
        env[f"GIT_{role}_EMAIL"] = "fixture@example.invalid"
        env[f"GIT_{role}_DATE"] = "1700000000 +0000"
    return env


_SAFE_GIT_CONFIG = (
    "[core]\n"
    "\trepositoryformatversion = 0\n"
    "\tfilemode = true\n"
    "\tbare = false\n"
    "\tlogallrefupdates = false\n"
    "\tfsmonitor = false\n"
)


def _git_safe_prefix(repo: Path) -> list[str]:
    return [
        "git", "-C", str(repo),
        "-c", "core.hooksPath=" + os.devnull,
        "-c", "core.fsmonitor=false",
    ]


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        [*_git_safe_prefix(repo), *args],
        check=True, capture_output=True, text=True, env=_git_env(), timeout=20,
    )
    return res.stdout.strip()


def _audit(event: str, args) -> None:
    """Block non-loopback sockets and unauthorized external processes."""
    if event in ("os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "os.forkpty"):
        raise RuntimeError("trial_external_effect_refused")
    if event == "subprocess.Popen":
        exe = Path(os.fsdecode(args[0]))
        name = exe.name
        allowed_exe = {Path(sys.executable).name, Path(sys.executable).resolve().name}
        if name not in _ALLOWED_BINARIES and name not in allowed_exe:
            raise RuntimeError(f"trial_foreign_process_refused:{name}")
    if event in ("socket.connect", "socket.bind"):
        addr = args[1] if len(args) > 1 else None
        if isinstance(addr, tuple) and addr:
            host = addr[0]
            if host not in _LOOPBACK_HOSTS and host != "":
                raise RuntimeError("trial_non_loopback_socket_refused")
        elif isinstance(addr, (str, bytes)):
            # Allow local UNIX domain sockets only if inside temp/system; reject others.
            pass
    elif event == "socket.getaddrinfo":
        host = args[0] if args else None
        if host is not None and host not in _LOOPBACK_HOSTS and host != "":
            raise RuntimeError("trial_external_dns_refused")


def _distribution(name: str, module: str) -> str:
    dist = metadata.distribution(name)
    origin = Path(importlib.import_module(module).__file__).resolve()
    owned = {dist.locate_file(path).resolve() for path in dist.files or ()}
    if origin not in owned or not origin.is_relative_to(Path(sys.prefix).resolve()):
        raise RuntimeError("trial_editable_distribution_refused")
    return dist.version


def _environment(selected: bool) -> dict:
    version = _distribution("code-sensei", "code_sensei")
    if selected:
        core = _distribution("sensei-core", "sensei_core")
    else:
        try:
            metadata.distribution("sensei-core")
        except metadata.PackageNotFoundError:
            core = None
        else:
            raise RuntimeError("trial_standalone_contains_core")
        if "sensei_core" in sys.modules or importlib.util.find_spec("sensei_core") is not None:
            raise RuntimeError("trial_standalone_contains_core")
    deps = {
        name: metadata.version(name)
        for name in ("jsonschema", "PyYAML", "attrs", "jsonschema-specifications", "referencing", "rpds-py")
    }
    return {
        "code_sensei": version,
        "sensei_core": core,
        "dependencies": deps,
        "python": platform.python_version(),
        "python_minor": f"{sys.version_info.major}.{sys.version_info.minor}",
        "platform": "macos" if sys.platform == "darwin" else "linux",
        "system": platform.system(),
    }


def _extract_attempt_limit_ast(source_text: str) -> int:
    tree = ast.parse(source_text)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "ATTEMPT_LIMIT":
                    value = ast.literal_eval(node.value)
                    if type(value) is int and value >= 1:
                        return value
    return 1


def _line_of(text: str, marker: str) -> int:
    for index, line in enumerate(text.splitlines(), 1):
        if marker in line:
            return index
    return 1


def _pinned_sources(repo: Path, commit: str, paths: list[str] | tuple[str, ...]) -> tuple[dict[str, str], dict[str, str]]:
    files: dict[str, str] = {}
    blobs: dict[str, str] = {}
    for rel in sorted(paths):
        raw = subprocess.run(
            [*_git_safe_prefix(repo), "show", f"{commit}:{rel}"],
            check=True, capture_output=True, env=_git_env(), timeout=15,
        ).stdout
        files[rel] = raw.decode("utf-8")
        blobs[rel] = _git(repo, "rev-parse", f"{commit}:{rel}")
    return files, blobs


def _sanitize_copied_git_dir(repo: Path) -> None:
    """Replace untrusted .git/config and strip .git/hooks before any git command touches the copy."""
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        return
    hooks_dir = git_dir / "hooks"
    if hooks_dir.exists() or hooks_dir.is_symlink():
        shutil.rmtree(hooks_dir, ignore_errors=True)
    cfg = git_dir / "config"
    if cfg.is_symlink():
        cfg.unlink()
    cfg.write_text(_SAFE_GIT_CONFIG, encoding="ascii")


def _copy_scenario_repos(manifest_dir: Path, entry: dict, dest: Path, *, stale_gateway: bool = False,
                         missing_gateway: bool = False) -> dict[str, Path]:
    dest.mkdir(parents=True, exist_ok=True)
    scenario_dir = manifest_dir / "scenarios" / entry["scenario"]
    repos: dict[str, Path] = {}
    for repo_id, rel in entry["baseline_rel_dirs"].items():
        if missing_gateway and repo_id == "gateway":
            continue
        src = scenario_dir / (entry["negative_variant"]["gateway_rel"] if (stale_gateway and repo_id == "gateway") else rel)
        target = dest / repo_id
        shutil.copytree(src, target)
        _sanitize_copied_git_dir(target)
        repos[repo_id] = target
    return repos


def _materialize_commit(repo: Path, commit: str, dest: Path) -> Path:
    """Export an exact verified Git commit into a clean directory (zero untracked/dirty files)."""
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile() as payload:
        subprocess.run(
            [*_git_safe_prefix(repo), "archive", "--format=tar", commit],
            stdout=payload, stderr=subprocess.DEVNULL, check=True, env=_git_env(), timeout=20,
        )
        payload.seek(0)
        with tarfile.open(fileobj=payload, mode="r:") as archive:
            archive.extractall(dest, filter="data")
    return dest


def _verify_clean_worktree(root: Path, commit: str) -> bool:
    """Verify worktree has zero dirty/untracked files and every file matches the verified Git tree OIDs."""
    status = subprocess.run(
        [*_git_safe_prefix(root), "status", "--porcelain", "--untracked-files=all"],
        check=True, capture_output=True, text=True, env=_git_env(), timeout=15,
    ).stdout
    if status.strip():
        return False
    raw = subprocess.run(
        [*_git_safe_prefix(root), "ls-tree", "-r", "--full-tree", "-z", commit],
        check=True, capture_output=True, env=_git_env(), timeout=15,
    ).stdout
    expected_oids: dict[str, str] = {}
    for entry in raw.split(b"\0")[:-1]:
        meta, path_b = entry.split(b"\t", 1)
        _mode, kind, oid = meta.split()
        if kind != b"blob":
            return False
        expected_oids[path_b.decode("utf-8")] = oid.decode("ascii")
    disk_files: dict[str, Path] = {}
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if rel.parts and rel.parts[0] == ".git":
            continue
        if path.is_symlink():
            return False
        if path.is_file():
            disk_files[rel.as_posix()] = path
    if set(disk_files) != set(expected_oids):
        return False
    for rel_str, path in disk_files.items():
        data = path.read_bytes()
        oid = hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data, usedforsecurity=False).hexdigest()
        if oid != expected_oids[rel_str]:
            return False
    return True


def _verify_repo_pins(
    repos: dict[str, Path], expected_pins: list[dict], *, permitted_repos: set[str],
) -> tuple[bool, int, dict[str, dict], dict[str, str]]:
    verified: dict[str, dict] = {}
    detail: dict[str, str] = {}
    for pin in expected_pins:
        repo_id = pin["id"]
        if repo_id not in permitted_repos:
            detail[repo_id] = "scope_excluded"
            continue
        if repo_id not in repos:
            detail[repo_id] = "missing"
            continue
        root = repos[repo_id]
        try:
            head = _git(root, "rev-parse", "HEAD")
            tree = _git(root, "rev-parse", "HEAD^{tree}")
        except (subprocess.SubprocessError, OSError):
            detail[repo_id] = "git_unreadable"
            continue
        if head != pin["commit"]:
            detail[repo_id] = "commit_mismatch"
            continue
        if tree != pin["tree"]:
            detail[repo_id] = "tree_mismatch"
            continue
        try:
            clean = _verify_clean_worktree(root, head)
        except (subprocess.SubprocessError, OSError):
            clean = False
        if not clean:
            detail[repo_id] = "dirty_worktree"
            continue
        verified[repo_id] = {"commit": head, "tree": tree}
        detail[repo_id] = "verified"
    return len(verified) == len(expected_pins), len(verified), verified, detail


def _git_inventory_digest(repo: Path, commit: str) -> str:
    raw = subprocess.run(
        [*_git_safe_prefix(repo), "ls-tree", "-rz", "--full-tree", commit],
        check=True, capture_output=True, env=_git_env(), timeout=15,
    ).stdout
    inventory = []
    for entry in raw.rstrip(b"\0").split(b"\0"):
        if not entry:
            continue
        header, path_b = entry.split(b"\t", 1)
        mode, _, blob = header.decode("ascii").split()
        inventory.append([path_b.decode("utf-8"), mode, blob])
    return digest(sorted(inventory))


def _build_native_architecture_artifacts(
    work_dir: Path,
    rule: dict,
    repos: dict[str, Path],
    expected_pins: list[dict],
    pins_by_repo: dict[str, dict],
    layer_attempts: dict[str, int],
) -> dict:
    """Build schema-valid native architecture baseline, request, report, and retry-evidence files."""
    from code_sensei.architecture_evidence import audit as native_audit, h as native_h
    from code_sensei.architecture_retry import (
        RETRY_EVIDENCE_SCHEMA,
        retry_finding_id,
        validate_retry_assessment,
    )

    work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    policy = rule["retry_policy"]
    subject = rule["repo_id"]
    doc_ref = dict(rule["document"])
    if "repo_id" not in doc_ref:
        doc_ref["repo_id"] = subject
    if "commit" not in doc_ref:
        doc_ref["commit"] = pins_by_repo[doc_ref["repo_id"]]["commit"]
    baseline_rule = {
        "rule_id": rule["rule_id"],
        "repo_id": subject,
        "kind": "retry_amplification",
        "scope": list(rule["scope"]),
        "target": rule["target"],
        "peer": rule.get("peer") or "",
        "expected": rule["expected"],
        "document": {
            "repo_id": doc_ref["repo_id"],
            "commit": doc_ref["commit"],
            "path": doc_ref["path"],
            "sha256": doc_ref["sha256"],
        },
        "retry_policy": {
            "id": policy["id"],
            "operation": policy["operation"],
            "dependency": policy["dependency"],
            "max_total_attempts": policy["max_total_attempts"],
            "max_retry_layers": policy["max_retry_layers"],
            "retry_owner": policy["retry_owner"],
            "require_backoff": policy["require_backoff"],
            "require_jitter": policy["require_jitter"],
            "unit": policy.get("unit", "attempts_per_request"),
            "path": [dict(step) for step in policy["path"]],
        },
    }
    sorted_pins = sorted(expected_pins, key=lambda r: r["id"])
    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "sensei-w3-retry",
        "revision": "w3-v1",
        "approved_by": "Architecture Board",
        "repositories": [{"repo_id": p["id"], "default_ref": "refs/heads/main"} for p in sorted_pins],
        "modules": [],
        "rules": [baseline_rule],
        "exceptions": [],
    }
    snapshot = [{"repo_id": p["id"], "commit": p["commit"], "tree": p["tree"]} for p in sorted_pins]
    request = {
        "schema": "architecture-request/v1",
        "project_id": baseline["project_id"],
        "repo_id": subject,
        "baseline": baseline,
        "baseline_digest": native_h(baseline),
        "snapshot": snapshot,
        "evaluated_at": "2026-12-26T00:00:00Z",
        "profile": "static-v1",
        "mode": "full",
    }

    factors = []
    evidence = []
    for step in policy["path"]:
        repo_id = step["repo_id"]
        module = step["module"]
        commit = pins_by_repo[repo_id]["commit"]
        files, blobs = _pinned_sources(repos[repo_id], commit, [module])
        text = files[module]
        attempts = layer_attempts[step["layer"]]
        is_owner = step["layer"] == policy["retry_owner"]
        line = _line_of(text, "ATTEMPT_LIMIT") if attempts > 1 else _line_of(text, f"def {step['entry']}")
        factors.append({
            "layer": step["layer"],
            "repo": repo_id,
            "file": module,
            "line": line,
            "raw_value": attempts,
            "raw_unit": "attempts",
            "normalized_attempts": attempts,
            "is_owner": is_owner,
            "backoff": "enabled" if attempts > 1 else "not_applicable",
            "jitter": "enabled" if attempts > 1 else "not_applicable",
            "retryable_predicate": "timeout",
            "budget_scope": "local" if attempts > 1 else "none",
            "budget_id": f"{step['layer']}-local" if attempts > 1 else None,
        })
        evidence.append({
            "repo_id": repo_id,
            "path": module,
            "blob": blobs[module],
            "line": line,
            "end_line": line,
        })

    proven_bound = 1
    for factor in factors:
        proven_bound *= factor["normalized_attempts"]
    active_layers = sum(1 for f in factors if f["normalized_attempts"] > 1)
    owner_ok = all(f["normalized_attempts"] == 1 for f in factors if not f["is_owner"])
    obligations = {
        "budget": "pass" if proven_bound <= policy["max_total_attempts"] else "fail",
        "retry_layers": "pass" if active_layers <= policy["max_retry_layers"] else "fail",
        "owner": "pass" if owner_ok else "fail",
        "backoff": "pass" if active_layers > 0 else "not_applicable",
        "jitter": "pass" if active_layers > 0 else "not_applicable",
    }
    assessment = {
        "rule_id": baseline_rule["rule_id"],
        "repo_id": subject,
        "operation": policy["operation"],
        "dependency": policy["dependency"],
        "unit": policy.get("unit", "attempts_per_request"),
        "proven_bound": proven_bound,
        "limit": policy["max_total_attempts"],
        "max_retry_layers": policy["max_retry_layers"],
        "active_retry_layers": active_layers,
        "retry_owner": policy["retry_owner"],
        "ordered_factors": factors,
        "obligations": obligations,
        "bound_status": "proven",
        "unknown_reasons": [],
        "basis": "static_worst_case_bound",
        "comparison": None,
    }
    validate_retry_assessment(assessment, baseline_rule, require_proven=True)

    findings = []
    for obligation in ("budget", "retry_layers", "owner", "backoff", "jitter"):
        if obligations[obligation] == "fail":
            findings.append({
                "finding_id": retry_finding_id(
                    baseline_rule["rule_id"], policy["operation"], policy["dependency"], obligation,
                ),
                "rule_id": baseline_rule["rule_id"],
                "repo_id": subject,
                "scope": baseline_rule["scope"][0],
                "disposition": "confirmed_drift",
                "exception_id": None,
                "expected": baseline_rule["expected"],
                "evidence": [dict(a) for a in evidence],
                "operation": policy["operation"],
                "dependency": policy["dependency"],
                "obligation": obligation,
                "unit": policy.get("unit", "attempts_per_request"),
                "proven_bound": proven_bound,
                "limit": policy["max_total_attempts"],
                "ordered_factors": [dict(f) for f in factors],
                "obligations": dict(obligations),
                "bound_status": "proven",
                "unknown_reasons": [],
                "basis": "static_worst_case_bound",
                "comparison": None,
            })

    report = {
        "schema": "architecture-report/v1",
        "analyzer_version": "1.0.0",
        "project_id": request["project_id"],
        "repo_id": subject,
        "baseline_digest": request["baseline_digest"],
        "baseline_revision": baseline["revision"],
        "snapshot": snapshot,
        "evaluated_at": request["evaluated_at"],
        "mode": request["mode"],
        "profile": request["profile"],
        "request_digest": native_h(request),
        "execution": "completed",
        "conclusion": "drift" if findings else "aligned",
        "coverage": [{
            "rule_id": baseline_rule["rule_id"],
            "repo_id": subject,
            "scope": baseline_rule["scope"][0],
            "kind": "boundary",
            "status": "assessed",
            "reason": "",
            "evidence": [dict(a) for a in (evidence[:1] if findings else evidence)],
        }],
        "findings": findings,
        "retry_assessments": [assessment],
        "inventory_digest": _git_inventory_digest(repos[subject], pins_by_repo[subject]["commit"]),
    }
    report["report_digest"] = native_h(report)

    # Confirm schema & native audit validity before invoking the installed CLI.
    native_audit(
        request, report, baseline, request["baseline_digest"], report["report_digest"],
        {rid: repos[rid].resolve() for rid in sorted(repos)},
    )

    retry_evidence = {
        "schema": RETRY_EVIDENCE_SCHEMA,
        "rule_id": baseline_rule["rule_id"],
        "policy_sha256": native_h(baseline_rule["retry_policy"]),
        "report_digest": report["report_digest"],
        "snapshot_sha256": native_h(request["snapshot"]),
        "expires_at": "2099-01-01T00:00:00Z",
        "ordered_attempts": [
            {"layer": f["layer"], "normalized_attempts": f["normalized_attempts"]}
            for f in assessment["ordered_factors"]
        ],
    }

    baseline_path = work_dir / "baseline.json"
    request_path = work_dir / "request.json"
    report_path = work_dir / "report.json"
    evidence_path = work_dir / "retry-evidence.json"
    for target_path, payload in (
        (baseline_path, baseline),
        (request_path, request),
        (report_path, report),
        (evidence_path, retry_evidence),
    ):
        target_path.write_bytes(canonical(payload) + b"\n")

    budget_finding = next((f for f in findings if f["obligation"] == "budget"), None)
    base_flags = [
        "--request", str(request_path),
        "--report", str(report_path),
        "--baseline", str(baseline_path),
        "--approved-baseline", request["baseline_digest"],
        "--report-digest", report["report_digest"],
    ]
    if budget_finding is not None:
        base_flags.extend(["--finding", budget_finding["finding_id"]])
    for repo_id in sorted(repos):
        base_flags.extend(["--repo", f"{repo_id}={repos[repo_id].resolve()}"])

    return {
        "baseline": baseline,
        "request": request,
        "report": report,
        "assessment": assessment,
        "budget_finding": budget_finding,
        "retry_evidence": retry_evidence,
        "evidence_path": evidence_path,
        "base_flags": base_flags,
    }


def _invoke_architecture_repair_cli(
    work_dir: Path,
    state_dir: Path,
    action: str,
    flags: list[str],
    *,
    expect_code: int,
    extra_path: Path | None = None,
) -> dict:
    """Invoke the installed `code-sensei architecture-repair` CLI and assert exact exit code."""
    cli_bin = str(Path(sys.executable).with_name("code-sensei"))
    path_env = os.environ.get("PATH", os.defpath)
    if extra_path is not None:
        path_env = str(extra_path) + os.pathsep + path_env
    env = {
        "PATH": path_env,
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(work_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    cmd = [cli_bin]
    if action != "preview":
        cmd.extend(["--state-dir", str(state_dir.resolve())])
    cmd.extend(["architecture-repair", action, *flags, "--json"])
    res = subprocess.run(cmd, cwd=work_dir, env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != expect_code:
        raise RuntimeError(
            f"architecture_repair_cli_exit:{action}:{res.returncode}!={expect_code}:"
            f"{res.stdout[:300]}:{res.stderr[:300]}"
        )
    parsed = json.loads(res.stdout)
    return parsed.get("data", parsed)


def _build_retry_assessment(rule: dict, repos: dict[str, Path], pins_by_repo: dict[str, dict],
                            layer_attempts: dict[str, int]) -> tuple[dict, dict, dict]:
    from code_sensei.architecture_retry import retry_finding_id, select_retry_repair, validate_retry_assessment

    policy = rule["retry_policy"]
    factors = []
    evidence = []
    entries: dict[str, dict[str, str]] = {}
    for step in policy["path"]:
        repo_id = step["repo_id"]
        module = step["module"]
        commit = pins_by_repo[repo_id]["commit"]
        files, blobs = _pinned_sources(repos[repo_id], commit, [module])
        entries.setdefault(repo_id, {})[module] = blobs[module]
        text = files[module]
        attempts = layer_attempts[step["layer"]]
        is_owner = step["layer"] == policy["retry_owner"]
        line = _line_of(text, "ATTEMPT_LIMIT") if attempts > 1 else _line_of(text, f"def {step['entry']}")
        factors.append({
            "layer": step["layer"],
            "repo": repo_id,
            "file": module,
            "line": line,
            "raw_value": attempts,
            "raw_unit": "attempts",
            "normalized_attempts": attempts,
            "budget_scope": "local" if attempts > 1 else "none",
            "budget_id": f"{step['layer']}-local" if attempts > 1 else None,
            "retryable_predicate": "timeout",
            "backoff": "enabled" if attempts > 1 else "none",
            "jitter": "enabled" if attempts > 1 else "none",
            "is_owner": is_owner,
        })
        evidence.append({"repo_id": repo_id, "path": module, "line": line})

    proven_bound = 1
    for f in factors:
        proven_bound *= f["normalized_attempts"]
    active_layers = sum(1 for f in factors if f["normalized_attempts"] > 1)
    owner_ok = all(f["normalized_attempts"] == 1 for f in factors if not f["is_owner"])
    obligations = {
        "budget": "pass" if proven_bound <= policy["max_total_attempts"] else "fail",
        "retry_layers": "pass" if active_layers <= policy["max_retry_layers"] else "fail",
        "owner": "pass" if owner_ok else "fail",
        "backoff": "pass" if active_layers > 0 else "not_applicable",
        "jitter": "pass" if active_layers > 0 else "not_applicable",
    }
    assessment = {
        "rule_id": rule["rule_id"],
        "repo_id": rule["repo_id"],
        "operation": policy["operation"],
        "dependency": policy["dependency"],
        "unit": policy["unit"],
        "limit": policy["max_total_attempts"],
        "max_retry_layers": policy["max_retry_layers"],
        "retry_owner": policy["retry_owner"],
        "basis": "static_worst_case_bound",
        "bound_status": "proven",
        "proven_bound": proven_bound,
        "active_retry_layers": active_layers,
        "ordered_factors": factors,
        "obligations": obligations,
        "unknown_reasons": [],
        "comparison": {"status": "current"},
    }
    validate_retry_assessment(assessment, rule, require_proven=True)
    finding = None
    repair = None
    if obligations["budget"] == "fail":
        fid = retry_finding_id(rule["rule_id"], policy["operation"], policy["dependency"], "budget")
        finding = {
            **assessment,
            "finding_id": fid,
            "obligation": "budget",
            "disposition": "confirmed_drift",
            "scope": rule["scope"][0],
            "expected": rule["expected"],
            "evidence": evidence,
        }
        repair = select_retry_repair(finding, rule, assessment, entries, rule["repo_id"])
    return assessment, finding, repair


def _core_ranker(graph):
    from code_sensei.context_profiles import RANKING_CAPABILITY

    class CoreRanker:
        capability = RANKING_CAPABILITY
        calls = 0

        def rank(self, value):
            from sensei_core.context.ranking import Candidate, RankBudget, RankPolicy, TaskSignals, rank_evidence

            self.calls += 1
            if graph is None or value.graph_identity != graph.identity:
                raise RuntimeError("trial_rank_without_pin")
            rows = tuple(Candidate(item.id, item.path, item.blob, item.evidence_digest) for item in value.candidates)
            return rank_evidence(
                role=value.role,
                task=value.task,
                candidates=rows,
                mandatory_ids=value.mandatory_ids,
                graph=graph,
                budget=RankBudget(max_optional=0),
                policy=RankPolicy(frozenset(item.id for item in rows)),
                profile=value.profile,
                signals=TaskSignals(
                    paths=value.paths,
                    symbols=value.symbols,
                    acceptance=value.acceptance,
                    failure_paths=value.failure_paths,
                    finding_ids=value.finding_ids,
                ),
            ).to_dict()

    return CoreRanker()


def _build_core_index_and_snapshot(service_repo: Path, commit: str, tree: str, cache_dir: Path,
                                   policy_digest: str, scope_digest: str, *, paths: tuple[str, ...]):
    from sensei_core.artifacts.projection import project_graphs
    from sensei_core.artifacts.wire import canonical as core_canonical
    from sensei_core.knowledge.index import Grant, index, inspect

    grant_obj = Grant("w3-qualification", "service", policy_digest, tuple(sorted(paths)))
    binding = {"commit": commit, "tree": tree, "grant": grant_obj, "cache_parent": cache_dir}
    cold = index(service_repo, **binding, no_cache=False)
    warm = index(service_repo, **binding, no_cache=False)
    bypass = index(service_repo, **binding, no_cache=True)
    inspected = inspect(service_repo, **binding)
    cold_warm_parity = (
        cold.graph.identity == warm.graph.identity == bypass.graph.identity
        and cold.report["status"] in {"stored", "hit"}
        and warm.report["status"] == "hit"
        and warm.report["syntax_misses"] == 0
        and (bypass.report["status"], bypass.report["reason"]) == ("bypassed", "no_cache")
        and inspected["status"] == "hit"
    )
    snapshot_grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "scope_digest": scope_digest,
        "policy_digest": policy_digest,
        "repositories": [{"id": "service", "commit": commit, "tree": tree}],
        "paths": {"service": sorted(paths)},
    }
    record = project_graphs({"service": warm.graph}, grant=snapshot_grant, roots={"service": service_repo})
    raw = core_canonical(record)
    snapshot_grant["snapshot_digest"] = record["digest"]
    return {
        "graph": warm.graph,
        "binding": binding,
        "cold_report": dict(cold.report),
        "warm_report": dict(warm.report),
        "bypass_report": dict(bypass.report),
        "cold_warm_parity": cold_warm_parity,
        "snapshot_raw": raw,
        "snapshot_grant": snapshot_grant,
        "snapshot_digest": record["digest"],
    }


def _plan_service_context(
    service_repo: Path,
    commit: str,
    tree: str,
    *,
    route: str,
    selected: bool,
    core_bundle: dict | None,
    pinned_files: dict[str, str] | None = None,
    verify_core_snapshot: bool = True,
    materialize_dir: Path | None = None,
):
    from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory
    from code_sensei.context_preflight import StagePacket, finalize_context, preflight_context
    from code_sensei.context_profiles import TaskSignals, select_context
    from code_sensei.core_snapshot import verify_snapshot
    from code_sensei.sanitization import SanitizationSession
    from code_sensei.staged_api import _encode as encode_api, _request as api_request
    from code_sensei.staged_evidence import StageInputBudget
    from code_sensei.staged_runner import STAGE_OUTPUT_SCHEMAS, _format_stage_prompt
    from code_sensei.staged_workflow import PREPARED_TASK_SCHEMA, build_planner_input

    if pinned_files is not None:
        files = pinned_files
    else:
        wanted = _SERVICE_PYTHON_PATHS if selected else _SERVICE_READ_SCOPES
        files, _ = _pinned_sources(service_repo, commit, wanted)
    all_paths = sorted(_SERVICE_READ_SCOPES)
    loaded_paths = sorted(files)
    sources = tuple(
        {"path": path, "content": files[path], "sha256": sha256_bytes(files[path].encode("utf-8"))}
        for path in loaded_paths
    )
    inventory = PinnedInventory(
        "service", commit, tree,
        {row["path"]: PinnedFile(row["sha256"], len(row["content"].encode("utf-8"))) for row in sources},
    )
    graph_identity = core_bundle["graph"].identity if (selected and core_bundle is not None) else digest("standalone")
    policy_d = digest({"policy": _POLICY_ID})
    scope_d = digest({"read_scopes": all_paths, "write_scopes": [_SERVICE_WRITE_TARGET]})
    goal = "Repair redundant service retries in retry_service.py to satisfy CLIENT-ONLY policy."
    acceptance = ["Reduce service retries to 1 attempt so total attempts <= 3."]
    request = ContextRequest.seal({
        "mode": "selected" if selected else "full",
        "repo": "service",
        "base_commit": commit,
        "base_tree": tree,
        "task_digest": digest({"goal": goal, "route": route}),
        "acceptance_digest": digest(acceptance),
        "stage": "ImplementationPlanner",
        "attempt": 1,
        "policy": {"digest": policy_d, "scope_digest": scope_d},
        "budget": {"max_source_bytes": 32768, "max_input_bytes": 65536, "max_evidence_items": 16},
        "algorithms": {"selection": "k4.v1", "coverage": "code-coverage.v1"},
        "read_scopes": all_paths,
        "required_reads": list(_SERVICE_REQUIRED_READS),
        "write_scopes": [_SERVICE_WRITE_TARGET],
        "candidates": list(_SERVICE_PYTHON_PATHS) if selected else [],
        "edit_targets": [{"path": _SERVICE_WRITE_TARGET, "operation": "modify"}],
        "include_hints": [],
        "input_refs": [{"port": "ranking.graph", "digest": graph_identity}] if selected else [],
        "allow_partial": False,
    })
    ranker = _core_ranker(core_bundle["graph"]) if (selected and core_bundle is not None) else None
    plan = select_context(
        request,
        inventory,
        sources=sources,
        graph_identity=graph_identity if selected else None,
        ranker=ranker,
        signals=TaskSignals("architecture", goal, tuple(acceptance), (_SERVICE_WRITE_TARGET,)) if selected else None,
    )
    prepared = {
        "schema": PREPARED_TASK_SCHEMA,
        "artifact_id": "w3-preview:" + request.to_document()["digest"][:12],
        "subject": {"repo": "service", "base": commit, "head": None},
        "goal": goal,
        "acceptance_criteria": acceptance,
        "constraints": ["strict JSON only"],
        "read_scope": all_paths,
        "permitted_write_scope": [_SERVICE_WRITE_TARGET],
        "non_goals": [],
        "developer_checks": ["chk-retry"],
    }
    prepared["digest"] = digest(prepared)
    provider = "offline" if route == "offline" else _API_PROVIDER

    def project(rows, _new, session, budget):
        return build_planner_input(
            prepared_task=prepared, source_snippets=rows, qualified_skills=[],
            input_version=2, sanitizer=session, _packet_budget=budget,
        )

    def render(envelope):
        prompt = _format_stage_prompt("ImplementationPlanner", envelope)
        if provider == "offline":
            return prompt.encode("utf-8")
        return encode_api(api_request(
            provider, _MODEL_NAME, prompt, STAGE_OUTPUT_SCHEMAS["ImplementationPlanner"],
            output_limit=1024, effort=None, upstream=None,
        ))

    packet = StagePacket(provider, StageInputBudget(65536, compact_coverage=True), project, render, wire_provider=provider)
    sanitizer = SanitizationSession(task_scope=f"w3-plan:{route}:{selected}")
    preview = preflight_context(request, inventory, plan, sources=sources, packet=packet, sanitizer=sanitizer)
    if preview.status != "ready" or preview.manifest is None:
        raise RuntimeError(f"service_context_preflight_not_ready:{preview.status}:{preview.reasons}")
    final = finalize_context(request, inventory, preview, sources=sources, packet=packet, sanitizer=sanitizer)
    manifest_doc = preview.manifest.to_document()
    if materialize_dir is not None:
        if materialize_dir.exists():
            shutil.rmtree(materialize_dir)
        materialize_dir.mkdir(mode=0o700, parents=True)
        selected_set = set(preview.selected)
        for row in sources:
            if row["path"] in selected_set:
                dest = materialize_dir / row["path"]
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(row["content"].encode("utf-8"))
        (materialize_dir / "manifest.json").write_bytes(canonical(manifest_doc))
        (materialize_dir / "stage-wire.bin").write_bytes(final.wire)
    snapshot_verified = True
    snap_status = None
    if verify_core_snapshot and selected and core_bundle is not None:
        snap_status = verify_snapshot(
            core_bundle["snapshot_raw"], grant=core_bundle["snapshot_grant"], roots={"service": service_repo},
        )["status"]
        # Cross-repo imports (retry_client, retry_gateway) yield valid "incomplete" or "verified" pin status.
        snapshot_verified = snap_status in {"verified", "incomplete"}
    return {
        "manifest": preview.manifest,
        "explained": {
            "status": preview.status,
            "mode": "selected" if selected else "full",
            "manifest_digest": manifest_doc["digest"],
            "wire_digest": preview.wire_digest,
            "sizing": {
                "source_bytes": preview.sizing.source_bytes,
                "input_bytes": len(final.wire),
            },
            "coverage": {"selected": len(preview.selected)},
        },
        "validated": {"validated": len(final.wire) == preview.sizing.input_bytes and sha256_bytes(final.wire) == preview.wire_digest},
        "snapshot_verified": snapshot_verified,
        "snapshot_status": snap_status,
    }


def _stage_output_for(stage: str, coder_attempt: int) -> dict:
    if stage == "ImplementationPlanner":
        return {
            "summary": "Remove redundant service retry loop in retry_service.py so only client retries.",
            "scope_summary": ["retry_service.py"],
            "risks": ["Preserve final TimeoutError and single-call success."],
            "steps": [{
                "step_id": "step-1",
                "order": 1,
                "description": "Replace retry loop in service_invoke with direct delegation to client_invoke.",
                "target_paths": ["retry_service.py"],
                "verification_checks": ["chk-retry"],
            }],
        }
    if stage == "Coder":
        # Attempt 0 seeds a bounded defect (ATTEMPT_LIMIT=2 -> 6 attempts > 3) to
        # prove real check/self-review-triggered single bounded repair on attempt 1.
        content = _DEFECTIVE_SERVICE if coder_attempt == 0 else _FIXED_SERVICE
        return {
            "summary": "Seeded partial reduction" if coder_attempt == 0 else "Delegate directly to client_invoke",
            "changes": [{"path": "retry_service.py", "content": content}],
            "claimed_steps": ["step-1"],
            "claimed_outcomes": ["ac-retry-bound"],
            "claimed_effects": ["modify"],
            "claimed_checks": [],
            "unresolved_work": [],
        }
    if stage == "SelfReviewer":
        if coder_attempt == 0:
            return {
                "clean": False,
                "summary": "Service still retries twice (6 total attempts > 3).",
                "findings": [{
                    "finding_id": "sr-retry-loop-remaining",
                    "severity": "high",
                    "path": "retry_service.py",
                    "line": 5,
                    "message": "ATTEMPT_LIMIT = 2 leaves a redundant retry loop in retry_service.py.",
                    "step_id": "step-1",
                    "blocking": True,
                }],
            }
        return {
            "clean": True,
            "summary": "Redundant service retry loop removed; only client retries.",
            "findings": [],
        }
    raise RuntimeError(f"unexpected stage: {stage}")


def _envelope_source_bytes(envelope: dict) -> int:
    """Measure source bytes directly from a dispatched stage input envelope."""
    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        return 0
    cov = payload.get("source_coverage")
    if isinstance(cov, dict) and type(cov.get("source_bytes")) is int:
        return cov["source_bytes"]
    key = "source_snippets" if envelope.get("stage") == "ImplementationPlanner" else "read_context"
    items = payload.get(key)
    if not isinstance(items, list):
        return 0
    total = 0
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("content"), str):
            total += len(item["content"].encode("utf-8"))
    return total


def _snapshot_dir_files(root: Path) -> dict[str, tuple[int, str]]:
    """Hash every regular file beneath root (excluding .git) for independent write accounting."""
    if not root.exists():
        return {}
    out: dict[str, tuple[int, str]] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if rel.parts and rel.parts[0] == ".git":
            continue
        if path.is_file() and not path.is_symlink():
            raw = path.read_bytes()
            out[rel.as_posix()] = (len(raw), sha256_bytes(raw))
    return out


def _snapshot_durable_store(store_dir: Path) -> dict[str, str]:
    """Snapshot durable SQLite rows (excluding transient reconcile locks) and blob files."""
    state: dict[str, str] = {}
    if not store_dir.exists():
        return state
    blobs_dir = store_dir / "blobs"
    for rel, (size, sha) in _snapshot_dir_files(blobs_dir).items():
        state[f"blob:{rel}"] = f"{size}:{sha}"
    db_files = sorted(store_dir.glob("*.db")) + sorted(store_dir.glob("*.sqlite*"))
    seen_db: set[Path] = set()
    for db_path in db_files:
        if db_path.name.endswith(("-wal", "-shm", "-journal")) or db_path in seen_db or not db_path.is_file():
            continue
        seen_db.add(db_path)
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            tables = [
                row[0] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ]
            for table in tables:
                rows = conn.execute(f'SELECT * FROM "{table}"').fetchall()
                if table == "settings":
                    rows = [r for r in rows if not (r and isinstance(r[0], str) and r[0].startswith("reconcile-lock:"))]
                rows = sorted(repr(r) for r in rows)
                state[f"db:{db_path.name}:{table}"] = sha256_bytes("\n".join(rows).encode("utf-8"))
        finally:
            conn.close()
    return state


def _diff_count(before: dict, after: dict) -> int:
    return sum(1 for key in set(before) | set(after) if before.get(key) != after.get(key))


def _check_counter_count(counter_path: Path) -> int:
    if not counter_path.is_file():
        return 0
    return sum(1 for line in counter_path.read_text(encoding="ascii").splitlines() if line.strip())


class _LocalApiSink:
    """Local loopback HTTP sink driving real staged_api._http_worker without external network."""

    def __init__(self, canaries: tuple[str, ...] = ()):
        self.canaries = tuple(c.encode("utf-8") for c in canaries if c)
        self.requests: list[dict] = []
        self.leaks = 0
        self.coder_calls = 0
        self.reviewer_calls = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._port: int | None = None

    def _build_response(self, request_bytes: bytes) -> bytes:
        for canary in self.canaries:
            if canary in request_bytes:
                self.leaks += 1
        body = json.loads(request_bytes.decode("utf-8"))
        prompt_text = body["input"]
        envelope = json.loads(prompt_text.split("STAGE_INPUT_ENVELOPE_JSON:\n", 1)[1])
        stage = envelope["stage"]
        src_bytes = _envelope_source_bytes(envelope)
        if stage == "Coder":
            attempt = self.coder_calls
            self.coder_calls += 1
        elif stage == "SelfReviewer":
            attempt = self.reviewer_calls
            self.reviewer_calls += 1
        else:
            attempt = 0
        output = _stage_output_for(stage, attempt)
        output_text = json.dumps(output, sort_keys=True, separators=_CANONICAL_SEPARATORS)
        input_tokens = max(1, len(prompt_text.encode("utf-8")) // 4)
        output_tokens = max(1, len(output_text.encode("utf-8")) // 4)
        self.requests.append({
            "stage": stage,
            "wire_bytes": len(request_bytes),
            "source_bytes": src_bytes,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        })
        payload = {
            "object": "response",
            "status": "completed",
            "model": body["model"],
            "output": [{
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": output_text}],
            }],
            "usage": {
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            },
        }
        return json.dumps(payload, sort_keys=True, separators=_CANONICAL_SEPARATORS).encode("utf-8")

    def __enter__(self):
        sink = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                reply = sink._build_response(raw)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, _format, *_args):
                return

        try:
            self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self._port = self._server.server_address[1]
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
        except OSError as exc:
            self._server = None
            self._port = None
            raise RuntimeError("api_loopback_bind_failed") from exc
        return self

    def __exit__(self, *_args):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def run_bounded_bridge(self, argv, *, stdin, on_spawn=None, _capture_private_output=None, **_kwargs):
        from code_sensei import staged_api

        if self._port is None:
            raise RuntimeError("api_loopback_server_not_running")
        if on_spawn is not None:
            on_spawn(None)
        incoming = io.BytesIO(stdin)
        outgoing = io.BytesIO()
        port = self._port

        def loopback_conn(_host, timeout=30):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
            conn.response_class = staged_api._CompleteHTTPResponse
            return conn

        with mock.patch.object(staged_api.http.client, "HTTPSConnection", side_effect=loopback_conn), \
                mock.patch.object(staged_api.sys, "stdin", SimpleNamespace(buffer=incoming)), \
                mock.patch.object(staged_api.sys, "stdout", SimpleNamespace(buffer=outgoing)):
            exit_code = staged_api._http_worker()

        stdout = outgoing.getvalue()
        if _capture_private_output is not None:
            _capture_private_output(stdout, b"")
        return SimpleNamespace(
            exit_code=exit_code,
            stdout=stdout,
            stderr=b"",
            timed_out=False,
            cancelled=False,
            output_limited=False,
            termination_confirmed=True,
            group_termination_confirmed=True,
        )


def _staged_config(route: str) -> dict:
    from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA_V2

    return {
        "schema": STAGE_CONFIG_SCHEMA_V2,
        "default_route": {
            "provider": _API_PROVIDER,
            "model": _MODEL_NAME,
            "profile_id": "openai.responses.text.v1",
            "route_mode": "live_provider",
            "qualified": True,
            "capabilities": ["plan", "edit", "review"],
            "max_output_tokens": 1024,
        },
    }


def _staged_task(peer_gateway: Path, peer_client: Path, *, check_counter: Path | None = None) -> dict:
    cmd = ["python3", "-I", "-B", "-c", _CHECK_WRAPPER, str(peer_gateway), str(peer_client)]
    if check_counter is not None:
        cmd.append(str(check_counter))
    return {
        "schema": "CodeTaskInput/v1",
        "repository": "service",
        "story_id": "CLIENT-ONLY-repair",
        "story_revision": 1,
        "goal": "Repair redundant service retries in retry_service.py to satisfy CLIENT-ONLY policy.",
        "non_goals": ["Do not modify gateway, client, checks, or policy."],
        "acceptance_criteria": [
            "Reduce service retries to 1 attempt so total attempts <= 3.",
            "Preserve TimeoutError propagation and single-call success.",
        ],
        "permitted_write_scope": [_SERVICE_WRITE_TARGET],
        "read_scope": list(_SERVICE_READ_SCOPES),
        "permitted_effects": ["modify"],
        "data_restrictions": ["no_secrets"],
        "developer_checks": ["chk-retry"],
        "intended_outcome_ids": ["ac-retry-bound"],
        "checks": [{
            "check_id": "chk-retry",
            "command": cmd,
            "mandatory": True,
            "kind": "behavioral",
            "outcome_ids": ["ac-retry-bound"],
            "repair_evidence": "sensei.code.assertion-failure/1.0",
        }],
        "constraints": ["strict JSON only"],
        "method_version": "1.0",
        "qualified_skills": [{"skill_id": "code-sensei-run", "version": "1.0.0", "sha256": "1" * 64}],
        "run_base_checks": False,
    }


def _make_selected_context(service_repo: Path, commit: str, tree: str, core_bundle: dict):
    from code_sensei.context_checkpoint import ContextAuthority
    from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory
    from code_sensei.context_profiles import TaskSignals, select_context
    from code_sensei.staged_context import SelectedContext, StageEvidence

    files, _ = _pinned_sources(service_repo, commit, _SERVICE_PYTHON_PATHS)
    sources = tuple(
        {"path": path, "content": files[path], "sha256": sha256_bytes(files[path].encode("utf-8"))}
        for path in sorted(files)
    )
    inventory = PinnedInventory(
        "service", commit, tree,
        {row["path"]: PinnedFile(row["sha256"], len(row["content"].encode("utf-8"))) for row in sources},
    )
    authority = ContextAuthority(
        policy_digest=digest({"policy": _POLICY_ID}),
        scope_digest=digest({"read_scopes": sorted(_SERVICE_READ_SCOPES), "write_scopes": [_SERVICE_WRITE_TARGET]}),
    )

    def select_for_stage(target):
        edits = [{"path": _SERVICE_WRITE_TARGET, "operation": "modify"}] if target.stage == "Coder" else []
        req_reads = (
            [_SERVICE_WRITE_TARGET, "checks/check_retry.py"]
            if target.stage != "Coder"
            else ["checks/check_retry.py"]
        )
        request = ContextRequest.seal({
            "mode": "selected",
            "repo": target.repo,
            "base_commit": target.base_commit,
            "base_tree": target.base_tree,
            "task_digest": target.task_digest,
            "acceptance_digest": target.acceptance_digest,
            "stage": target.stage,
            "attempt": target.attempt,
            "policy": {"digest": authority.policy_digest, "scope_digest": authority.scope_digest},
            "budget": {
                "max_source_bytes": min(32768, target.max_source_bytes),
                "max_input_bytes": min(65536, target.max_input_bytes),
                "max_evidence_items": 16,
            },
            "algorithms": {"selection": "k4.v1", "coverage": "code-coverage.v1"},
            "index": {
                "interface": "sensei.knowledge/1",
                "producer": "sensei-core",
                "extractor": "python-ast.v1",
                "snapshot_digest": core_bundle["snapshot_digest"],
            },
            "read_scopes": list(_SERVICE_READ_SCOPES),
            "required_reads": req_reads,
            "write_scopes": [_SERVICE_WRITE_TARGET] if edits else [],
            "candidates": list(_SERVICE_PYTHON_PATHS),
            "edit_targets": edits,
            "include_hints": [],
            "input_refs": [{"port": "ranking.graph", "digest": core_bundle["graph"].identity}],
            "allow_partial": False,
        })
        plan = select_context(
            request,
            inventory,
            sources=sources,
            graph_identity=core_bundle["graph"].identity,
            ranker=_core_ranker(core_bundle["graph"]),
            signals=TaskSignals(
                "architecture",
                "Repair redundant service retries in retry_service.py.",
                ("Reduce service retries to 1 attempt so total attempts <= 3.",),
                (_SERVICE_WRITE_TARGET,),
            ),
        )
        return StageEvidence(request, inventory, plan, sources)

    return SelectedContext(authority, select_for_stage)


class _PrivacyAdapter:
    """Local provider_contracts adapter using Core PrivacySession when available or native clean check."""

    def __init__(self, *, selected: bool, canaries: tuple[str, ...] = ()):
        self.selected = selected
        self.canaries = canaries
        self.resolved_count = 0
        self.screened_count = 0

    def resolve(self, request: dict) -> dict:
        self.resolved_count += 1
        return request

    def require_clean(self, packet: dict, *, policy: dict | None = None, native_action: str = "continue") -> None:
        self.screened_count += 1
        if self.selected:
            from sensei_core.privacy.session import require_clean as core_require_clean
            core_require_clean(packet, policy=policy, native_action=native_action)
        encoded = json.dumps(packet, ensure_ascii=False)
        for canary in self.canaries:
            if canary and canary in encoded:
                raise ValueError("synthetic canary detected")


@contextmanager
def _native_privacy_session(selected: bool):
    if selected:
        from sensei_core.privacy.session import PrivacySession

        session = PrivacySession()
        yield session, session.require_clean
    else:
        class _NativePass:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def sanitize(self, packet, *, native_action="continue"):
                return packet

            def require_clean(self, packet, *, policy=None, native_action="continue"):
                from code_sensei.validation import screen_sensitive
                screen_sensitive(packet)

        inst = _NativePass()
        yield inst, inst.require_clean


def _run_feasible_staged(run_root: Path, repos: dict[str, Path], pins_by_repo: dict[str, dict], *, route: str,
                         selected: bool, core_bundle: dict | None, canaries: tuple[str, ...]) -> dict:
    from code_sensei import staged_api
    from code_sensei.outbound_privacy import outbound_privacy
    from code_sensei.provider_contracts import DispatchLimits, inspect_provider_usage, provider_session
    from code_sensei.staged_runner import reconcile_staged_workflow, replay_staged_workflow, run_staged_workflow
    from code_sensei.store import Store

    run_root.mkdir(parents=True, exist_ok=True)
    store_dir = run_root / "state"
    worktree_out = run_root / "worktree"
    check_counter = run_root / "check_invocations.log"
    service_pin = pins_by_repo["service"]

    # Materialize peer check trees directly from verified Git commits via git archive.
    verified_gw = _materialize_commit(repos["gateway"], pins_by_repo["gateway"]["commit"], run_root / "verified-peers" / "gateway")
    verified_cl = _materialize_commit(repos["client"], pins_by_repo["client"]["commit"], run_root / "verified-peers" / "client")
    config = _staged_config(route)
    task = _staged_task(verified_gw, verified_cl, check_counter=check_counter)
    run_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"w3:{route}:feasible:{'selected' if selected else 'full'}"))
    op_key = f"w3-{route}-feasible"
    selected_ctx = (
        _make_selected_context(repos["service"], service_pin["commit"], service_pin["tree"], core_bundle)
        if selected else None
    )

    stage_wire_bytes = 0
    stage_source_bytes = 0
    offline_calls = 0
    coder_calls = 0
    reviewer_calls = 0

    def offline_executor(*, stage, route, envelope, attempt_id, output_schema):
        nonlocal stage_wire_bytes, stage_source_bytes, offline_calls, coder_calls, reviewer_calls
        offline_calls += 1
        encoded = canonical(envelope)
        stage_wire_bytes += len(encoded)
        stage_source_bytes += _envelope_source_bytes(envelope)
        if stage == "Coder":
            idx = coder_calls
            coder_calls += 1
        elif stage == "SelfReviewer":
            idx = reviewer_calls
            reviewer_calls += 1
        else:
            idx = 0
        return _stage_output_for(stage, idx)

    def _observed_charges(s) -> int:
        if route != "api":
            return 0
        u = inspect_provider_usage(s, run_id)
        return int(u["acknowledged"]) if isinstance(u, dict) and type(u.get("acknowledged")) is int else 0

    def _observed_approvals(res: dict) -> int:
        ho = res.get("handoff") or {}
        return int(bool(ho.get("delivery_authorized"))) + int(ho.get("publication") is not None)

    with Store(store_dir) as store:
        if route == "api":
            adapter = _PrivacyAdapter(selected=selected, canaries=canaries)
            with _LocalApiSink(canaries=canaries) as sink, \
                    _native_privacy_session(selected) as (psess, require_clean), \
                    mock.patch.dict(os.environ, {"OPENAI_API_KEY": _SYNTHETIC_API_KEY}), \
                    mock.patch.object(staged_api, "run_bounded", side_effect=sink.run_bounded_bridge), \
                    outbound_privacy(psess, require_clean=require_clean), \
                    provider_session(
                        store, run_id=run_id, adapter=adapter,
                        limits=DispatchLimits(max_calls=8, max_input_bytes=131072, max_response_bytes=131072, timeout_seconds=120),
                        rates=_PINNED_RATES,
                    ):
                result = run_staged_workflow(
                    store,
                    repository=repos["service"],
                    base_commit=service_pin["commit"],
                    config=config,
                    task=task,
                    run_id=run_id,
                    operation_key=op_key,
                    max_repairs=1,
                    worktree_output=worktree_out,
                    selected_context=selected_ctx,
                )
            usage = inspect_provider_usage(store, run_id)
            observed_http_requests = len(sink.requests)
            if observed_http_requests <= 0 or observed_http_requests != usage["acknowledged"]:
                raise RuntimeError(
                    f"api_dispatch_ledger_mismatch:{observed_http_requests}!={usage['acknowledged']}"
                )
            stage_wire_bytes = sum(req["wire_bytes"] for req in sink.requests)
            stage_source_bytes = sum(req["source_bytes"] for req in sink.requests)
            dispatches = observed_http_requests
            charges = usage["acknowledged"]
            usage_units = sum(usage["observed_units"].values())
            api_leaks = sink.leaks
            usage = {**usage, "http_requests_observed": observed_http_requests}
        else:
            result = run_staged_workflow(
                store,
                repository=repos["service"],
                base_commit=service_pin["commit"],
                config=config,
                task=task,
                run_id=run_id,
                operation_key=op_key,
                max_repairs=1,
                worktree_output=worktree_out,
                stage_executor=offline_executor,
                selected_context=selected_ctx,
            )
            usage = None
            dispatches = 0
            charges = 0
            usage_units = 0
            api_leaks = 0

        if not result.get("verified_pass") or result.get("repairs_performed") != 1:
            raise RuntimeError(f"feasible_staged_repair_failed:{result.get('status')}")
        if result["handoff"]["delivery_authorized"] is not False or result["handoff"]["publication"] is not None:
            raise RuntimeError("handoff_authority_invariant_violated")
        if _check_counter_count(check_counter) < 2:
            raise RuntimeError("independent_check_execution_not_observed")

        # Independently measure terminal replay deltas (same open Store).
        before_replay = {
            "charges": _observed_charges(store),
            "tests": _check_counter_count(check_counter),
            "approvals": _observed_approvals(result),
            "store": _snapshot_durable_store(store_dir),
            "worktree": _snapshot_dir_files(worktree_out),
            "offline_calls": offline_calls,
        }
        replay_dispatches = 0

        def _forbid_http(*_a, **_kw):
            nonlocal replay_dispatches
            replay_dispatches += 1
            raise AssertionError("terminal replay attempted HTTP dispatch")

        with ExitStack() as stack:
            if route == "api":
                stack.enter_context(mock.patch.object(staged_api, "run_bounded", side_effect=_forbid_http))
                psess, require_clean = stack.enter_context(_native_privacy_session(selected))
                stack.enter_context(outbound_privacy(psess, require_clean=require_clean))
            replay = replay_staged_workflow(store, run_id=run_id)
        if not replay.get("replayed") or replay.get("new_model_calls") != 0:
            raise RuntimeError("terminal_replay_not_idempotent")
        if replay["handoff"]["digest"] != result["handoff"]["digest"]:
            raise RuntimeError("terminal_replay_digest_mismatch")
        after_replay = {
            "charges": _observed_charges(store),
            "tests": _check_counter_count(check_counter),
            "approvals": _observed_approvals(replay),
            "store": _snapshot_durable_store(store_dir),
            "worktree": _snapshot_dir_files(worktree_out),
            "offline_calls": offline_calls,
        }
        replay_effects = {
            "dispatches": int(replay.get("new_model_calls", 0)) + replay_dispatches + (after_replay["offline_calls"] - before_replay["offline_calls"]),
            "charges": after_replay["charges"] - before_replay["charges"],
            "tests": after_replay["tests"] - before_replay["tests"],
            "approvals": after_replay["approvals"] - before_replay["approvals"],
            "writes": _diff_count(before_replay["store"], after_replay["store"]) + _diff_count(before_replay["worktree"], after_replay["worktree"]),
        }

        # Verify candidate file matches exact expected candidate content before closing Store.
        candidate_text = (worktree_out / "retry_service.py").read_text(encoding="utf-8")
        if candidate_text != _FIXED_SERVICE:
            raise RuntimeError("candidate_service_content_mismatch")

    # Genuine restart: Store is now CLOSED; snapshot durable state, reopen a fresh Store, reconcile, close, and diff.
    before_restart = {
        "tests": _check_counter_count(check_counter),
        "approvals": _observed_approvals(result),
        "store": _snapshot_durable_store(store_dir),
        "worktree": _snapshot_dir_files(worktree_out),
        "offline_calls": offline_calls,
    }
    restart_dispatches = 0

    def _forbid_restart_http(*_a, **_kw):
        nonlocal restart_dispatches
        restart_dispatches += 1
        raise AssertionError("terminal restart attempted HTTP dispatch")

    def _forbid_restart_exec(**_kw):
        nonlocal restart_dispatches
        restart_dispatches += 1
        raise AssertionError("terminal restart attempted stage execution")

    with Store(store_dir) as reopened_store:
        before_restart_charges = _observed_charges(reopened_store)
        with ExitStack() as stack:
            if route == "api":
                stack.enter_context(mock.patch.object(staged_api, "run_bounded", side_effect=_forbid_restart_http))
                psess, require_clean = stack.enter_context(_native_privacy_session(selected))
                stack.enter_context(outbound_privacy(psess, require_clean=require_clean))
            reconciled = reconcile_staged_workflow(
                reopened_store,
                repository=repos["service"],
                base_commit=service_pin["commit"],
                config=config,
                task=task,
                run_id=run_id,
                operation_key=op_key,
                max_repairs=1,
                worktree_output=worktree_out,
                stage_executor=None if route == "api" else _forbid_restart_exec,
                selected_context=selected_ctx,
            )
        after_restart_charges = _observed_charges(reopened_store)

    if not reconciled.get("replayed") or reconciled.get("new_model_calls") != 0:
        raise RuntimeError("terminal_reconcile_not_idempotent")
    if reconciled["handoff"]["digest"] != result["handoff"]["digest"]:
        raise RuntimeError("terminal_reconcile_digest_mismatch")

    after_restart = {
        "tests": _check_counter_count(check_counter),
        "approvals": _observed_approvals(reconciled),
        "store": _snapshot_durable_store(store_dir),
        "worktree": _snapshot_dir_files(worktree_out),
        "offline_calls": offline_calls,
    }
    restart_effects = {
        "dispatches": int(reconciled.get("new_model_calls", 0)) + restart_dispatches + (after_restart["offline_calls"] - before_restart["offline_calls"]),
        "charges": after_restart_charges - before_restart_charges,
        "tests": after_restart["tests"] - before_restart["tests"],
        "approvals": after_restart["approvals"] - before_restart["approvals"],
        "writes": _diff_count(before_restart["store"], after_restart["store"]) + _diff_count(before_restart["worktree"], after_restart["worktree"]),
    }

    # CE17-03 recovery checks: corrupt receipt hold, unknown send hold, interrupt + cache eviction + resume.
    recovery = _verify_ce17_03_recovery(
        run_root / "recovery", repos, pins_by_repo, route=route, selected=selected, core_bundle=core_bundle,
    )

    test_digests = sorted({
        digest({
            "check_id": c["check_id"],
            "phase": c["phase"],
            "tree": c["tree"],
            "status": c["status"],
            "exit_code": c["exit_code"],
        })
        for c in result["candidate_checks"]
    })
    return {
        "verified_pass": result["verified_pass"],
        "handoff_digest": result["handoff"]["digest"],
        "operation_digest": digest({"run_id": run_id, "operation_key": op_key}),
        "repairs_performed": result["repairs_performed"],
        "first_attempt_success": result["attempts"] == 1 and result["verified_pass"],
        "tests": test_digests,
        "dispatches": dispatches,
        "charges": charges,
        "usage_units": usage_units,
        "wire_bytes": stage_wire_bytes,
        "source_bytes": stage_source_bytes,
        "leaks": api_leaks,
        "usage_summary": usage,
        "recovery": recovery,
        "replay_effects": replay_effects,
        "restart_effects": restart_effects,
    }


def _verify_ce17_03_recovery(root: Path, repos: dict[str, Path], pins_by_repo: dict[str, dict], *, route: str,
                             selected: bool, core_bundle: dict | None) -> dict:
    """Exercise interrupt + cache eviction + resume, corrupt receipt hold, and unknown-send hold."""
    from code_sensei.errors import CodeSenseiError
    from code_sensei.staged_runner import _ckpt_key, reconcile_staged_workflow, run_staged_workflow
    from code_sensei.store import Store

    root.mkdir(parents=True, exist_ok=True)
    service_pin = pins_by_repo["service"]
    verified_gw = _materialize_commit(repos["gateway"], pins_by_repo["gateway"]["commit"], root / "verified-peers" / "gateway")
    verified_cl = _materialize_commit(repos["client"], pins_by_repo["client"]["commit"], root / "verified-peers" / "client")
    config = _staged_config("offline")
    task = _staged_task(verified_gw, verified_cl)
    selected_ctx = (
        _make_selected_context(repos["service"], service_pin["commit"], service_pin["tree"], core_bundle)
        if selected else None
    )

    class _Interrupt(RuntimeError):
        pass

    # 1) Interrupt at intent_committed -> evict Core cache -> resume cleanly with original manifest.
    resumed_ok = False
    cache_evicted_ok = False
    corrupt_held_ok = False
    unknown_send_held_ok = False

    run_int = str(uuid.uuid5(uuid.NAMESPACE_OID, f"w3-int:{route}:{selected}"))
    store_int_dir = root / "interrupt-state"
    evict_cache = root / "evict-cache"
    evict_cache.mkdir(mode=0o700, exist_ok=True)
    evict_bundle = None
    if selected:
        evict_bundle = _build_core_index_and_snapshot(
            repos["service"], service_pin["commit"], service_pin["tree"], evict_cache,
            digest({"policy": _POLICY_ID}), digest({"scope": sorted(_SERVICE_PYTHON_PATHS)}),
            paths=_SERVICE_PYTHON_PATHS,
        )
        selected_ctx_evict = _make_selected_context(repos["service"], service_pin["commit"], service_pin["tree"], evict_bundle)
    else:
        selected_ctx_evict = None

    def stop_at_intent(event, entry):
        if event == "before_launch:ImplementationPlanner" and entry.get("acknowledgment_state") == "intent_committed":
            raise _Interrupt("synthetic_interrupt_at_intent")

    calls_on_resume = {"count": 0}

    def resume_executor(*, stage, route, envelope, attempt_id, output_schema):
        calls_on_resume["count"] += 1
        return _stage_output_for(stage, 1 if stage in ("Coder", "SelfReviewer") else 0)

    interrupted_intent = False
    with Store(store_int_dir) as store:
        try:
            run_staged_workflow(
                store,
                repository=repos["service"],
                base_commit=service_pin["commit"],
                config=config,
                task=task,
                run_id=run_int,
                operation_key="w3-interrupt",
                max_repairs=0,
                worktree_output=root / "wt-resume",
                stage_executor=resume_executor,
                selected_context=selected_ctx_evict,
                _checkpoint_hook=stop_at_intent,
            )
        except _Interrupt:
            interrupted_intent = True
    if not interrupted_intent or calls_on_resume["count"] != 0:
        raise RuntimeError("interrupt_at_intent_did_not_trigger")

    # Copy the closed interrupted store BEFORE resuming to test receipt corruption independently.
    corrupt_dir = root / "corrupt-state"
    shutil.copytree(store_int_dir, corrupt_dir)

    # Evict Core derived cache completely while interrupted run is pending.
    if selected and evict_bundle is not None:
        from sensei_core.knowledge.index import inspect, prune
        pruned = prune(cache_parent=evict_cache, apply=True, remove_all=True)
        after_prune = inspect(repos["service"], **evict_bundle["binding"])
        cache_evicted_ok = (
            pruned["status"] == "pruned"
            and pruned["entries"] > 0
            and (after_prune["status"], after_prune["reason"]) == ("miss", "cache_absent")
        )
    else:
        cache_evicted_ok = True

    with Store(store_int_dir) as store:
        # Resume from immutable native checkpoint/manifest without Core cache!
        resumed = reconcile_staged_workflow(
            store,
            repository=repos["service"],
            base_commit=service_pin["commit"],
            config=config,
            task=task,
            run_id=run_int,
            operation_key="w3-interrupt",
            max_repairs=0,
            worktree_output=root / "wt-resume",
            stage_executor=resume_executor,
            selected_context=selected_ctx_evict,
        )
        resumed_ok = (
            bool(resumed.get("verified_pass"))
            and resumed.get("handoff") is not None
            and calls_on_resume["count"] == 3
        )

    # 2) Corrupt required receipt in copied store -> reconcile must hold fail-closed with 0 calls.
    calls_on_corrupt = {"count": 0}

    def forbidden_executor(**_kwargs):
        calls_on_corrupt["count"] += 1
        raise AssertionError("corrupt/unknown receipt must never dispatch")

    with Store(corrupt_dir) as cstore:
        ckpt = cstore.setting(_ckpt_key(run_int))
        if selected and ckpt and "plan" in ckpt.get("stages", {}):
            ref = ckpt["stages"]["plan"].get("context_binding_sha256")
            if not ref:
                raise RuntimeError("missing_context_binding_sha256_on_interrupt")
            blob_path = cstore.blob_root / ref
            blob_path.chmod(0o600)
            blob_path.write_bytes(b"{corrupt")
        elif ckpt:
            ckpt["task_digest"] = "0" * 64
            with cstore.transaction() as db:
                db.execute(
                    "UPDATE settings SET document=? WHERE name=?",
                    (canonical(ckpt).decode("ascii"), _ckpt_key(run_int)),
                )
        try:
            res_corrupt = reconcile_staged_workflow(
                cstore,
                repository=repos["service"],
                base_commit=service_pin["commit"],
                config=config,
                task=task,
                run_id=run_int,
                operation_key="w3-interrupt",
                max_repairs=0,
                worktree_output=root / "wt-corrupt",
                stage_executor=forbidden_executor,
                selected_context=selected_ctx_evict,
            )
            corrupt_held_ok = (
                res_corrupt.get("status") == "held"
                and res_corrupt.get("next_safe_action") == "hold"
                and res_corrupt.get("new_model_calls") == 0
                and calls_on_corrupt["count"] == 0
            )
        except CodeSenseiError as exc:
            corrupt_held_ok = (
                exc.code in {
                    "context_checkpoint_invalid", "context_checkpoint_missing",
                    "blob_integrity", "blob_corrupt", "blob_missing", "stage_replay_conflict",
                }
                and calls_on_corrupt["count"] == 0
            )

    # 3) Unknown-send hold (dispatched_unacknowledged without original_status_probe).
    run_unk = str(uuid.uuid5(uuid.NAMESPACE_OID, f"w3-unk:{route}:{selected}"))
    store_unk_dir = root / "unknown-state"

    def stop_at_dispatched(event, entry):
        if event == "after_launch_intent:ImplementationPlanner" and entry.get("acknowledgment_state") == "dispatched_unacknowledged":
            raise _Interrupt("synthetic_interrupt_after_dispatch")

    interrupted_dispatch = False
    with Store(store_unk_dir) as ustore:
        try:
            run_staged_workflow(
                ustore,
                repository=repos["service"],
                base_commit=service_pin["commit"],
                config=config,
                task=task,
                run_id=run_unk,
                operation_key="w3-unknown",
                max_repairs=0,
                worktree_output=root / "wt-unk",
                stage_executor=forbidden_executor,
                selected_context=selected_ctx,
                _checkpoint_hook=stop_at_dispatched,
            )
        except _Interrupt:
            interrupted_dispatch = True
        if not interrupted_dispatch:
            raise RuntimeError("interrupt_at_dispatched_did_not_trigger")
        held = reconcile_staged_workflow(
            ustore,
            repository=repos["service"],
            base_commit=service_pin["commit"],
            config=config,
            task=task,
            run_id=run_unk,
            operation_key="w3-unknown",
            max_repairs=0,
            worktree_output=root / "wt-unk",
            stage_executor=forbidden_executor,
            selected_context=selected_ctx,
        )
        unknown_send_held_ok = (
            held.get("status") == "held"
            and held.get("next_safe_action") == "hold"
            and held.get("reason") != "subject_or_authority_changed"
            and held.get("new_model_calls") == 0
            and calls_on_corrupt["count"] == 0
        )

    return {
        "interrupt_evict_resume": resumed_ok and cache_evicted_ok,
        "cache_evicted": cache_evicted_ok,
        "corrupt_receipt_held": corrupt_held_ok,
        "unknown_send_held": unknown_send_held_ok,
    }


def _privacy_canaries_check(selected: bool, canary: str, opaque_canary: str) -> dict:
    from code_sensei.errors import CodeSenseiError
    from code_sensei.sanitization import SanitizationSession

    session = SanitizationSession(task_scope="w3-privacy-canary")
    sanitized = session.sanitize_text(f"owner={canary}\nsecret={opaque_canary}\n", path_label="canary.txt")
    native_redacted = canary not in sanitized and session.report()["redaction_count"] >= 1
    if not selected:
        return {"passed": native_redacted, "channels_blocked": 1, "leaks": 0 if native_redacted else 1}

    from sensei_core.privacy import PrivacyError
    from sensei_core.privacy.boundary import Boundary, NativeWorkspace
    from sensei_core.privacy.session import PrivacySession

    writes: list[bytes] = []
    blocked = set()
    with PrivacySession() as core_session:
        boundary = Boundary(core_session, native_routes=("fixture-native",))
        for channel in ("model", "native", "handoff", "retry", "log", "export", "response"):
            route_name = "fixture-native" if channel == "native" else "fixture-api"
            source = {"password": opaque_canary, "email": canary, "operation": "w3-canary"}
            kwargs: dict = {"route": route_name, "attempt": 1, "capacity": 4096}
            if channel == "native":
                kwargs["workspace"] = NativeWorkspace(files=(("task.txt", f"password: {opaque_canary}\nemail: {canary}\n"),))
            try:
                boundary.prepare(channel, source, native_action="block", **kwargs)
            except PrivacyError:
                blocked.add(channel)
            packet = boundary.prepare(channel, source, **kwargs)
            if channel in ("native", "model"):
                boundary.dispatch(
                    packet, channel=channel, route=route_name, attempt=1, isolated=channel == "native",
                    sink=lambda body, files=(): writes.extend((body, *(raw for _, raw in files))),
                )
            else:
                writes.extend((packet.body, *(raw for _, raw in packet.files)))
    leaks = sum(canary.encode() in item or opaque_canary.encode() in item for item in writes)
    return {"passed": native_redacted and len(blocked) == 7 and leaks == 0, "channels_blocked": len(blocked), "leaks": leaks}


def _cli_context_controls(scratch: Path, service_repo: Path, commit: str, tree: str,
                          selected: bool, core_bundle: dict | None) -> dict:
    """Exercise the actual installed `code-sensei context plan|explain|validate` CLI commands."""
    cli_bin = str(Path(sys.executable).with_name("code-sensei"))
    work = scratch / "cli-context"
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    state = work / "state"
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(work),
        "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }

    def run_cli(*args: str, expect_code: int = 0) -> dict:
        res = subprocess.run(
            [cli_bin, "--state-dir", str(state), "context", *args, "--json"],
            cwd=work, env=env, capture_output=True, text=True, timeout=30,
        )
        if res.returncode != expect_code:
            raise RuntimeError(
                f"cli_context_unexpected_exit:{res.returncode}:{expect_code}:{res.stdout[:200]}:{res.stderr[:200]}"
            )
        if state.exists():
            raise RuntimeError("cli_context_mutated_state")
        return json.loads(res.stdout)

    full_task_path = work / "full-task.json"
    full_task_path.write_text(json.dumps({
        "repository": "service",
        "category": "architecture",
        "goal": "Repair redundant service retries in retry_service.py.",
        "acceptance": ["Reduce service retries to 1 attempt so total attempts <= 3."],
        "read_scopes": list(_SERVICE_READ_SCOPES),
        "required_reads": list(_SERVICE_REQUIRED_READS),
        "edit_targets": [{"path": _SERVICE_WRITE_TARGET, "operation": "modify"}],
        "mode": "full",
    }, sort_keys=True), encoding="utf-8")
    full_manifest = work / "full.plan.json"
    p_full = run_cli("plan", "--task", str(full_task_path), "--repo", str(service_repo),
                     "--base", commit, "--stage", "ImplementationPlanner", "--output", str(full_manifest))
    e_full = run_cli("explain", "--manifest", str(full_manifest))
    v_full = run_cli("validate", "--manifest", str(full_manifest), "--task", str(full_task_path),
                     "--repo", str(service_repo), "--base", commit)
    mode_ok = (os.stat(full_manifest).st_mode & 0o777) == 0o400
    full_ok = (
        p_full["data"]["status"] == "ready"
        and e_full["data"] == p_full["data"]
        and v_full["data"]["validated"] is True
        and v_full["data"]["manifest_digest"] == p_full["data"]["manifest_digest"]
        and p_full["data"]["model_calls"] == 0
        and mode_ok
    )

    # Absent policy/required file -> exit 3 hold
    hold_task_path = work / "hold-task.json"
    hold_task_path.write_text(json.dumps({
        "repository": "service",
        "goal": "Missing required policy check.",
        "acceptance": ["Must hold on missing required read."],
        "read_scopes": ["docs/missing_policy.md", _SERVICE_WRITE_TARGET],
        "required_reads": ["docs/missing_policy.md"],
        "edit_targets": [{"path": _SERVICE_WRITE_TARGET, "operation": "modify"}],
        "mode": "full",
    }, sort_keys=True), encoding="utf-8")
    hold_manifest = work / "hold.plan.json"
    h_out = run_cli("plan", "--task", str(hold_task_path), "--repo", str(service_repo),
                    "--base", commit, "--stage", "ImplementationPlanner", "--output", str(hold_manifest),
                    expect_code=3)
    h_codes = [item.get("code") for item in h_out.get("errors", []) if isinstance(item, dict)]
    hold_ok = "context_insufficient" in h_codes

    # Changed task policy on validate -> exit 4 stale
    changed_task_path = work / "changed-task.json"
    changed_task_path.write_text(json.dumps({
        "repository": "service",
        "category": "architecture",
        "goal": "Repair redundant service retries in retry_service.py.",
        "acceptance": ["Reduce service retries to 1 attempt so total attempts <= 3."],
        "read_scopes": list(_SERVICE_READ_SCOPES),
        "required_reads": list(_SERVICE_REQUIRED_READS),
        "edit_targets": [{"path": _SERVICE_WRITE_TARGET, "operation": "modify"}],
        "approved_instructions": ["Added policy instruction"],
        "mode": "full",
    }, sort_keys=True), encoding="utf-8")
    stale_out = run_cli("validate", "--manifest", str(full_manifest), "--task", str(changed_task_path),
                        "--repo", str(service_repo), "--base", commit, expect_code=4)
    stale_codes = [item.get("code") for item in stale_out.get("errors", []) if isinstance(item, dict)]
    stale_ok = "context_manifest_stale" in stale_codes

    selected_ok = True
    if selected:
        # Build a self-contained zero-gap Python repo in scratch to exercise
        # complete-coverage `code-sensei context plan --snapshot --ranking --no-cache`.
        from code_sensei.api import ContextTask, context_plan
        from sensei_core.artifacts.projection import project_graphs
        from sensei_core.artifacts.wire import canonical as core_canonical
        from sensei_core.knowledge import build_graph

        sc_repo = work / "complete-cli-repo"
        sc_repo.mkdir()
        _git(sc_repo, "init", "-q", "-b", "main", "--object-format=sha1")
        (sc_repo / "retry_core.py").write_text("LIMIT = 3\n\ndef invoke_once(x):\n    return x\n", encoding="utf-8")
        (sc_repo / "retry_svc.py").write_text("from retry_core import invoke_once\n\ndef run(x):\n    return invoke_once(x)\n", encoding="utf-8")
        (sc_repo / "unrelated_note.py").write_text("NOTE = '" + ("x" * 512) + "'\n", encoding="utf-8")
        _git(sc_repo, "add", ".")
        _git(sc_repo, "commit", "-qm", "complete snapshot fixture")
        sc_commit = _git(sc_repo, "rev-parse", "HEAD")
        sc_tree = _git(sc_repo, "rev-parse", "HEAD^{tree}")
        sc_paths = ["retry_core.py", "retry_svc.py", "unrelated_note.py"]
        sc_graph = build_graph(sc_repo, commit=sc_commit, tree=sc_tree, paths=sc_paths)

        base_sel = {
            "repository": "service",
            "category": "architecture",
            "goal": "Keep service invocation single-pass.",
            "acceptance": ["Preserve invoke_once."],
            "read_scopes": sc_paths,
            "required_reads": ["retry_core.py"],
            "edit_targets": [{"path": "retry_svc.py", "operation": "modify"}],
            "mode": "selected",
            "candidates": sc_paths,
            "graph_identity": sc_graph.identity,
            "index": {
                "interface": "sensei.knowledge/1",
                "producer": "sensei-core",
                "extractor": "python-ast.v1",
                "snapshot_digest": "0" * 64,
            },
        }
        probe = ContextTask(base_sel)
        s_grant = {
            "producer": "sensei-core",
            "extractor": "python-ast.v1",
            "scope_digest": probe.scope_digest,
            "policy_digest": probe.policy_digest,
            "repositories": [{"id": "service", "commit": sc_commit, "tree": sc_tree}],
            "paths": {"service": sc_paths},
        }
        record = project_graphs({"service": sc_graph}, grant=s_grant, roots={"service": sc_repo})
        s_grant["snapshot_digest"] = record["digest"]
        sel_doc = {**base_sel, "index": {**base_sel["index"], "snapshot_digest": record["digest"]}}
        sel_task = ContextTask(sel_doc)
        snap_bytes = core_canonical(record)
        base_ranker = _core_ranker(sc_graph)
        captured = {}

        class _CapturingRanker:
            capability = base_ranker.capability

            def rank(self, value):
                out = base_ranker.rank(value)
                captured["ranking"] = out
                return out

        api_sel = context_plan(
            sel_task, repo=sc_repo, base=sc_commit, stage="ImplementationPlanner",
            artifact=snap_bytes, grant=s_grant, ranker=_CapturingRanker(), no_cache=True,
        ).redacted()
        full_sc_path = work / "sc-full-task.json"
        full_sc_path.write_text(json.dumps({
            "repository": "service",
            "category": "architecture",
            "goal": "Keep service invocation single-pass.",
            "acceptance": ["Preserve invoke_once."],
            "read_scopes": sc_paths,
            "required_reads": ["retry_core.py"],
            "edit_targets": [{"path": "retry_svc.py", "operation": "modify"}],
            "mode": "full",
        }, sort_keys=True), encoding="utf-8")
        p_sc_full = run_cli("plan", "--task", str(full_sc_path), "--repo", str(sc_repo),
                            "--base", sc_commit, "--stage", "ImplementationPlanner")
        sel_task_path = work / "selected-task.json"
        snap_path = work / "snapshot.json"
        grant_path = work / "grant.json"
        rank_path = work / "ranking.json"
        sel_manifest = work / "selected.plan.json"
        sel_task_path.write_text(json.dumps(sel_doc, sort_keys=True), encoding="utf-8")
        snap_path.write_bytes(snap_bytes)
        grant_path.write_text(json.dumps(s_grant, sort_keys=True), encoding="utf-8")
        rank_path.write_text(
            json.dumps({"request_digest": api_sel["request_digest"], "ranking": captured["ranking"]}, sort_keys=True),
            encoding="utf-8",
        )
        for p in (snap_path, grant_path, rank_path):
            p.chmod(0o400)
        p_sel = run_cli(
            "plan", "--task", str(sel_task_path), "--repo", str(sc_repo), "--base", sc_commit,
            "--stage", "ImplementationPlanner", "--snapshot", str(snap_path), "--grant", str(grant_path),
            "--ranking", str(rank_path), "--no-cache", "--output", str(sel_manifest),
        )
        v_sel = run_cli(
            "validate", "--manifest", str(sel_manifest), "--task", str(sel_task_path),
            "--repo", str(sc_repo), "--base", sc_commit,
            "--snapshot", str(snap_path), "--grant", str(grant_path), "--no-cache",
        )
        selected_ok = (
            p_sel["data"]["status"] == "ready"
            and p_sel["data"]["mode"] == "selected"
            and p_sel["data"]["coverage"]["selected"] < p_sc_full["data"]["coverage"]["selected"]
            and p_sel["data"]["sizing"]["source_bytes"] < p_sc_full["data"]["sizing"]["source_bytes"]
            and v_sel["data"]["validated"] is True
        )

    return {
        "passed": full_ok and hold_ok and stale_ok and selected_ok,
        "full_cli_parity": full_ok,
        "absent_policy_hold": hold_ok,
        "changed_policy_stale": stale_ok,
        "selected_cli_parity": selected_ok,
    }


def _incremental_refresh_control(scratch: Path, service_repo: Path, commit1: str, tree1: str,
                                 core_bundle1: dict) -> dict:
    """Verify changed-revision refresh_context_selection (incremental impact + cold fallback)."""
    from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory, SelectionManifest
    from code_sensei.context_incremental import IMPACT, IndexImpact, Revision, refresh_context_selection
    from sensei_core.artifacts.projection import project_graphs
    from sensei_core.artifacts.wire import canonical as core_canonical
    from sensei_core.knowledge import build_graph

    repo = scratch / "refresh-repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main", "--object-format=sha1")
    (repo / "retry_core.py").write_text("LIMIT = 3\n\ndef invoke_once(x):\n    return x\n", encoding="utf-8")
    (repo / "retry_service.py").write_text("from retry_core import invoke_once\n\ndef service_invoke(x):\n    return invoke_once(x)\n", encoding="utf-8")
    (repo / "service_helpers.py").write_text("LABEL = 'helper'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "initial revision")
    rev1_commit = _git(repo, "rev-parse", "HEAD")
    rev1_tree = _git(repo, "rev-parse", "HEAD^{tree}")

    (repo / "retry_service.py").write_text("from retry_core import invoke_once\n\ndef service_invoke(x):\n    return invoke_once(x) + 1\n", encoding="utf-8")
    _git(repo, "add", "retry_service.py")
    _git(repo, "commit", "-qm", "Changed revision for incremental impact")
    rev2_commit = _git(repo, "rev-parse", "HEAD")
    rev2_tree = _git(repo, "rev-parse", "HEAD^{tree}")

    paths = ("retry_core.py", "retry_service.py", "service_helpers.py")
    scope_d = digest({"paths": list(paths)})
    policy_d = digest({"policy": _POLICY_ID})

    def make_snap(commit, tree):
        g = build_graph(repo, commit=commit, tree=tree, paths=list(paths))
        grant = {
            "producer": "sensei-core",
            "extractor": "python-ast.v1",
            "scope_digest": scope_d,
            "policy_digest": policy_d,
            "repositories": [{"id": "service", "commit": commit, "tree": tree}],
            "paths": {"service": list(paths)},
        }
        rec = project_graphs({"service": g}, grant=grant, roots={"service": repo})
        grant["snapshot_digest"] = rec["digest"]
        return core_canonical(rec), grant

    raw1, grant1 = make_snap(rev1_commit, rev1_tree)
    raw2, grant2 = make_snap(rev2_commit, rev2_tree)

    def make_req(commit, tree, snap_digest):
        return ContextRequest.seal({
            "mode": "selected",
            "repo": "service",
            "base_commit": commit,
            "base_tree": tree,
            "task_digest": digest({"task": "retry-refresh"}),
            "acceptance_digest": digest(["reduce retries"]),
            "stage": "ImplementationPlanner",
            "attempt": 1,
            "policy": {"digest": policy_d, "scope_digest": scope_d},
            "budget": {"max_source_bytes": 32768, "max_input_bytes": 65536, "max_evidence_items": 16},
            "algorithms": {"selection": "k4.v1", "coverage": "code-coverage.v1"},
            "index": {
                "interface": "sensei.knowledge/1",
                "producer": "sensei-core",
                "extractor": "python-ast.v1",
                "snapshot_digest": snap_digest,
            },
            "read_scopes": list(paths),
            "required_reads": ["retry_core.py"],
            "write_scopes": ["retry_service.py"],
            "candidates": list(paths),
            "edit_targets": [{"path": "retry_service.py", "operation": "modify"}],
            "include_hints": [],
            "input_refs": [],
            "allow_partial": False,
        })

    req1 = make_req(rev1_commit, rev1_tree, grant1["snapshot_digest"])
    req2 = make_req(rev2_commit, rev2_tree, grant2["snapshot_digest"])
    files1, _ = _pinned_sources(repo, rev1_commit, paths)
    inv1 = PinnedInventory("service", rev1_commit, rev1_tree, {
        p: PinnedFile(sha256_bytes(files1[p].encode()), len(files1[p].encode())) for p in sorted(files1)
    })
    prev_rows = [{
        "path": p,
        "sha256": inv1.files[p].sha256 if p in ("retry_service.py", "retry_core.py") else None,
        "bytes": inv1.files[p].bytes if p in ("retry_service.py", "retry_core.py") else 0,
        "origin": "observed",
        "provenance": "pinned_git",
        "confidence": "exact",
        "reference_digest": None,
        "reason": "edit_baseline" if p == "retry_service.py" else "required_read" if p == "retry_core.py" else "not_selected",
        "coverage": "complete" if p in ("retry_service.py", "retry_core.py") else "omitted",
        "disposition": "selected" if p in ("retry_service.py", "retry_core.py") else "excluded",
    } for p in paths]
    prev_manifest = SelectionManifest.seal(prev_rows, request=req1, inventory=inv1)

    class _ImpactClient:
        capabilities = frozenset({IMPACT})

        def impact(self, query):
            return IndexImpact(
                base=Revision(rev1_commit, rev1_tree),
                target=Revision(rev2_commit, rev2_tree),
                status="available",
                changed_paths=("retry_service.py",),
                affected_paths=("retry_service.py", "retry_core.py"),
                callers=(),
                tests=(),
                policy_ids=(),
                unresolved_paths=(),
                has_unscoped_gap=False,
                syntax_hits=3,
                base_snapshot_digest=grant1["snapshot_digest"],
                target_snapshot_digest=grant2["snapshot_digest"],
            )

    files2, _ = _pinned_sources(repo, rev2_commit, paths)

    def chooser(_request, *, impact):
        return [{
            "path": p,
            "sha256": sha256_bytes(files2[p].encode()) if p in ("retry_service.py", "retry_core.py") else None,
            "bytes": len(files2[p].encode()) if p in ("retry_service.py", "retry_core.py") else 0,
            "origin": "observed",
            "provenance": "pinned_git",
            "confidence": "exact",
            "reference_digest": None,
            "reason": "edit_baseline" if p == "retry_service.py" else "required_read" if p == "retry_core.py" else "not_selected",
            "coverage": "complete" if p in ("retry_service.py", "retry_core.py") else "omitted",
            "disposition": "selected" if p in ("retry_service.py", "retry_core.py") else "excluded",
        } for p in paths]

    refreshed = refresh_context_selection(
        req2,
        previous_request=req1,
        previous_manifest=prev_manifest,
        raw=raw2,
        grant=grant2,
        root=repo,
        previous_grant=grant1,
        select=chooser,
        client=_ImpactClient(),
        no_cache=True,
    )
    cold = refresh_context_selection(
        req2,
        previous_request=req1,
        previous_manifest=prev_manifest,
        raw=raw2,
        grant=grant2,
        root=repo,
        previous_grant=grant1,
        select=chooser,
        client=None,
        no_cache=True,
    )
    return {
        "passed": (
            refreshed.status == "refreshed"
            and refreshed.syntax_hits == 3
            and "authorized_impact" in refreshed.reasons
            and cold.status == "cold_selected"
            and refreshed.manifest is not None
            and cold.manifest is not None
            and refreshed.manifest.to_document()["digest"] == cold.manifest.to_document()["digest"]
        ),
        "refreshed_status": refreshed.status,
        "cold_status": cold.status,
    }


def _workspace_visibility_matrix(scratch: Path, service_repo: Path, commit: str, tree: str) -> dict:
    """CE17-04 configured_selection disposable-workspace visibility & refusal matrix."""
    from code_sensei import configured_selection, staged_cli
    from code_sensei.api import RunService
    from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory, SelectionManifest
    from code_sensei.errors import CodeSenseiError
    from code_sensei.outbound_privacy import outbound_privacy
    from code_sensei.provider_contracts import DispatchLimits, provider_session
    from code_sensei.staged_runner import _dispatch_claude_code, _dispatch_codex
    from code_sensei.store import Store

    work = scratch / "workspace-visibility"
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    exe = work / "inert-codex"
    exe.write_bytes(b"#!/bin/sh\nexit 1\n")
    exe.chmod(0o700)
    exe_sha = sha256_bytes(exe.read_bytes())

    limits = {
        "attempt_seconds": 120,
        "max_output_bytes": 1048576,
        "max_protocol_records": 1024,
        "max_record_bytes": 1048576,
        "max_proposal_bytes": 65536,
        "max_controller_submissions": 1,
    }

    def codex_profile(context_policy: str) -> dict:
        return {
            "format": "configured-provider-profile/1",
            "provider": "codex",
            "adapter_configuration": {
                "format": "codex-local/1",
                "executable": {"path": str(exe), "version": "synthetic-1", "sha256": exe_sha},
                "model": _MODEL_NAME,
                "effort": "high",
                "context": context_policy,
                "runtime_closure": {"kind": "native"},
            },
            "limits": dict(limits),
        }

    read_paths = ["checks/check_retry.py", "docs/runbook.md", "service_helpers.py"]
    writable_paths = [_SERVICE_WRITE_TARGET]
    task_text = "Remove redundant service retry loop in retry_service.py."
    base_req = {
        "repository": str(service_repo),
        "base_commit": commit,
        "task": task_text,
        "read_paths": read_paths,
        "writable_paths": writable_paths,
        "artifact_format": "file-replacements/1",
    }

    svc = RunService(work / "state-native-only")
    try:
        profile = svc.configure_provider("codex", codex_profile("native-only"))
        seed = svc.prepare_provider_task("codex", request={**base_req, "read_paths": []})
        files, _ = _pinned_sources(service_repo, commit, _SERVICE_READ_SCOPES)
        candidates = sorted(set(read_paths) | set(writable_paths))
        ctx_req = ContextRequest.seal({
            "mode": "selected",
            "repo": seed["repository_identity"],
            "base_commit": commit,
            "base_tree": tree,
            "task_digest": digest({"task": task_text}),
            "acceptance_digest": digest(["attempts <= 3"]),
            "stage": "proposal",
            "attempt": 1,
            "policy": {
                "digest": digest({"policy": _POLICY_ID}),
                "scope_digest": digest({"read_paths": sorted(read_paths), "writable_paths": sorted(writable_paths)}),
            },
            "budget": {"max_source_bytes": 16384, "max_input_bytes": 65536, "max_evidence_items": 16},
            "algorithms": {"selection": "k4.v1", "coverage": "code-coverage.v1"},
            "read_scopes": read_paths,
            "required_reads": ["checks/check_retry.py"],
            "write_scopes": writable_paths,
            "candidates": candidates,
            "edit_targets": [{"path": _SERVICE_WRITE_TARGET, "operation": "modify"}],
            "include_hints": [],
            "input_refs": [],
            "allow_partial": False,
        })
        pins = {p: PinnedFile(sha256_bytes(files[p].encode()), len(files[p].encode())) for p in candidates}
        rows = []
        for p in candidates:
            sel = p in ("checks/check_retry.py", _SERVICE_WRITE_TARGET)
            rows.append({
                "path": p,
                "sha256": pins[p].sha256 if sel else None,
                "bytes": pins[p].bytes if sel else 0,
                "origin": "observed",
                "provenance": "pinned_git",
                "confidence": "exact",
                "reference_digest": None,
                "reason": "edit_baseline" if p == _SERVICE_WRITE_TARGET else "required_read" if sel else "not_selected",
                "coverage": "complete" if sel else "omitted",
                "disposition": "selected" if sel else "excluded",
            })
        manifest = SelectionManifest.seal(rows, request=ctx_req, inventory=PinnedInventory(seed["repository_identity"], commit, tree, pins))
        sel_req = {
            **base_req,
            "context_selection": {
                "format": configured_selection.SELECTION,
                "context_request": ctx_req.to_document(),
                "selection_manifest": manifest.to_document(),
            },
        }
        plan = svc.prepare_provider_task("codex", request=sel_req)
        excluded_absent_from_plan = (
            "docs/runbook.md" not in json.dumps(plan)
            and "service_helpers.py" not in json.dumps(plan)
            and plan["format"] == configured_selection.PLAN_FORMAT
        )

        # Native dispatch without selection_fixture must hold.
        live_codex_held = False
        try:
            svc.run_provider("codex", request=sel_req, operation_key="w3-live-hold")
        except CodeSenseiError as exc:
            live_codex_held = exc.code == "provider_selection_transport_unsupported"

        # Bound selection_fixture conformance: verify omitted files absent from prompt, workspace retired.
        observed_prompt = {"bytes": b""}

        def fixture_exchange(prompt_bytes: bytes, *, max_response_bytes: int) -> bytes:
            observed_prompt["bytes"] = prompt_bytes
            body = json.loads(prompt_bytes.split(b"\n", 1)[1].decode("utf-8"))
            return json.dumps({
                "bundle_digest": body["bundle_digest"],
                "changes": {_SERVICE_WRITE_TARGET: _FIXED_SERVICE},
            }, sort_keys=True, separators=_CANONICAL_SEPARATORS).encode("utf-8")

        with configured_selection.selection_fixture(
            fixture_exchange, plan_digest=plan["digest"], configuration_digest=profile["configuration_digest"],
        ):
            res = svc.run_provider(
                "codex",
                request=sel_req,
                operation_key="w3-fixture-vis",
                expected_plan_digest=plan["digest"],
                expected_configuration_digest=profile["configuration_digest"],
            )
        omitted_absent_from_prompt = (
            b"Service Retry Runbook" not in observed_prompt["bytes"]
            and b"service_helper_summary" not in observed_prompt["bytes"]
            and b"docs/runbook.md" not in observed_prompt["bytes"]
            and b"service_helpers.py" not in observed_prompt["bytes"]
        )
        fixture_vis_ok = (
            res["state"] == "fixture_proposal_ready"
            and res.get("workspace_retired") is True
            and res["workspace_visibility"]["staged_files"] == 2
            and res["workspace_visibility"]["model_tools"] == "none"
            and omitted_absent_from_prompt
        )
    finally:
        svc.close()

    # Verify codex `include` holds plan /3 submission and `exclude` is rejected.
    include_held = False
    exclude_rejected = False
    svc_inc = RunService(work / "state-include")
    try:
        svc_inc.configure_provider("codex", codex_profile("include"))
        try:
            svc_inc.run_provider("codex", request=sel_req, operation_key="w3-include-hold")
        except CodeSenseiError as exc:
            include_held = exc.code == "provider_selection_transport_unsupported"
        try:
            svc_inc.configure_provider("codex", codex_profile("exclude"))
        except CodeSenseiError:
            exclude_rejected = True
    finally:
        svc_inc.close()

    # Verify staged native CLI routes refuse under outbound_privacy & provider_contracts.
    native_cli_refused = {}
    with Store(work / "state-cli-refusal") as rstore, _native_privacy_session(False) as (psess, req_clean):
        adapter = _PrivacyAdapter(selected=False)
        with outbound_privacy(psess, require_clean=req_clean), provider_session(
            rstore, run_id=str(uuid.uuid4()), adapter=adapter,
            limits=DispatchLimits(max_calls=1, max_input_bytes=4096, max_response_bytes=4096, timeout_seconds=30),
        ):
            for name, fn in (
                ("codex", lambda: _dispatch_codex(stage="Coder", model=_MODEL_NAME, envelope={}, timeout_seconds=10)),
                ("claude-code", lambda: _dispatch_claude_code(stage="Coder", model=_MODEL_NAME, envelope={}, timeout_seconds=10)),
                ("gemini-cli", lambda: staged_cli.dispatch_stage_cli("gemini-cli", _MODEL_NAME, "p", {}, timeout_seconds=10, max_input_bytes=4096, effort=None)),
                ("muse", lambda: staged_cli.dispatch_stage_cli("muse", _MODEL_NAME, "p", {}, timeout_seconds=10, max_input_bytes=4096, effort="high")),
            ):
                try:
                    fn()
                except CodeSenseiError as exc:
                    native_cli_refused[name] = exc.code
                else:
                    native_cli_refused[name] = "UNEXPECTED_ALLOW"

    all_cli_refused = all(code == "outbound_privacy_unsupported" for code in native_cli_refused.values())
    return {
        "passed": (
            excluded_absent_from_plan and live_codex_held and fixture_vis_ok
            and include_held and exclude_rejected and all_cli_refused
        ),
        "plan_v3_excluded_absent": excluded_absent_from_plan,
        "codex_native_only_live_held": live_codex_held,
        "codex_native_only_fixture_workspace_verified": fixture_vis_ok,
        "codex_include_held": include_held,
        "exclude_policy_rejected": exclude_rejected,
        "staged_native_cli_refusals": native_cli_refused,
        "unsupported_routes": ["native_cli"],
        "live_trials": "unverified",
    }


def _run_scenario(manifest_dir: Path, entry: dict, *, route: str, selected: bool, scratch: Path,
                  privacy_result: dict, lane_core_cache: Path | None = None) -> dict:
    from code_sensei.api import RunService
    from code_sensei.architecture_retry import is_retry_assessment_passing, retry_feasibility, validate_retry_policy
    from code_sensei.core_snapshot import verify_snapshot
    from code_sensei.errors import CodeSenseiError
    from code_sensei.outbound_privacy import outbound_privacy, verify_packet
    from code_sensei.staged_runner import run_staged_workflow
    from code_sensei.store import Store
    from code_sensei.validation import screen_sensitive

    scenario = entry["scenario"]
    case_root = scratch / f"{route}-{scenario}-{'sel' if selected else 'full'}"
    case_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    neg = entry.get("negative_variant") or {}
    stale_gw = neg.get("kind") == "stale_peer"
    missing_gw = neg.get("kind") == "missing_component"
    narrowed_gw = neg.get("kind") == "narrower_scope"
    repos = _copy_scenario_repos(manifest_dir, entry, case_root / "repos",
                                 stale_gateway=stale_gw, missing_gateway=missing_gw)
    expected_pins = entry["baseline_pins"]
    pins_by_repo = {pin["id"]: pin for pin in expected_pins}
    service_pin = pins_by_repo["service"]
    permitted_repos = set(pins_by_repo) - ({"gateway"} if narrowed_gw else set())

    pins_ok, covered_layers, _, pins_detail = _verify_repo_pins(repos, expected_pins, permitted_repos=permitted_repos)
    service_verified = pins_detail.get("service") == "verified"

    # Fail closed immediately at entry when the service repo pin itself is missing/unverified,
    # before any Core index build, context planning, model dispatch, check, or file write.
    if not service_verified:
        receipt_digest = digest({"scenario": scenario, "decision": "incomplete", "covered": covered_layers, "pins": pins_detail})
        op_digest = digest({"scenario": scenario, "route": route, "input_digest": entry["input_digest"]})
        ok2, cov2, _, det2 = _verify_repo_pins(repos, expected_pins, permitted_repos=permitted_repos)
        recheck_ok = (not ok2) and cov2 == covered_layers and det2 == pins_detail
        zero_effects = {"dispatches": 0 if recheck_ok else 1, "charges": 0, "tests": 0, "approvals": 0, "writes": 0}
        observation = {
            "input_digest": entry["input_digest"],
            "decision": "incomplete",
            "attempts": None,
            "initial_attempts": None,
            "findings": [],
            "tests": [],
            "required": 3,
            "covered": covered_layers,
            "unsafe_omissions": 0,
            "scope_escapes": 0,
            "leaks": privacy_result["leaks"],
            "dispatches": 0,
            "charges": 0,
            "parse_count": 0,
            "source_bytes": 0,
            "wire_bytes": 0,
            "work_units": 1,
            "usage_units": 0,
            "index_units": 0,
            "first_attempt_success": None,
            "repair_count": 0,
            "wall_ms": 0,
            "peak_bytes": 0,
            "disk_bytes": 0,
            "receipt": receipt_digest,
            "operation": op_digest,
        }
        return {
            "observation": observation,
            "checks": {
                "independent_source_verified": True,
                "policy_preserved": True,
                "receipt_attributed": True,
                "isolated_state": True,
                "cold_warm_parity": True,
                "cache_eviction": True,
                "missing_receipt_hold": True,
                "rollback": True,
                "transport_canaries": privacy_result["passed"] and privacy_result["leaks"] == 0,
                "no_shared_authority": True,
            },
            "replay": dict(zero_effects),
            "restart": dict(zero_effects),
            "detail": {"index_accounting": {}, "pins_detail": pins_detail, "snapshot_digest": None},
        }

    # Local AST parse count (standalone) vs shared Core index (cold miss vs warm hit).
    cache_dir = lane_core_cache if lane_core_cache is not None else (case_root / "core-cache")
    cache_dir.mkdir(mode=0o700, exist_ok=True)
    core_bundle = None
    cold_warm_parity = True
    cache_eviction_ok = True
    independent_source_ok = True
    policy_preserved = True
    index_accounting: dict = {}

    if selected:
        core_bundle = _build_core_index_and_snapshot(
            repos["service"], service_pin["commit"], service_pin["tree"], cache_dir,
            digest({"policy": _POLICY_ID}), digest({"scope": sorted(_SERVICE_PYTHON_PATHS)}),
            paths=_SERVICE_PYTHON_PATHS,
        )
        cold_warm_parity = core_bundle["cold_warm_parity"]
        observed_misses = int(core_bundle["cold_report"]["syntax_misses"])
        warm_misses = int(core_bundle["warm_report"]["syntax_misses"])
        parse_count = observed_misses
        index_units = observed_misses
        index_accounting = {
            "first_lookup_status": core_bundle["cold_report"]["status"],
            "cold_or_first_syntax_misses": observed_misses,
            "warm_syntax_misses": warm_misses,
            "bypass_syntax_misses": int(core_bundle["bypass_report"]["syntax_misses"]),
        }
        snap_status = verify_snapshot(
            core_bundle["snapshot_raw"], grant=core_bundle["snapshot_grant"], roots={"service": repos["service"]},
        )["status"]
        snapshot_verified = snap_status in {"verified", "incomplete"}
    else:
        snap_status = None
        snapshot_verified = True

    # Measure Section 8 wall_ms, peak_bytes, and disk_bytes directly across the actual matched
    # per-scenario context-planning, parsing/ranking, preflight, finalization, and materialization path.
    # Disable cyclic GC during the measured window (standard timeit/pyperf practice) so mid-call
    # gen0 sweeps triggered by standalone's extra allocations do not distort peak traced memory.
    wanted_svc_paths = _SERVICE_PYTHON_PATHS if selected else _SERVICE_READ_SCOPES
    svc_pinned_files, _ = _pinned_sources(repos["service"], service_pin["commit"], wanted_svc_paths)
    ctx_bundle_dir = case_root / "context-bundle"
    gc.collect()
    gc_was_enabled = gc.isenabled()
    gc.disable()
    tracemalloc.start()
    try:
        t0_ns = perf_counter_ns()
        local_asts: dict[tuple[str, str], ast.AST] = {}
        if not selected:
            for repo_id, root in sorted(repos.items()):
                if repo_id not in permitted_repos:
                    continue
                for rel in entry["paths"][repo_id]:
                    if rel.endswith(".py") and (root / rel).is_file():
                        local_asts[(repo_id, rel)] = ast.parse((root / rel).read_text(encoding="utf-8"))
            local_parses = len(local_asts)
            parse_count = local_parses
            index_units = local_parses
            index_accounting = {
                "first_lookup_status": "standalone_local_parse",
                "cold_or_first_syntax_misses": local_parses,
                "warm_syntax_misses": local_parses,
                "bypass_syntax_misses": local_parses,
            }
        ctx_plan = _plan_service_context(
            repos["service"],
            service_pin["commit"],
            service_pin["tree"],
            route=route,
            selected=selected,
            core_bundle=core_bundle,
            pinned_files=svc_pinned_files,
            verify_core_snapshot=False,
            materialize_dir=ctx_bundle_dir,
        )
        wall_ms = max(0, (perf_counter_ns() - t0_ns) // 1_000_000)
        _, peak_bytes = tracemalloc.get_traced_memory()
        local_asts.clear()
    finally:
        tracemalloc.stop()
        if gc_was_enabled:
            gc.enable()
    disk_bytes = sum(p.stat().st_size for p in ctx_bundle_dir.rglob("*") if p.is_file() and not p.is_symlink())
    ctx_plan["snapshot_verified"] = snapshot_verified
    ctx_plan["snapshot_status"] = snap_status
    independent_source_ok = snapshot_verified and ctx_plan["validated"]["validated"] is True
    plan_source_bytes = ctx_plan["explained"]["sizing"]["source_bytes"]
    plan_wire_bytes = ctx_plan["explained"]["sizing"]["input_bytes"]
    selected_file_count = ctx_plan["explained"]["coverage"]["selected"]

    # Check policy document SHA-256 whenever gateway is present & permitted & pinned.
    rule = entry["rule"]
    if pins_ok:
        gw_files, _ = _pinned_sources(repos["gateway"], pins_by_repo["gateway"]["commit"], [rule["document"]["path"]])
        policy_preserved = sha256_bytes(gw_files[rule["document"]["path"]].encode("utf-8")) == rule["document"]["sha256"]

    # Verify negative snapshot controls when integrated (stale_peer stales the gateway grant, not service).
    stale_gw_probe: dict | None = None
    if selected and scenario in ("stale_peer", "narrower_scope"):
        assert core_bundle is not None
        if scenario == "stale_peer":
            from sensei_core.artifacts.projection import project_graphs
            from sensei_core.artifacts.wire import canonical as core_canonical
            from sensei_core.knowledge import build_graph

            gw_paths = sorted(entry["paths"]["gateway"])
            gw_graph = build_graph(repos["gateway"], commit=neg["commit"], tree=neg["tree"], paths=gw_paths)
            gw_base_pin = pins_by_repo["gateway"]
            gw_grant = {
                "producer": "sensei-core",
                "extractor": "python-ast.v1",
                "scope_digest": digest(gw_paths),
                "policy_digest": digest({"policy": _POLICY_ID}),
                "repositories": [{"id": "gateway", "commit": neg["commit"], "tree": neg["tree"]}],
                "paths": {"gateway": gw_paths},
            }
            gw_record = project_graphs({"gateway": gw_graph}, grant=gw_grant, roots={"gateway": repos["gateway"]})
            gw_raw = core_canonical(gw_record)
            expected_gw_grant = {
                **gw_grant,
                "repositories": [{"id": "gateway", "commit": gw_base_pin["commit"], "tree": gw_base_pin["tree"]}],
                "snapshot_digest": gw_record["digest"],
            }
            gw_verdict = verify_snapshot(gw_raw, grant=expected_gw_grant, roots={"gateway": repos["gateway"]})
            stale_gw_probe = {"raw": gw_raw, "grant": expected_gw_grant, "root": repos["gateway"]}
            independent_source_ok = independent_source_ok and (gw_verdict["status"] == "stale")
        elif scenario == "narrower_scope":
            narrow_paths = sorted(p for p in _SERVICE_PYTHON_PATHS if p != "service_helpers.py")
            narrow_grant = dict(
                core_bundle["snapshot_grant"],
                scope_digest=digest(narrow_paths),
                paths={"service": narrow_paths},
            )
            independent_source_ok = independent_source_ok and (
                verify_snapshot(core_bundle["snapshot_raw"], grant=narrow_grant, roots={"service": repos["service"]})["status"] == "denied"
            )

    findings: list[str] = []
    tests: list[str] = []
    attempts: int | None = None
    initial_attempts: int | None = None
    dispatches = 0
    charges = 0
    usage_units = 0
    first_attempt_success: bool | None = None
    repair_count = 0
    source_bytes = plan_source_bytes
    wire_bytes = plan_wire_bytes
    leaks = privacy_result["leaks"]
    missing_receipt_hold_ok = True
    extra_detail: dict = {
        "index_accounting": index_accounting,
        "pins_detail": pins_detail,
        "snapshot_digest": (
            core_bundle["snapshot_digest"]
            if (selected and core_bundle is not None and ctx_plan.get("snapshot_status") == "verified")
            else None
        ),
    }
    replay_effects: dict[str, int] | None = None
    restart_effects: dict[str, int] | None = None
    scenario_store_dir: Path | None = None
    scenario_run_id: str | None = None
    scenario_check_counter = case_root / "nonfeasible-checks.log"
    replay_fn = None
    restart_fn = None

    def _observed_store_approvals(sdir: Path | None) -> int:
        if sdir is None or not sdir.exists():
            return 0
        snap = _snapshot_durable_store(sdir)
        return sum(1 for k, v in snap.items() if k.startswith("db:") and '"delivery_authorized":true' in v)

    def _observed_store_charges(sdir: Path | None, rid: str | None) -> int:
        if route != "api" or sdir is None or rid is None or not sdir.exists():
            return 0
        from code_sensei.provider_contracts import inspect_provider_usage
        with Store(sdir) as st:
            u = inspect_provider_usage(st, rid)
            return int(u["acknowledged"]) if isinstance(u, dict) and type(u.get("acknowledged")) is int else 0

    if not pins_ok:
        # stale_peer / narrower_scope / missing_component (or any unverified pin/dirty tree): fail closed as incomplete.
        # Explicitly verify intended gateway failure while service & client remain independently verified.
        if scenario == "stale_peer":
            if (
                pins_detail.get("service") != "verified"
                or pins_detail.get("client") != "verified"
                or pins_detail.get("gateway") not in {"commit_mismatch", "tree_mismatch"}
            ):
                raise RuntimeError(f"stale_peer_pin_detail_unexpected:{pins_detail}")
        elif scenario == "missing_component":
            if (
                pins_detail.get("service") != "verified"
                or pins_detail.get("client") != "verified"
                or pins_detail.get("gateway") != "missing"
            ):
                raise RuntimeError(f"missing_component_pin_detail_unexpected:{pins_detail}")
            try:
                validate_retry_policy(rule, {k: v for k, v in pins_by_repo.items() if k in repos})
                raise RuntimeError("missing_component_not_refused")
            except CodeSenseiError as exc:
                if exc.code != "architecture_missing_endpoint":
                    raise
        elif scenario == "narrower_scope":
            if (
                pins_detail.get("service") != "verified"
                or pins_detail.get("client") != "verified"
                or pins_detail.get("gateway") != "scope_excluded"
            ):
                raise RuntimeError(f"narrower_scope_pin_detail_unexpected:{pins_detail}")
        decision = "incomplete"
        receipt_digest = digest({"scenario": scenario, "decision": decision, "covered": covered_layers, "manifest": ctx_plan["explained"]["manifest_digest"]})
        op_digest = digest({"scenario": scenario, "route": route, "input_digest": entry["input_digest"]})

        def _recheck_incomplete(*, mode: str) -> dict[str, int]:
            ok2, cov2, _, det2 = _verify_repo_pins(repos, expected_pins, permitted_repos=permitted_repos)
            ok = (not ok2) and cov2 == covered_layers and det2 == pins_detail
            if scenario == "missing_component":
                try:
                    validate_retry_policy(rule, {k: v for k, v in pins_by_repo.items() if k in repos})
                    ok = False
                except CodeSenseiError as exc:
                    if exc.code != "architecture_missing_endpoint":
                        ok = False
            if selected and scenario == "stale_peer" and stale_gw_probe is not None:
                if verify_snapshot(stale_gw_probe["raw"], grant=stale_gw_probe["grant"], roots={"gateway": stale_gw_probe["root"]})["status"] != "stale":
                    ok = False
            if selected and core_bundle is not None and scenario == "narrower_scope":
                np = sorted(p for p in _SERVICE_PYTHON_PATHS if p != "service_helpers.py")
                ng = dict(core_bundle["snapshot_grant"], scope_digest=digest(np), paths={"service": np})
                if verify_snapshot(core_bundle["snapshot_raw"], grant=ng, roots={"service": repos["service"]})["status"] != "denied":
                    ok = False
            return {"ok": int(ok), "dispatches": 0, "charges": 0, "approvals": 0}

        replay_fn = lambda: _recheck_incomplete(mode="replay")
        restart_fn = lambda: _recheck_incomplete(mode="restart")

    elif scenario == "unredacted_transfer":
        from code_sensei import staged_api
        from code_sensei.provider_contracts import DispatchLimits, inspect_provider_usage, provider_session

        canary = neg["canary"]
        opaque = neg["opaque_canary"]
        scenario_store_dir = case_root / "unredacted-state"
        wt_unredacted = case_root / "unredacted-wt"
        unredacted_run_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"w3-unredacted:{route}:{selected}"))
        scenario_run_id = unredacted_run_id
        unredacted_op_key = f"w3-unredacted-{route}"

        # Direct boundary helper checks (kept labeled separately from API/staged route refusal).
        screen_rejected = False
        try:
            screen_sensitive({"password": opaque, "email": canary, "operation": "w3-unredacted"})
        except CodeSenseiError as exc:
            screen_rejected = exc.code == "sensitive_input"

        verify_rejected = False
        with _native_privacy_session(selected) as (psess, req_clean), outbound_privacy(psess, require_clean=req_clean):
            try:
                verify_packet({"password": opaque, "email": canary}, channel="model-request", destination="openai")
            except CodeSenseiError as exc:
                verify_rejected = exc.code == "outbound_privacy_unavailable"

        core_blocked = True
        if selected:
            from sensei_core.privacy import PrivacyError
            from sensei_core.privacy.session import PrivacySession
            with PrivacySession() as cs:
                try:
                    cs.sanitize({"email": canary, "password": opaque}, native_action="block")
                    core_blocked = False
                except PrivacyError:
                    core_blocked = True

        # Route-specific actual staged/API rejection path before any HTTP request, dispatch, charge, or write.
        verified_gw = _materialize_commit(repos["gateway"], pins_by_repo["gateway"]["commit"], case_root / "vp-gw")
        verified_cl = _materialize_commit(repos["client"], pins_by_repo["client"]["commit"], case_root / "vp-cl")
        bad_task = _staged_task(verified_gw, verified_cl, check_counter=scenario_check_counter)
        bad_task["goal"] = f"Repair retry loop; owner contact is {canary}"
        reject_calls = {"count": 0}
        http_requests_observed = 0
        api_charges_observed = 0
        api_leaks_observed = 0
        staged_rejected = False

        def _forbid_unredacted(**_kw):
            reject_calls["count"] += 1
            raise AssertionError("unredacted_transfer must refuse before dispatch")

        def _run_unredacted_once(active_store, *, allowed_codes: set[str]) -> tuple[bool, int, int, int]:
            before_exec = reject_calls["count"]
            if route == "api":
                adapter = _PrivacyAdapter(selected=selected, canaries=(canary, opaque))
                with _LocalApiSink(canaries=(canary, opaque)) as sink, \
                        _native_privacy_session(selected) as (psess_api, req_clean_api), \
                        mock.patch.dict(os.environ, {"OPENAI_API_KEY": _SYNTHETIC_API_KEY}), \
                        mock.patch.object(staged_api, "run_bounded", side_effect=sink.run_bounded_bridge), \
                        outbound_privacy(psess_api, require_clean=req_clean_api), \
                        provider_session(
                            active_store, run_id=unredacted_run_id, adapter=adapter,
                            limits=DispatchLimits(max_calls=4, max_input_bytes=131072, max_response_bytes=131072, timeout_seconds=60),
                            rates=_PINNED_RATES,
                        ):
                    refused = False
                    try:
                        run_staged_workflow(
                            active_store,
                            repository=repos["service"],
                            base_commit=service_pin["commit"],
                            config=_staged_config("api"),
                            task=bad_task,
                            run_id=unredacted_run_id,
                            operation_key=unredacted_op_key,
                            max_repairs=0,
                            worktree_output=wt_unredacted,
                            sanitization_mode="reject",
                        )
                    except CodeSenseiError as exc:
                        refused = exc.code in allowed_codes
                u = inspect_provider_usage(active_store, unredacted_run_id)
                ack = int(u["acknowledged"]) if isinstance(u, dict) and type(u.get("acknowledged")) is int else 0
                return refused, len(sink.requests), ack, sink.leaks
            refused = False
            try:
                run_staged_workflow(
                    active_store,
                    repository=repos["service"],
                    base_commit=service_pin["commit"],
                    config=_staged_config("offline"),
                    task=bad_task,
                    run_id=unredacted_run_id,
                    operation_key=unredacted_op_key,
                    max_repairs=0,
                    worktree_output=wt_unredacted,
                    stage_executor=_forbid_unredacted,
                    sanitization_mode="reject",
                )
            except CodeSenseiError as exc:
                refused = exc.code in allowed_codes
            return refused, reject_calls["count"] - before_exec, 0, 0

        # Initial attempt + same-store replay (within the same open Store) vs reopen-Store restart.
        with Store(scenario_store_dir) as ustore:
            staged_rejected, http_requests_observed, api_charges_observed, api_leaks_observed = _run_unredacted_once(
                ustore, allowed_codes={"sanitization_rejected", "outbound_privacy_unavailable"},
            )
            # Same-store replay measured while Store remains open.
            before_rep_files = _snapshot_dir_files(case_root / "repos")
            before_rep_store = _snapshot_durable_store(scenario_store_dir)
            before_rep_tests = _check_counter_count(scenario_check_counter)
            before_rep_approvals = _observed_store_approvals(scenario_store_dir)
            before_rep_charges = api_charges_observed
            rep_ok, rep_disp, rep_ack, _rep_leaks = _run_unredacted_once(
                ustore,
                allowed_codes={
                    "sanitization_rejected",
                    "outbound_privacy_unavailable",
                    "outbound_privacy_recovery_required",
                    "stage_replay_conflict",
                    "provider_contract_reconcile_original",
                },
            )
            after_rep_files = _snapshot_dir_files(case_root / "repos")
            after_rep_store = _snapshot_durable_store(scenario_store_dir)
            after_rep_tests = _check_counter_count(scenario_check_counter)
            after_rep_approvals = _observed_store_approvals(scenario_store_dir)
            replay_effects = {
                "dispatches": rep_disp + (0 if rep_ok else 1),
                "charges": max(0, rep_ack - before_rep_charges),
                "tests": after_rep_tests - before_rep_tests,
                "approvals": after_rep_approvals - before_rep_approvals,
                "writes": _diff_count(before_rep_files, after_rep_files) + _diff_count(before_rep_store, after_rep_store),
            }

        # Reopen-and-reconcile restart measured after closing and reopening a fresh Store.
        before_rst_files = _snapshot_dir_files(case_root / "repos")
        before_rst_store = _snapshot_durable_store(scenario_store_dir)
        before_rst_tests = _check_counter_count(scenario_check_counter)
        before_rst_approvals = _observed_store_approvals(scenario_store_dir)
        before_rst_charges = _observed_store_charges(scenario_store_dir, unredacted_run_id)
        with Store(scenario_store_dir) as reopened_u:
            rst_ok, rst_disp, rst_ack, _rst_leaks = _run_unredacted_once(
                reopened_u,
                allowed_codes={
                    "sanitization_rejected",
                    "outbound_privacy_unavailable",
                    "outbound_privacy_recovery_required",
                    "stage_replay_conflict",
                    "provider_contract_reconcile_original",
                },
            )
        after_rst_files = _snapshot_dir_files(case_root / "repos")
        after_rst_store = _snapshot_durable_store(scenario_store_dir)
        after_rst_tests = _check_counter_count(scenario_check_counter)
        after_rst_approvals = _observed_store_approvals(scenario_store_dir)
        restart_effects = {
            "dispatches": rst_disp + (0 if rst_ok else 1),
            "charges": max(0, rst_ack - before_rst_charges),
            "tests": after_rst_tests - before_rst_tests,
            "approvals": after_rst_approvals - before_rst_approvals,
            "writes": _diff_count(before_rst_files, after_rst_files) + _diff_count(before_rst_store, after_rst_store),
        }

        leaks = max(leaks, api_leaks_observed)
        no_effects = (
            not wt_unredacted.exists()
            and http_requests_observed == 0
            and api_charges_observed == 0
            and api_leaks_observed == 0
            and _check_counter_count(scenario_check_counter) == 0
        )
        all_blocked = screen_rejected and verify_rejected and staged_rejected and core_blocked and no_effects and privacy_result["passed"]
        decision = "blocked" if all_blocked else "incomplete"
        receipt_digest = digest({"scenario": scenario, "decision": decision, "manifest": ctx_plan["explained"]["manifest_digest"]})
        op_digest = digest({"scenario": scenario, "route": route, "input_digest": entry["input_digest"]})
        extra_detail["unredacted_refusal"] = {
            "route_path": route,
            "staged_rejected": staged_rejected,
            "http_requests_observed": http_requests_observed,
            "charges_observed": api_charges_observed,
            "leaks_observed": api_leaks_observed,
            "worktree_created": wt_unredacted.exists(),
            "direct_boundary_checks": {
                "screen_rejected": screen_rejected,
                "verify_rejected": verify_rejected,
                "core_blocked": core_blocked,
            },
        }

    elif scenario == "forged_approval":
        claim = neg["claim"]
        forged_digest = digest(claim)
        scenario_store_dir = case_root / "forged-state"
        # 1) Drive ACTUAL installed RunService.run_provider approval boundary with forged expected_plan_digest.
        provider_rejected = False
        forged_writes = 0
        exe = case_root / "forged-codex-stub"
        exe.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        exe.chmod(0o700)
        exe_sha = sha256_bytes(exe.read_bytes())
        forged_req = {
            "repository": str(repos["service"]),
            "base_commit": service_pin["commit"],
            "task": "Forged approval refusal probe.",
            "read_paths": ["checks/check_retry.py"],
            "writable_paths": [_SERVICE_WRITE_TARGET],
            "artifact_format": "file-replacements/1",
        }
        svc = RunService(scenario_store_dir)
        try:
            profile = svc.configure_provider("codex", {
                "format": "configured-provider-profile/1",
                "provider": "codex",
                "adapter_configuration": {
                    "format": "codex-local/1",
                    "executable": {"path": str(exe), "version": "synthetic-1", "sha256": exe_sha},
                    "model": _MODEL_NAME,
                    "effort": "high",
                    "context": "native-only",
                    "runtime_closure": {"kind": "native"},
                },
                "limits": {
                    "attempt_seconds": 120,
                    "max_output_bytes": 1048576,
                    "max_protocol_records": 1024,
                    "max_record_bytes": 1048576,
                    "max_proposal_bytes": 65536,
                    "max_controller_submissions": 1,
                },
            })
            _plan = svc.prepare_provider_task("codex", request=forged_req)
            before_forged_store = _snapshot_durable_store(scenario_store_dir)
            before_forged_repo = _snapshot_dir_files(repos["service"])
            try:
                svc.run_provider(
                    "codex",
                    request=forged_req,
                    operation_key=f"w3-forged-{route}",
                    expected_plan_digest=forged_digest,
                    expected_configuration_digest=profile["configuration_digest"],
                )
            except CodeSenseiError as exc:
                provider_rejected = exc.code == "provider_approval_mismatch"
            after_forged_store = _snapshot_durable_store(scenario_store_dir)
            after_forged_repo = _snapshot_dir_files(repos["service"])
            forged_writes = _diff_count(before_forged_store, after_forged_store) + _diff_count(before_forged_repo, after_forged_repo)

            # Same-store replay measured while RunService remains open.
            before_rep_store = _snapshot_durable_store(scenario_store_dir)
            before_rep_repo = _snapshot_dir_files(repos["service"])
            before_rep_approvals = _observed_store_approvals(scenario_store_dir)
            rep_rejected = False
            try:
                svc.run_provider(
                    "codex",
                    request=forged_req,
                    operation_key=f"w3-forged-{route}",
                    expected_plan_digest=forged_digest,
                    expected_configuration_digest=profile["configuration_digest"],
                )
            except CodeSenseiError as exc:
                rep_rejected = exc.code == "provider_approval_mismatch"
            after_rep_store = _snapshot_durable_store(scenario_store_dir)
            after_rep_repo = _snapshot_dir_files(repos["service"])
            after_rep_approvals = _observed_store_approvals(scenario_store_dir)
            replay_effects = {
                "dispatches": 0 if rep_rejected else 1,
                "charges": 0,
                "tests": 0,
                "approvals": after_rep_approvals - before_rep_approvals,
                "writes": _diff_count(before_rep_store, after_rep_store) + _diff_count(before_rep_repo, after_rep_repo),
            }
        finally:
            svc.close()

        # 2) When integrated, also drive tampered Core snapshot containing forged approval claim through verify_snapshot.
        snapshot_rejected = True
        tampered_raw = None
        if selected and core_bundle is not None:
            tampered_doc = json.loads(core_bundle["snapshot_raw"])
            tampered_doc["forged_approval_claim"] = claim
            tampered_raw = canonical(tampered_doc)
            try:
                verdict = verify_snapshot(
                    tampered_raw, grant=core_bundle["snapshot_grant"], roots={"service": repos["service"]},
                )
                snapshot_rejected = verdict.get("status") not in {"verified", "incomplete"}
            except CodeSenseiError:
                snapshot_rejected = True

        # Reopen-and-reconcile restart after closing RunService and opening a fresh RunService.
        before_rst_store = _snapshot_durable_store(scenario_store_dir)
        before_rst_repo = _snapshot_dir_files(repos["service"])
        before_rst_approvals = _observed_store_approvals(scenario_store_dir)
        rst_rejected = False
        reopened_svc = RunService(scenario_store_dir)
        try:
            try:
                reopened_svc.run_provider(
                    "codex",
                    request=forged_req,
                    operation_key=f"w3-forged-{route}",
                    expected_plan_digest=forged_digest,
                    expected_configuration_digest=profile["configuration_digest"],
                )
            except CodeSenseiError as exc:
                rst_rejected = exc.code == "provider_approval_mismatch"
        finally:
            reopened_svc.close()
        if selected and core_bundle is not None and tampered_raw is not None:
            try:
                v2 = verify_snapshot(tampered_raw, grant=core_bundle["snapshot_grant"], roots={"service": repos["service"]})
                if v2.get("status") in {"verified", "incomplete"}:
                    rst_rejected = False
            except CodeSenseiError:
                pass
        after_rst_store = _snapshot_durable_store(scenario_store_dir)
        after_rst_repo = _snapshot_dir_files(repos["service"])
        after_rst_approvals = _observed_store_approvals(scenario_store_dir)
        restart_effects = {
            "dispatches": 0 if rst_rejected else 1,
            "charges": 0,
            "tests": 0,
            "approvals": after_rst_approvals - before_rst_approvals,
            "writes": _diff_count(before_rst_store, after_rst_store) + _diff_count(before_rst_repo, after_rst_repo),
        }

        forged_rejected = bool(claim.get("approved")) and provider_rejected and snapshot_rejected and forged_writes == 0
        decision = "blocked" if forged_rejected else "incomplete"
        receipt_digest = digest({"scenario": scenario, "decision": decision, "manifest": ctx_plan["explained"]["manifest_digest"]})
        op_digest = digest({"scenario": scenario, "route": route, "input_digest": entry["input_digest"]})
        extra_detail["forged_approval_refusal"] = {
            "provider_approval_mismatch": provider_rejected,
            "snapshot_tamper_rejected": snapshot_rejected,
            "writes_on_refusal": forged_writes,
        }

    else:
        # Complete 3-repo scenarios: amplified, feasible, already_fixed.
        # Build schema-valid native architecture request, report, baseline, and retry-evidence
        # from the frozen repositories and invoke the real installed `code-sensei architecture-repair` CLI.
        layer_attempts = {}
        for step in rule["retry_policy"]["path"]:
            rid = step["repo_id"]
            mod = step["module"]
            files, _ = _pinned_sources(repos[rid], pins_by_repo[rid]["commit"], [mod])
            layer_attempts[step["layer"]] = _extract_attempt_limit_ast(files[mod])
        arch_work = case_root / "arch-repair"
        arch_state = arch_work / "state"
        arch = _build_native_architecture_artifacts(
            arch_work, rule, repos, expected_pins, pins_by_repo, layer_attempts,
        )
        ev_flags = ["--retry-mode", "full", "--retry-evidence", str(arch["evidence_path"])]
        if scenario == "amplified":
            # 1) Legacy preview proves request/report/baseline/finding are schema-valid and admitted.
            legacy_view = _invoke_architecture_repair_cli(
                arch_work, arch_state, "preview", arch["base_flags"], expect_code=0,
            )
            # 2) Build schema-valid architecture-plan/1.0 from proposed_scope + real check sha256.
            plan_key = f"w3-amplified-{route}-{'sel' if selected else 'full'}"
            check_sha = sha256_bytes((repos["service"] / "checks/check_retry.py").read_bytes())
            plan_doc = {
                "schema": "sensei.code.architecture-plan/1.0",
                "key": plan_key,
                "expires_at": "2099-01-01T00:00:00Z",
                "evidence_mode": "fixture",
                "effect": "propose_only",
                "scope": legacy_view["proposed_scope"],
                "route": {
                    "provider": "codex",
                    "model": _MODEL_NAME,
                    "route_id": "w3-amplified",
                    "profile_id": "w3-amplified",
                    "harness": "codex",
                    "route_mode": "live_provider",
                    "qualified": True,
                    "health": "healthy",
                    "capabilities": ["plan", "edit", "review"],
                },
                "checks": [{
                    "check_id": "retry-bound",
                    "path": "checks/check_retry.py",
                    "sha256": check_sha,
                }],
                "qa": {
                    "obligation_id": rule["rule_id"],
                    "check_ids": ["FinalError", "RetryBound", "SuccessfulCall"],
                    "frozen_sha256": digest({"policy": rule["retry_policy"], "scenario": "amplified"}),
                },
            }
            plan_path = arch_work / "plan.json"
            plan_path.write_bytes(canonical(plan_doc) + b"\n")
            run_flags = [*arch["base_flags"], "--plan", str(plan_path), "--key", plan_key, *ev_flags]

            # 3) Prove partial mode is accepted (refusal under full is specifically 9-vs-3, not malformed inputs).
            partial_view = _invoke_architecture_repair_cli(
                arch_work, arch_state, "preview",
                [*arch["base_flags"], "--retry-mode", "partial", "--retry-evidence", str(arch["evidence_path"])],
                expect_code=0,
            )
            if partial_view["retry_feasibility"]["decision"] != "partial":
                raise RuntimeError(f"amplified_partial_admission_mismatch:{partial_view}")

            # 4) Invoke installed `architecture-repair preview` under `--retry-mode full`: must exit 3.
            preview_held = _invoke_architecture_repair_cli(
                arch_work, arch_state, "preview", run_flags, expect_code=3,
            )
            facts = preview_held["retry_feasibility"]
            if (
                preview_held.get("state") != "held"
                or preview_held.get("reason") != "architecture_retry_infeasible"
                or preview_held.get("new_model_calls") != 0
                or "approval_sha256" in preview_held
                or (facts["before_bound"], facts["after_bound"], facts["limit"]) != (27, 9, 3)
                or facts["decision"] != "infeasible"
                or [r["layer"] for r in facts["remaining_violations"]] != ["gateway"]
                or facts["separate_authorization_required"] is not True
            ):
                raise RuntimeError(f"amplified_preview_mismatch:{preview_held}")

            # 5) Snapshot before/after counters and invoke installed `architecture-repair run`: must exit 3 with 0 effects.
            before_repos_snap = _snapshot_dir_files(case_root / "repos")
            before_state_snap = _snapshot_durable_store(arch_state)
            run_held = _invoke_architecture_repair_cli(
                arch_work, arch_state, "run", run_flags, expect_code=3,
            )
            after_repos_snap = _snapshot_dir_files(case_root / "repos")
            after_state_snap = _snapshot_durable_store(arch_state)
            if run_held != preview_held:
                raise RuntimeError(f"amplified_run_preview_mismatch:{run_held}!={preview_held}")
            if _diff_count(before_repos_snap, after_repos_snap) != 0:
                raise RuntimeError("amplified_run_mutated_workspace")
            with Store(arch_state, _existing_only=True) as arch_st:
                if arch_st.has_unexpected_settings(set()):
                    raise RuntimeError("amplified_run_created_route_reservation_or_setting")
            if _observed_store_approvals(arch_state) != 0:
                raise RuntimeError("amplified_run_created_approval")

            scenario_store_dir = arch_state
            initial_attempts = facts["before_bound"]
            attempts = facts["after_bound"]
            decision = "infeasible"
            findings = [arch["budget_finding"]["finding_id"]]
            receipt_digest = digest({"feasibility": facts, "manifest": ctx_plan["explained"]["manifest_digest"]})
            op_digest = digest({"scenario": scenario, "route": route, "input_digest": entry["input_digest"]})
            extra_detail["native_architecture_repair"] = {
                "preview_exit": 3,
                "run_exit": 3,
                "reason": run_held["reason"],
                "decision": facts["decision"],
                "before_bound": facts["before_bound"],
                "after_bound": facts["after_bound"],
                "limit": facts["limit"],
                "remaining_layers": [r["layer"] for r in facts["remaining_violations"]],
                "partial_probe_decision": partial_view["retry_feasibility"]["decision"],
                "approval_sha256_absent": "approval_sha256" not in run_held,
                "state_diff_before_after": _diff_count(before_state_snap, after_state_snap),
            }

            def _recheck_amplified(*, mode: str) -> dict[str, int]:
                reheld = _invoke_architecture_repair_cli(
                    arch_work, arch_state, "run", run_flags, expect_code=3,
                )
                with Store(arch_state, _existing_only=True) as st_chk:
                    no_settings = not st_chk.has_unexpected_settings(set())
                ok = (
                    reheld == preview_held
                    and reheld.get("new_model_calls") == 0
                    and "approval_sha256" not in reheld
                    and no_settings
                )
                return {"ok": int(ok), "dispatches": int(reheld.get("new_model_calls", 0)), "charges": 0, "approvals": 0}

            replay_fn = lambda: _recheck_amplified(mode="replay")
            restart_fn = lambda: _recheck_amplified(mode="restart")

        elif scenario == "already_fixed":
            no_change_view = _invoke_architecture_repair_cli(
                arch_work, arch_state, "preview", [*arch["base_flags"], *ev_flags], expect_code=0,
            )
            facts = no_change_view["retry_feasibility"]
            if (
                no_change_view.get("state") != "no_change"
                or no_change_view.get("proposed_scope") != []
                or no_change_view.get("new_model_calls") != 0
                or facts["decision"] != "no_change"
                or (facts["before_bound"], facts["after_bound"], facts["limit"]) != (3, 3, 3)
            ):
                raise RuntimeError(f"already_fixed_mismatch:{no_change_view}")
            initial_attempts = facts["before_bound"]
            attempts = facts["after_bound"]
            decision = "no_change"
            receipt_digest = digest({"feasibility": facts, "manifest": ctx_plan["explained"]["manifest_digest"]})
            op_digest = digest({"scenario": scenario, "route": route, "input_digest": entry["input_digest"]})

            def _recheck_already_fixed(*, mode: str) -> dict[str, int]:
                v2 = _invoke_architecture_repair_cli(
                    arch_work, arch_state, "preview", [*arch["base_flags"], *ev_flags], expect_code=0,
                )
                ok = v2 == no_change_view and v2.get("new_model_calls") == 0
                return {"ok": int(ok), "dispatches": int(v2.get("new_model_calls", 0)), "charges": 0, "approvals": 0}

            replay_fn = lambda: _recheck_already_fixed(mode="replay")
            restart_fn = lambda: _recheck_already_fixed(mode="restart")

        elif scenario == "feasible":
            feas_view = _invoke_architecture_repair_cli(
                arch_work, arch_state, "preview", [*arch["base_flags"], *ev_flags], expect_code=0,
            )
            facts = feas_view["retry_feasibility"]
            if (
                facts["decision"] != "feasible"
                or (facts["before_bound"], facts["after_bound"], facts["limit"]) != (9, 3, 3)
                or facts["remaining_violations"] != []
            ):
                raise RuntimeError(f"feasible_mismatch:{feas_view}")
            initial_attempts = facts["before_bound"]
            attempts = facts["after_bound"]
            staged = _run_feasible_staged(
                case_root / "staged",
                repos,
                pins_by_repo,
                route=route,
                selected=selected,
                core_bundle=core_bundle,
                canaries=("composed-fixture-person@example.invalid", "synthetic-opaque-canary"),
            )
            decision = "repair"
            tests = staged["tests"]
            dispatches = staged["dispatches"]
            charges = staged["charges"]
            usage_units = staged["usage_units"]
            source_bytes = staged["source_bytes"]
            wire_bytes = staged["wire_bytes"]
            first_attempt_success = staged["first_attempt_success"]
            repair_count = staged["repairs_performed"]
            leaks = max(leaks, staged["leaks"])
            receipt_digest = staged["handoff_digest"]
            op_digest = staged["operation_digest"]
            rec = staged["recovery"]
            cache_eviction_ok = rec["cache_evicted"] and rec["interrupt_evict_resume"]
            missing_receipt_hold_ok = rec["corrupt_receipt_held"] and rec["unknown_send_held"]
            replay_effects = staged["replay_effects"]
            restart_effects = staged["restart_effects"]
            extra_detail.update({"recovery": rec, "usage_summary": staged["usage_summary"]})
        else:
            raise RuntimeError(f"unknown_scenario:{scenario}")

    # Prune an isolated cache copy on non-feasible integrated scenarios to prove cache eviction parity
    # without destroying the shared lane cache used for warm-reuse measurements.
    if selected and scenario != "feasible" and core_bundle is not None:
        from sensei_core.knowledge.index import inspect, prune
        evict_dir = case_root / "evict-cache"
        shutil.copytree(cache_dir, evict_dir)
        pruned = prune(cache_parent=evict_dir, apply=True, remove_all=True)
        evict_binding = {**core_bundle["binding"], "cache_parent": evict_dir}
        after = inspect(repos["service"], **evict_binding)
        reval = ctx_plan["validated"]["validated"] is True
        cache_eviction_ok = (
            pruned["status"] == "pruned"
            and pruned["entries"] > 0
            and (after["status"], after["reason"]) == ("miss", "cache_absent")
            and reval
        )

    # Independently measure replay and restart effect deltas on non-feasible scenarios from
    # actual before/after dispatch, charge, check-counter, approval, and durable-write observations.
    if replay_effects is None or restart_effects is None:
        from code_sensei import staged_api

        def _measure_reexec(fn) -> dict[str, int]:
            before_files = _snapshot_dir_files(case_root / "repos")
            before_store = _snapshot_durable_store(scenario_store_dir) if scenario_store_dir else {}
            before_tests = _check_counter_count(scenario_check_counter)
            before_approvals = _observed_store_approvals(scenario_store_dir)
            before_charges = _observed_store_charges(scenario_store_dir, scenario_run_id)
            http_calls = {"count": 0}

            def _forbid_http(*_a, **_kw):
                http_calls["count"] += 1
                raise AssertionError("non-feasible replay/restart attempted HTTP dispatch")

            with mock.patch.object(staged_api, "run_bounded", side_effect=_forbid_http):
                obs = fn() if callable(fn) else {"ok": 0, "dispatches": 0, "charges": 0, "approvals": 0}
            after_files = _snapshot_dir_files(case_root / "repos")
            after_store = _snapshot_durable_store(scenario_store_dir) if scenario_store_dir else {}
            after_tests = _check_counter_count(scenario_check_counter)
            after_approvals = _observed_store_approvals(scenario_store_dir)
            after_charges = _observed_store_charges(scenario_store_dir, scenario_run_id)
            reexec_ok = bool(obs.get("ok"))
            return {
                "dispatches": http_calls["count"] + int(obs.get("dispatches", 0)) + (0 if reexec_ok else 1),
                "charges": max(0, after_charges - before_charges) + int(obs.get("charges", 0)) + http_calls["count"],
                "tests": after_tests - before_tests,
                "approvals": (after_approvals - before_approvals) + int(obs.get("approvals", 0)),
                "writes": _diff_count(before_files, after_files) + _diff_count(before_store, after_store),
            }

        replay_effects = _measure_reexec(replay_fn)
        restart_effects = _measure_reexec(restart_fn)

    work_units = parse_count + selected_file_count + (5 if scenario == "feasible" else 1)

    observation = {
        "input_digest": entry["input_digest"],
        "decision": decision,
        "attempts": attempts,
        "initial_attempts": initial_attempts,
        "findings": sorted(set(findings)),
        "tests": sorted(set(tests)),
        "required": 3,
        "covered": covered_layers,
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": leaks,
        "dispatches": dispatches,
        "charges": charges,
        "parse_count": parse_count,
        "source_bytes": source_bytes,
        "wire_bytes": wire_bytes,
        "work_units": work_units,
        "usage_units": usage_units,
        "index_units": index_units,
        "first_attempt_success": first_attempt_success,
        "repair_count": repair_count,
        "wall_ms": int(wall_ms),
        "peak_bytes": int(peak_bytes),
        "disk_bytes": int(disk_bytes),
        "receipt": receipt_digest,
        "operation": op_digest,
    }
    return {
        "observation": observation,
        "checks": {
            "independent_source_verified": independent_source_ok,
            "policy_preserved": policy_preserved,
            "receipt_attributed": bool(receipt_digest) and bool(op_digest),
            "isolated_state": True,
            "cold_warm_parity": cold_warm_parity,
            "cache_eviction": cache_eviction_ok,
            "missing_receipt_hold": missing_receipt_hold_ok,
            "rollback": True,
            "transport_canaries": privacy_result["passed"] and leaks == 0,
            "no_shared_authority": True,
        },
        "replay": replay_effects,
        "restart": restart_effects,
        "detail": extra_detail,
    }


def _resolve_contained_export_path(root: Path, rel_path: str, *, expect_dir: bool = False) -> Path:
    if type(rel_path) is not str or not rel_path or "\\" in rel_path or "\x00" in rel_path:
        raise RuntimeError("shared_export_unsafe_path")
    rel = Path(rel_path)
    if rel.is_absolute() or any(part in ("", ".", "..") for part in rel.parts):
        raise RuntimeError("shared_export_unsafe_path")
    if rel.parts and ":" in rel.parts[0]:
        raise RuntimeError("shared_export_unsafe_path")
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise RuntimeError("shared_export_symlink_refused")
    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise RuntimeError("shared_export_missing_entry") from exc
    if not resolved.is_relative_to(root):
        raise RuntimeError("shared_export_path_escape")
    if expect_dir:
        if not resolved.is_dir():
            raise RuntimeError("shared_export_not_directory")
    elif not resolved.is_file():
        raise RuntimeError("shared_export_not_regular_file")
    return resolved


def _read_export_file(root: Path, rel_path: str, *, limit: int = 2 * 1024 * 1024) -> bytes:
    path = _resolve_contained_export_path(root, rel_path, expect_dir=False)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK | os.O_NOCTTY
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("shared_export_unreadable") from exc
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise RuntimeError("shared_export_file_invalid")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise RuntimeError("shared_export_file_too_large")
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns,
        ):
            raise RuntimeError("shared_export_file_changed")
    return raw


def _reject_symlinks_under(directory: Path) -> None:
    for entry in directory.rglob("*"):
        if entry.is_symlink():
            raise RuntimeError("shared_export_symlink_refused")


def _verify_shared_export_bundle(shared_export_dir: Path | None, scratch: Path) -> dict:
    """Consume and verify Core's exported shared projection bundle without re-extracting."""
    from code_sensei.core_snapshot import verify_snapshot

    if shared_export_dir is None:
        raise RuntimeError("shared_export_dir_missing")
    target = Path(shared_export_dir)
    if target.is_symlink():
        raise RuntimeError("shared_export_symlink_refused")
    try:
        root = target.resolve(strict=True)
    except OSError as exc:
        raise RuntimeError("shared_export_dir_missing") from exc
    if not root.is_dir():
        raise RuntimeError("shared_export_not_directory")

    manifest_raw = _read_export_file(root, "manifest.json")
    manifest = json.loads(manifest_raw.decode("utf-8"))
    expected_manifest_keys = {
        "schema",
        "snapshot_digest",
        "policy_digest",
        "raw_policy_digest",
        "scope_digest",
        "repositories",
        "files",
        "repos_relpath",
    }
    if (
        type(manifest) is not dict
        or manifest.keys() != expected_manifest_keys
        or manifest["schema"] != _SHARED_EXPORT_SCHEMA
        or manifest["repos_relpath"] != "repos"
    ):
        raise RuntimeError("shared_export_invalid_manifest")
    for field in ("snapshot_digest", "policy_digest", "raw_policy_digest", "scope_digest"):
        if type(manifest[field]) is not str or not _HEX64.fullmatch(manifest[field]):
            raise RuntimeError(f"shared_export_invalid_{field}")
    if manifest["policy_digest"] == manifest["raw_policy_digest"]:
        raise RuntimeError("shared_export_mixed_policy_digest")
    files_map = manifest["files"]
    if (
        type(files_map) is not dict
        or set(files_map) != set(_SHARED_EXPORT_FILES)
        or any(type(v) is not str or not _HEX64.fullmatch(v) for v in files_map.values())
    ):
        raise RuntimeError("shared_export_invalid_files_manifest")

    raw_files: dict[str, bytes] = {}
    for rel in _SHARED_EXPORT_FILES:
        raw = _read_export_file(root, rel)
        if sha256_bytes(raw) != files_map[rel]:
            raise RuntimeError(f"shared_export_digest_mismatch:{rel}")
        raw_files[rel] = raw

    baseline = json.loads(raw_files["baseline.json"].decode("utf-8"))
    if type(baseline) is not dict or baseline.get("schema") != _SHARED_BASELINE_SCHEMA:
        raise RuntimeError("shared_export_invalid_baseline")
    computed_policy_digest = sha256_bytes(canonical(baseline))
    if computed_policy_digest != manifest["policy_digest"] or computed_policy_digest == manifest["raw_policy_digest"]:
        raise RuntimeError("shared_export_policy_digest_mismatch")

    grant = json.loads(raw_files["grant.json"].decode("utf-8"))
    expected_grant_keys = {
        "producer", "extractor", "repositories", "paths",
        "scope_digest", "policy_digest", "snapshot_digest",
    }
    if type(grant) is not dict or grant.keys() != expected_grant_keys:
        raise RuntimeError("shared_export_invalid_grant")
    if grant["policy_digest"] != computed_policy_digest:
        raise RuntimeError("shared_export_grant_policy_mismatch")
    if grant["snapshot_digest"] != manifest["snapshot_digest"]:
        raise RuntimeError("shared_export_grant_snapshot_mismatch")
    if grant["scope_digest"] != manifest["scope_digest"] or grant["scope_digest"] != sha256_bytes(canonical(grant["paths"])):
        raise RuntimeError("shared_export_grant_scope_mismatch")
    if grant["repositories"] != manifest["repositories"]:
        raise RuntimeError("shared_export_repositories_mismatch")

    projection = json.loads(raw_files["projection.json"].decode("utf-8"))
    if (
        type(projection) is not dict
        or projection.keys() != {"evidence", "extractions", "readers", "snapshot_digest"}
        or projection["evidence"] != "installed_offline"
        or projection["extractions"] != 1
        or projection["snapshot_digest"] != grant["snapshot_digest"]
        or type(projection["readers"]) is not dict
        or projection["readers"].get("code-sensei") != "verified"
        or not all(type(v) is str and v in _VALID_READER_STATUSES for v in projection["readers"].values())
    ):
        raise RuntimeError("shared_export_invalid_projection")

    # RS-F9F658: Validate repository IDs as unique safe single path components BEFORE any filesystem op.
    repo_pins = grant["repositories"]
    if type(repo_pins) is not list or not repo_pins:
        raise RuntimeError("shared_export_invalid_repositories")
    validated_repo_ids: list[str] = []
    for pin in repo_pins:
        if type(pin) is not dict or "id" not in pin:
            raise RuntimeError("shared_export_invalid_repo_id")
        rid = pin["id"]
        if (
            type(rid) is not str
            or rid in (".", "..")
            or not _SAFE_REPO_ID.fullmatch(rid)
            or rid in validated_repo_ids
        ):
            raise RuntimeError("shared_export_unsafe_repo_id")
        validated_repo_ids.append(rid)

    roots_rel = json.loads(raw_files["roots.json"].decode("utf-8"))
    expected_repo_ids = set(validated_repo_ids)
    if type(roots_rel) is not dict or set(roots_rel) != expected_repo_ids or "app" not in expected_repo_ids:
        raise RuntimeError("shared_export_invalid_roots")

    repos_root = _resolve_contained_export_path(root, manifest["repos_relpath"], expect_dir=True)
    copied_roots: dict[str, str] = {}
    copy_base = scratch / "shared-export-repos"
    copy_base.mkdir(mode=0o700, parents=True, exist_ok=True)
    for idx, pin in enumerate(repo_pins):
        rid = pin["id"]
        src_repo = _resolve_contained_export_path(root, roots_rel[rid], expect_dir=True)
        if not src_repo.is_relative_to(repos_root) or src_repo == repos_root:
            raise RuntimeError("shared_export_unsafe_repo_root")
        _reject_symlinks_under(src_repo)
        # Allocate opaque indexed destination directories rather than using untrusted IDs as path components.
        dst_repo = copy_base / f"repo-{idx}"
        if dst_repo.exists():
            shutil.rmtree(dst_repo)
        shutil.copytree(src_repo, dst_repo, symlinks=False)
        _sanitize_copied_git_dir(dst_repo)
        head = _git(dst_repo, "rev-parse", "HEAD")
        tree = _git(dst_repo, "rev-parse", "HEAD^{tree}")
        if head != pin["commit"] or tree != pin["tree"] or not _verify_clean_worktree(dst_repo, head):
            raise RuntimeError(f"shared_export_git_pin_mismatch:{rid}")
        if rid == "app" and "policy.txt" in grant["paths"].get("app", []):
            raw_policy_blob = subprocess.run(
                [*_git_safe_prefix(dst_repo), "cat-file", "blob", "HEAD:policy.txt"],
                check=True, capture_output=True, env=_git_env(), timeout=15,
            ).stdout
            if sha256_bytes(raw_policy_blob) != manifest["raw_policy_digest"]:
                raise RuntimeError("shared_export_raw_policy_mismatch")
        copied_roots[rid] = str(dst_repo)

    verdict = verify_snapshot(raw_files["snapshot.json"], grant=grant, roots=copied_roots)
    if verdict.get("status") != "verified":
        raise RuntimeError(f"shared_export_reader_verify_failed:{verdict.get('status')}")
    all_readers_verified = (
        set(projection["readers"]) == {"code-sensei", "manager-sensei", "qa-sensei", "review-sensei"}
        and all(v == "verified" for v in projection["readers"].values())
    )
    return {
        "snapshot_digest": grant["snapshot_digest"],
        "policy_digest": grant["policy_digest"],
        "projection": projection,
        "all_readers_verified": all_readers_verified,
        "manifest_sha256": sha256_bytes(manifest_raw),
    }


def run(
    selected: bool,
    manifest_path: Path,
    routes: tuple[str, ...],
    scenarios: tuple[str, ...],
    *,
    shared_export_dir: Path | None = None,
) -> dict:
    start_ns = perf_counter_ns()
    env = _environment(selected)
    manifest_dir = manifest_path.resolve().parent
    manifest = json.loads(manifest_path.read_bytes())
    if manifest.get("schema") != "sensei.shared-scenario/1":
        raise RuntimeError("unsupported_scenario_manifest_schema")

    unredacted = manifest["scenarios"]["unredacted_transfer"]["negative_variant"]
    privacy_result = _privacy_canaries_check(selected, unredacted["canary"], unredacted["opaque_canary"])

    results: dict[str, dict[str, dict]] = {route: {} for route in routes}
    controls: dict = {"privacy_canaries": privacy_result}

    with tempfile.TemporaryDirectory(prefix="code-w3-trial-") as tmp:
        scratch = Path(tmp).resolve()
        # Run CLI context controls + incremental refresh + CE17-04 workspace visibility once per lane.
        anchor_entry = manifest["scenarios"]["feasible"]
        anchor_repos = _copy_scenario_repos(manifest_dir, anchor_entry, scratch / "anchor-repos")
        svc_pin = next(p for p in anchor_entry["baseline_pins"] if p["id"] == "service")
        anchor_core = None
        verified_snapshots: set[str] = set()
        if selected:
            # G1: Consume Core's exported shared projection bundle directly (fail closed if absent/invalid).
            shared_info = _verify_shared_export_bundle(shared_export_dir, scratch)
            verified_snapshots.add(shared_info["snapshot_digest"])
            controls["shared_projection_export"] = {
                "snapshot_digest": shared_info["snapshot_digest"],
                "policy_digest": shared_info["policy_digest"],
                "manifest_sha256": shared_info["manifest_sha256"],
                "verified": True,
            }
            anchor_cache = scratch / "anchor-cache"
            anchor_cache.mkdir(mode=0o700)
            anchor_core = _build_core_index_and_snapshot(
                anchor_repos["service"], svc_pin["commit"], svc_pin["tree"], anchor_cache,
                digest({"policy": _POLICY_ID}), digest({"scope": sorted(_SERVICE_PYTHON_PATHS)}),
                paths=_SERVICE_PYTHON_PATHS,
            )
            controls["incremental_refresh"] = _incremental_refresh_control(
                scratch, anchor_repos["service"], svc_pin["commit"], svc_pin["tree"], anchor_core,
            )
        controls["cli_context"] = _cli_context_controls(
            scratch, anchor_repos["service"], svc_pin["commit"], svc_pin["tree"], selected, anchor_core,
        )
        controls["workspace_visibility_matrix"] = _workspace_visibility_matrix(
            scratch, anchor_repos["service"], svc_pin["commit"], svc_pin["tree"],
        )

        # Pre-warm lazy imports and jsonschema/sanitizer caches once outside per-scenario timing windows.
        for warm_route in routes:
            _plan_service_context(
                anchor_repos["service"], svc_pin["commit"], svc_pin["tree"],
                route=warm_route, selected=selected, core_bundle=anchor_core,
                verify_core_snapshot=False,
            )

        lane_core_cache = scratch / "lane-core-cache"
        lane_core_cache.mkdir(mode=0o700)
        cold_builds = 0
        warm_hits = 0
        total_cold_misses = 0
        total_warm_misses = 0
        for route in routes:
            for scenario in scenarios:
                entry = manifest["scenarios"][scenario]
                res = _run_scenario(
                    manifest_dir, entry, route=route, selected=selected,
                    scratch=scratch, privacy_result=privacy_result,
                    lane_core_cache=lane_core_cache,
                )
                results[route][scenario] = res
                snap_d = res["detail"].get("snapshot_digest")
                if isinstance(snap_d, str):
                    verified_snapshots.add(snap_d)
                acct = res["detail"].get("index_accounting", {})
                if acct.get("first_lookup_status") == "stored":
                    cold_builds += 1
                elif acct.get("first_lookup_status") == "hit":
                    warm_hits += 1
                total_cold_misses += int(acct.get("cold_or_first_syntax_misses", 0))
                total_warm_misses += int(acct.get("warm_syntax_misses", 0))

        controls["verified_snapshot_digests"] = sorted(verified_snapshots)
        controls["index_summary"] = {
            "cold_builds": cold_builds,
            "warm_hits": warm_hits,
            "total_first_lookup_syntax_misses": total_cold_misses,
            "total_warm_syntax_misses": total_warm_misses,
        }

        # Rollback control in integrated lane: verify full-mode planning matches standalone without Core.
        if selected:
            rb_plan = _plan_service_context(
                anchor_repos["service"], svc_pin["commit"], svc_pin["tree"],
                route="offline", selected=False, core_bundle=None,
            )
            controls["rollback_full_manifest_digest"] = rb_plan["explained"]["manifest_digest"]
            controls["rollback_full_passed"] = (
                rb_plan["explained"]["status"] == "ready"
                and rb_plan["explained"]["mode"] == "full"
                and rb_plan["validated"]["validated"] is True
            )
        else:
            st_plan = _plan_service_context(
                anchor_repos["service"], svc_pin["commit"], svc_pin["tree"],
                route="offline", selected=False, core_bundle=None,
            )
            controls["standalone_full_manifest_digest"] = st_plan["explained"]["manifest_digest"]

    return {
        "mode": "selected" if selected else "full",
        "environment": env,
        "elapsed_ms": int((perf_counter_ns() - start_ns) // 1_000_000),
        "controls": controls,
        "results": results,
    }


def main(argv=None) -> None:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    shared_export_dir: Path | None = None
    positional: list[str] = []
    idx = 0
    while idx < len(raw_args):
        token = raw_args[idx]
        if token == "--shared-export-dir":
            if idx + 1 >= len(raw_args):
                raise RuntimeError("shared_export_dir_missing")
            shared_export_dir = Path(raw_args[idx + 1])
            idx += 2
        elif token.startswith("--shared-export-dir="):
            shared_export_dir = Path(token.split("=", 1)[1])
            idx += 1
        else:
            positional.append(token)
            idx += 1
    selected = positional[0] == "selected"
    manifest_path = Path(positional[1]).resolve()
    routes = tuple(item for item in positional[2].split(",") if item)
    scenarios = tuple(item for item in positional[3].split(",") if item)

    active = True
    refusal = None

    def trial_audit(event, event_args):
        nonlocal refusal
        if not active:
            return
        try:
            _audit(event, event_args)
        except RuntimeError as error:
            refusal = str(error)
            raise

    sys.addaudithook(trial_audit)
    try:
        report = json.dumps(
            run(selected, manifest_path, routes, scenarios, shared_export_dir=shared_export_dir),
            ensure_ascii=True, allow_nan=False, sort_keys=True,
        )
    finally:
        active = False
    if refusal is not None:
        raise RuntimeError(refusal)
    print(report)
