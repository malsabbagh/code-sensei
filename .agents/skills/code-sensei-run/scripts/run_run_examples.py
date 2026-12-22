"""Self-contained offline examples for the code-sensei-run skill.

Uses only Python stdlib, git, the bundled synthetic Codex double, and the
installed `code-sensei` CLI (no `review` extra required).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


SKILL_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = SKILL_DIR / "assets"
DOUBLE_SCRIPT = SKILL_DIR / "scripts" / "synthetic_codex_double.py"


def _run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    run_env = dict(os.environ if env is None else env)
    run_env.setdefault("GIT_CONFIG_GLOBAL", os.devnull)
    run_env.setdefault("GIT_CONFIG_NOSYSTEM", "1")
    run_env.setdefault("GIT_ATTR_NOSYSTEM", "1")
    proc = subprocess.run(cmd, cwd=cwd, env=run_env, text=True, capture_output=True, check=False)
    return proc.returncode, proc.stdout, proc.stderr


def _parse_json(stdout: str, label: str) -> dict:
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label} did not emit valid JSON: {stdout!r}") from exc


def _canonical_bytes(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _digest(value: dict) -> str:
    payload = {key: item for key, item in value.items() if key != "digest"}
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def _init_sample_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for args in (
        ["git", "init", "-b", "main"],
        ["git", "config", "user.email", "run-example@example.invalid"],
        ["git", "config", "user.name", "Run Example"],
    ):
        rc, _, err = _run(args, cwd=repo_dir)
        if rc != 0:
            raise RuntimeError(f"git init failed: {err}")
    (repo_dir / "arithmetic.py").write_text("def add(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8")
    (repo_dir / "check.py").write_text("from arithmetic import add\nassert add(2, 3) == 5\n", encoding="utf-8")
    _run(["git", "add", "."], cwd=repo_dir)
    rc, _, err = _run(["git", "commit", "-m", "initial"], cwd=repo_dir)
    if rc != 0:
        raise RuntimeError(f"git commit failed: {err}")
    rc, out, _ = _run(["git", "rev-parse", "HEAD"], cwd=repo_dir)
    return out.strip()


def _write_double_wrapper(
    bin_dir: Path,
    mode: str,
    log_path: Path,
    *,
    name: str | None = None,
    ready_file: Path | None = None,
    sleep_seconds: int = 15,
) -> tuple[Path, str]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    wrapper = bin_dir / (name or f"synthetic-codex-{mode}")
    lines = [
        "#!/bin/sh",
        f"export CS_DOUBLE_MODE={mode!r}",
        f"export CS_DOUBLE_LOG={str(log_path)!r}",
        f"export CS_DOUBLE_SLEEP_SECONDS={str(sleep_seconds)!r}",
    ]
    if ready_file is not None:
        lines.append(f"export CS_DOUBLE_READY_FILE={str(ready_file)!r}")
    lines.append(f"exec {sys.executable!r} {str(DOUBLE_SCRIPT)!r} \"$@\"")
    wrapper.write_text("\n".join(lines) + "\n", encoding="utf-8")
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    digest = hashlib.sha256(wrapper.read_bytes()).hexdigest()
    return wrapper, digest


def _configure_provider(cli: str, state_dir: Path, wrapper: Path, digest: str, attempt_seconds: int = 10) -> None:
    profile = json.loads((ASSETS_DIR / "provider-profile.template.json").read_text(encoding="utf-8"))
    profile["adapter_configuration"]["executable"]["path"] = str(wrapper)
    profile["adapter_configuration"]["executable"]["sha256"] = digest
    profile["limits"]["attempt_seconds"] = attempt_seconds
    cfg_path = state_dir.parent / f"profile-{wrapper.name}.json"
    cfg_path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
    rc, out, err = _run([cli, "--state-dir", str(state_dir), "configure-provider", "codex", "--config", str(cfg_path), "--json"])
    if rc != 0:
        raise RuntimeError(f"configure-provider failed: {out} {err}")


def _count_calls(log_path: Path) -> int:
    if not log_path.exists():
        return 0
    return len([line for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()])


def _write_private_json(path: Path, value: dict) -> bytes:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = _canonical_bytes(value)
    path.write_bytes(raw)
    path.chmod(0o400)
    return raw


def _build_conflict_fixture(cli: str, state_dir: Path, wrapper: Path, wrapper_sha: str) -> tuple[str, int, Path]:
    """Create a controlled disposable fixture with process.json and no process_receipt.

    Never mutates or patches any real retained run record.
    """
    state_dir.mkdir(mode=0o700, exist_ok=True)
    _configure_provider(cli, state_dir, wrapper, wrapper_sha, attempt_seconds=5)

    run_id = str(uuid.uuid4())
    run_root = (state_dir / "provider-output" / run_id).resolve()
    control_root = run_root / "control"
    events_dir = run_root / "events"
    events_dir.mkdir(mode=0o700, parents=True)
    control_root.mkdir(mode=0o700, parents=True)
    run_root.chmod(0o700)

    db_path = state_dir / "state.sqlite3"
    with sqlite3.connect(db_path) as conn:
        row = conn.execute("SELECT document FROM settings WHERE name = ?", ("provider:codex",)).fetchone()
        if row is None:
            raise RuntimeError("Missing provider:codex config in conflict fixture store.")
        config_doc = json.loads(row[0])

    # Event record omits process_receipt (simulating failure before running event persisted).
    record = {
        "acceptance_allowed": False,
        "at": "2026-01-01T00:00:00Z",
        "automatic_retry_allowed": False,
        "backend": None,
        "configuration_digest": config_doc["digest"],
        "control_root": str(control_root),
        "controller_submissions": 1,
        "descendant_cessation": "unknown",
        "error": "provider_workspace_invalid",
        "experimental": True,
        "format": "configured-provider-run/1",
        "intent_digest": "1" * 64,
        "limits": config_doc["limits"],
        "native_internal_retries": "unknown",
        "output": str(run_root),
        "patch_applied": False,
        "production_dispatch_allowed": False,
        "provider": "codex",
        "remote_usage": "unknown",
        "request_digest": "2" * 64,
        "revision": 3,
        "run_id": run_id,
        "state": "failed",
    }
    record["digest"] = _digest(record)
    _write_private_json(events_dir / "0003.json", record)

    # process.json exists with a receipt that has no matching process_receipt on the run event.
    process_doc = {
        "acceptance_allowed": False,
        "boundary_failures": [],
        "cancelled": False,
        "descendant_cessation": "unknown",
        "duration_ms": 250,
        "effect_outcome": "not_sent",
        "failure_code": "provider_workspace_invalid",
        "fork_observed": False,
        "group_termination_confirmed": True,
        "lifetime_backend": "darwin-kqueue-no-fork",
        "mode": "darwin-foreground-experiment/1",
        "observed_output_bytes": 0,
        "observed_pipe_bytes": 0,
        "observed_result_bytes": 0,
        "output_bytes": 0,
        "output_limited": False,
        "process_stream_complete": True,
        "production_dispatch_allowed": False,
        "protocol_error": None,
        "receipt": {
            "executable_sha256": wrapper_sha,
            "invocation_id": str(uuid.uuid4()),
            "pgid": 42424,
            "pid": 42424,
            "started_unix_ms": 1700000000000,
            "supervisor_pid": 42423,
        },
        "retained_output_bytes": 0,
        "root_exit_code": None,
        "root_exit_observed": False,
        "termination_confirmed": False,
        "timed_out": True,
        "tracking_errors": [],
        "workspace_reuse_allowed": False,
    }
    _write_private_json(run_root / "process.json", process_doc)

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO settings VALUES (?, ?)",
            ("provider-run:" + run_id, _canonical_bytes(record).decode("utf-8")),
        )
        conn.commit()
    return run_id, 3, run_root


def _snapshot_tree(root: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for item in sorted(root.rglob("*")):
        rel = item.relative_to(root).as_posix()
        if item.name.endswith(("-shm", "-wal")):
            continue
        if item.is_file():
            snapshot[rel] = hashlib.sha256(item.read_bytes()).hexdigest()
    return snapshot


def _write_core_worker_script(bin_dir: Path, mode: str, log_path: Path) -> tuple[Path, str]:
    """Write a minimal fake core codex-cli worker (matches core runtime-profile contract)."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    worker = bin_dir / f"core-worker-{mode}"
    worker.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys, uuid\n"
        f"log = pathlib.Path({str(log_path)!r})\n"
        f"mode = {mode!r}\n"
        "args = sys.argv[1:]\n"
        "if args == ['--version']:\n"
        "    print('codex-cli 0.163.0')\n"
        "    raise SystemExit(0)\n"
        "packet = json.load(sys.stdin)\n"
        "out = pathlib.Path(args[args.index('--output-last-message') + 1])\n"
        "changed = []\n"
        "if mode == 'repair':\n"
        "    target = pathlib.Path.cwd() / 'arithmetic.py'\n"
        "    target.write_text('def add(a: int, b: int) -> int:\\n    return a + b\\n', encoding='utf-8')\n"
        "    changed.append({'path': 'arithmetic.py', 'operation': 'modify'})\n"
        "    summary = 'Applied focused fix to arithmetic.py.'\n"
        "else:\n"
        "    summary = 'Left arithmetic.py unchanged so check fails.'\n"
        "with log.open('a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'mode': mode}) + '\\n')\n"
        "print(json.dumps({'type': 'thread.started', 'thread_id': 'core-' + packet['run_id']}), flush=True)\n"
        "result = {\n"
        "    'kind': 'worker_result',\n"
        "    'schema_version': '1.0',\n"
        "    'extensions': {},\n"
        "    'result_id': str(uuid.uuid4()),\n"
        "    'packet_id': packet['packet_id'],\n"
        "    'packet_digest': packet['digest'],\n"
        "    'run_id': packet['run_id'],\n"
        "    'attempt_id': packet['attempt_id'],\n"
        "    'spec_digest': packet['spec_digest'],\n"
        "    'status': 'completed',\n"
        "    'changed_files': changed,\n"
        "    'command_claims': [],\n"
        "    'summary': summary,\n"
        "    'blockers': [],\n"
        "    'deviations': [],\n"
        "    'residual_risks': [],\n"
        "    'qualification': 'synthetic',\n"
        "}\n"
        "out.parent.mkdir(parents=True, exist_ok=True)\n"
        "out.write_text(json.dumps(result), encoding='utf-8')\n"
        "out.chmod(0o600)\n"
        "print(json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 1, 'output_tokens': 1}}), flush=True)\n",
        encoding="utf-8",
    )
    worker.chmod(worker.stat().st_mode | stat.S_IXUSR)
    return worker, hashlib.sha256(worker.read_bytes()).hexdigest()


def _seal_core_doc(kind: str, body: dict) -> dict:
    doc = {**body, "kind": kind, "schema_version": "1.0", "extensions": {}}
    doc["digest"] = _digest(doc)
    return doc


def _run_core_lifecycle(cli: str, work_dir: Path, repo_dir: Path, base_commit: str) -> dict:
    """Exercise core task lifecycle: failing check, focused repair -> required_review_missing, review preflight refusal."""
    state_core = work_dir / "state-core"
    state_core.mkdir(mode=0o700, exist_ok=True)
    ws_root = work_dir / "core-workspaces"
    ws_root.mkdir(mode=0o700, exist_ok=True)

    sandbox = work_dir / "bin" / "synthetic-sandbox"
    sandbox.parent.mkdir(parents=True, exist_ok=True)
    sandbox.write_text(
        f"#!{sys.executable}\nimport os, sys\nargv = sys.argv[sys.argv.index('--') + 1:]\nos.execv(argv[0], argv)\n",
        encoding="utf-8",
    )
    sandbox.chmod(sandbox.stat().st_mode | stat.S_IXUSR)

    rc_sb, out_sb, err_sb = _run(
        [cli, "--state-dir", str(state_core), "configure-sandbox", "--executable", str(sandbox), "--json"]
    )
    if rc_sb != 0:
        raise RuntimeError(f"configure-sandbox failed: {out_sb} {err_sb}")

    # Preflight refusal when required reviewer executable is missing.
    missing_cfg = work_dir / "missing-review.yml"
    missing_cfg.write_text("schema: 1\n", encoding="utf-8")
    rc_rev_miss, out_rev_miss, _ = _run([
        cli, "--state-dir", str(state_core), "configure-review",
        "--config", str(missing_cfg),
        "--executable", str(work_dir / "does-not-exist-review-sensei"),
        "--python-executable", sys.executable,
        "--json",
    ])
    rev_miss_payload = _parse_json(out_rev_miss, "configure-review missing")
    assert rc_rev_miss == 3 and rev_miss_payload["errors"][0]["code"] == "review_executable_missing"

    def _run_one(mode: str, key_prefix: str) -> dict:
        run_repo = work_dir / f"core-repo-{mode}"
        run_base = _init_sample_repo(run_repo)
        rc_reg, out_reg, err_reg = _run(
            [cli, "--state-dir", str(state_core), "register-repository", str(run_repo), "--workspace-root", str(ws_root / mode), "--json"]
        )
        if rc_reg != 0:
            raise RuntimeError(f"register-repository ({mode}) failed: {out_reg} {err_reg}")
        registration = _parse_json(out_reg, f"register-repository {mode}")["data"]

        log_path = work_dir / f"core-{mode}.jsonl"
        worker, worker_sha = _write_core_worker_script(work_dir / "bin", mode, log_path)
        profile = _seal_core_doc("runtime_profile", {
            "profile_id": f"core-fixture-{mode}",
            "qualification": "synthetic",
            "adapter": "codex-cli",
            "executable_path": str(worker),
            "executable_sha256": worker_sha,
            "runtime_version": "0.163.0",
            "model": "synthetic",
            "reasoning_effort": "low",
            "service_tier": None,
            "inference_destination_id": "synthetic-local-fixture",
            "permission_policy": {},
            "permission_policy_digest": _digest({}),
            "toolchain_read_roots": [],
            "credential_source_ref": None,
            "qualification_receipt_ids": [],
        })
        prof_path = work_dir / f"core-profile-{mode}.json"
        prof_path.write_text(json.dumps(profile), encoding="utf-8")
        rc_p, out_p, err_p = _run([cli, "--state-dir", str(state_core), "register-profile", "--profile", str(prof_path), "--json"])
        if rc_p != 0:
            raise RuntimeError(f"register-profile ({mode}) failed: {out_p} {err_p}")

        spec = _seal_core_doc("task_spec", {
            "task_id": f"core-{mode}-{uuid.uuid4().hex[:8]}",
            "revision": 1,
            "goal": "Fix add() so check.py passes.",
            "non_goals": ["No other files or network."],
            "repository": {"registration_id": registration["registration_id"], "base_commit": run_base, "base_ref": "main"},
            "scope": {"files": ["arithmetic.py"], "operations": ["modify"]},
            "criteria": [{"id": "addition", "description": "add(2, 3) returns 5", "check_ids": ["unit"]}],
            "checks": [{
                "id": "unit",
                "argv": [sys.executable, "check.py"],
                "cwd": ".",
                "timeout_seconds": 5,
                "expected_exit_code": 0,
                "criterion_ids": ["addition"],
                "required": True,
            }],
            "execution": {"adapter": "codex-cli", "profile_id": profile["profile_id"], "profile_digest": profile["digest"]},
            "permissions": {
                "local_edit": True,
                "local_commit": True,
                "inference_destination_id": "synthetic-local-fixture",
                "allowed_effects": ["execute", "verify", "commit_candidate"],
            },
            "budget": {
                "max_attempts": 1,
                "attempt_seconds": 15,
                "total_active_seconds": 30,
                "max_output_bytes": 1048576,
                "hard_cost_usd": None,
                "hard_tokens": None,
            },
            "review": {
                "required": True,
                "integration": "reviewsensei",
                "contract": "0.9.5/v1",
                "config_digest": "c" * 64,
                "require_full_coverage": True,
            },
            "publication": None,
            "qualification": "synthetic",
        })
        spec_path = work_dir / f"core-spec-{mode}.json"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")

        rc_val, out_val, err_val = _run([cli, "--state-dir", str(state_core), "validate", "--spec", str(spec_path), "--json"])
        if rc_val != 0:
            raise RuntimeError(f"validate ({mode}) failed: {out_val} {err_val}")

        rc_sub, out_sub, err_sub = _run([cli, "--state-dir", str(state_core), "submit", "--spec", str(spec_path), "--key", f"{key_prefix}-submit", "--json"])
        if rc_sub != 0:
            raise RuntimeError(f"submit ({mode}) failed: {out_sub} {err_sub}")
        sub_data = _parse_json(out_sub, f"submit {mode}")["data"]
        run_id = sub_data["run_id"]
        spec_digest = sub_data["spec_digest"]

        rc_auth, out_auth, err_auth = _run([
            cli, "--state-dir", str(state_core), "authorize", run_id,
            "--decision-digest", spec_digest,
            "--scope", "execute", "verify", "commit_candidate",
            "--json",
        ])
        if rc_auth != 0:
            raise RuntimeError(f"authorize ({mode}) failed: {out_auth} {err_auth}")

        rc_st, out_st, _ = _run([cli, "--state-dir", str(state_core), "status", run_id, "--json"])
        rev = _parse_json(out_st, f"status {mode}")["data"]["revision"]
        rc_start, out_start, err_start = _run([
            cli, "--state-dir", str(state_core), "start", run_id,
            "--expected-revision", str(rev),
            "--key", f"{key_prefix}-start",
            "--json",
        ])
        if rc_start != 0:
            raise RuntimeError(f"start ({mode}) failed: {out_start} {err_start}")

        deadline = time.monotonic() + 25
        final = None
        while time.monotonic() < deadline:
            rc_poll, out_poll, _ = _run([cli, "--state-dir", str(state_core), "status", run_id, "--json"])
            assert rc_poll == 0
            final = _parse_json(out_poll, f"poll {mode}")["data"]
            if final["state"] in {"blocked", "failed", "accepted", "cancelled"}:
                break
            time.sleep(0.1)
        assert final is not None and final["state"] in {"blocked", "failed"}, f"Unexpected core state: {final}"
        rc_ev, out_ev, _ = _run([cli, "--state-dir", str(state_core), "events", run_id, "--json"])
        assert rc_ev == 0
        events = _parse_json(out_ev, f"events {mode}")["data"]["events"]
        assert [ev["seq"] for ev in events] == list(range(1, len(events) + 1))
        return final

    fail_run = _run_one("fail", "core-fail")
    assert fail_run["state"] in {"blocked", "failed"}
    fail_codes = {item["code"] for item in fail_run.get("blockers", [])}
    assert "required_review_missing" not in fail_codes, f"Failing check must not reach review blocker: {fail_run}"

    repair_run = _run_one("repair", "core-repair")
    assert repair_run["state"] == "blocked", f"Expected blocked repair run, got: {repair_run}"
    repair_codes = {item["code"] for item in repair_run.get("blockers", [])}
    assert "required_review_missing" in repair_codes, f"Expected required_review_missing, got: {repair_codes}"
    assert repair_run.get("acceptance_id") is None

    return {
        "review_preflight_refusal_exit": rc_rev_miss,
        "review_preflight_refusal_code": rev_miss_payload["errors"][0]["code"],
        "core_fail_state": fail_run["state"],
        "core_fail_blockers": sorted(fail_codes),
        "core_repair_state": repair_run["state"],
        "core_repair_blockers": sorted(repair_codes),
    }


def run_examples(work_dir: Path, cli: str = "code-sensei") -> dict:
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    repo_dir = work_dir / "repo"
    base_commit = _init_sample_repo(repo_dir)

    req_text = (ASSETS_DIR / "task-request.template.json").read_text(encoding="utf-8")
    req_path = work_dir / "task-request.json"
    req_path.write_text(
        req_text.replace("__REPOSITORY_PATH__", str(repo_dir)).replace("__BASE_COMMIT__", base_commit),
        encoding="utf-8",
    )

    # Case 1: Completed proposal, idempotent replay, provider-operation lookup, and conflict refusal.
    state_ok = work_dir / "state-ok"
    state_ok.mkdir(mode=0o700, exist_ok=True)
    log_ok = work_dir / "calls-ok.log"
    w_ok, sha_ok = _write_double_wrapper(work_dir / "bin", "ok", log_ok)
    _configure_provider(cli, state_ok, w_ok, sha_ok, attempt_seconds=10)

    rc_run, out_run, _ = _run(
        [cli, "--state-dir", str(state_ok), "run", "--provider", "codex", "--request", str(req_path), "--key", "op-ok-1", "--json"]
    )
    run_payload = _parse_json(out_run, "run ok")
    assert rc_run == 0 and run_payload["state"] == "proposal_ready"
    assert _count_calls(log_ok) == 1

    # Source repo must remain clean.
    _, git_status, _ = _run(["git", "status", "--porcelain"], cwd=repo_dir)
    assert git_status.strip() == ""

    # Lookup via provider-operation and replay via run must not invoke the double again.
    rc_op, out_op, _ = _run(
        [cli, "--state-dir", str(state_ok), "provider-operation", "--provider", "codex", "--request", str(req_path), "--key", "op-ok-1", "--json"]
    )
    rc_replay, out_replay, _ = _run(
        [cli, "--state-dir", str(state_ok), "run", "--provider", "codex", "--request", str(req_path), "--key", "op-ok-1", "--json"]
    )
    assert rc_op == 0 and rc_replay == 0
    assert _parse_json(out_op, "provider-operation")["run_id"] == run_payload["run_id"]
    assert _parse_json(out_replay, "replay")["run_id"] == run_payload["run_id"]
    assert _count_calls(log_ok) == 1

    # Changed request with same key must refuse with operation_key_conflict (exit 3).
    changed_req = json.loads(req_path.read_text(encoding="utf-8"))
    changed_req["task"] = "Different task body."
    changed_req_path = work_dir / "task-request-changed.json"
    changed_req_path.write_text(json.dumps(changed_req, indent=2), encoding="utf-8")
    rc_conflict, out_conflict, _ = _run(
        [cli, "--state-dir", str(state_ok), "run", "--provider", "codex", "--request", str(changed_req_path), "--key", "op-ok-1", "--json"]
    )
    conflict_payload = _parse_json(out_conflict, "conflict")
    assert rc_conflict == 3 and conflict_payload["errors"][0]["code"] == "operation_key_conflict"
    assert _count_calls(log_ok) == 1

    # Case 2: Out-of-scope edit rejected; replay returns same failed event with zero extra calls.
    state_inv = work_dir / "state-invalid"
    state_inv.mkdir(mode=0o700, exist_ok=True)
    log_inv = work_dir / "calls-invalid.log"
    w_inv, sha_inv = _write_double_wrapper(work_dir / "bin", "invalid-path", log_inv)
    _configure_provider(cli, state_inv, w_inv, sha_inv, attempt_seconds=10)

    rc_inv, out_inv, _ = _run(
        [cli, "--state-dir", str(state_inv), "run", "--provider", "codex", "--request", str(req_path), "--key", "op-inv-1", "--json"]
    )
    inv_payload = _parse_json(out_inv, "run invalid")
    assert rc_inv == 1 and inv_payload["state"] == "failed"
    assert inv_payload["data"]["error"] == "provider_local_or_protocol_failure"
    assert "local_provider_result_invalid" in inv_payload["data"]["observation"]["protocol_errors"]
    assert _count_calls(log_inv) == 1

    rc_inv_replay, _, _ = _run(
        [cli, "--state-dir", str(state_inv), "run", "--provider", "codex", "--request", str(req_path), "--key", "op-inv-1", "--json"]
    )
    assert rc_inv_replay == 1 and _count_calls(log_inv) == 1

    # Control 3a: Known terminal process after synchronized start -> reconcile observed, cancel observation_only.
    state_to = work_dir / "state-timeout-known"
    state_to.mkdir(mode=0o700, exist_ok=True)
    log_to = work_dir / "calls-timeout-3a.log"
    ready_to = work_dir / "timeout-3a.ready"
    w_to, sha_to = _write_double_wrapper(
        work_dir / "bin",
        "timeout",
        log_to,
        name="synthetic-codex-timeout-3a",
        ready_file=ready_to,
        sleep_seconds=15,
    )
    _configure_provider(cli, state_to, w_to, sha_to, attempt_seconds=5)

    rc_to, out_to, _ = _run(
        [cli, "--state-dir", str(state_to), "run", "--provider", "codex", "--request", str(req_path), "--key", "op-to-3a", "--json"]
    )
    to_payload = _parse_json(out_to, "run timeout 3a")
    assert rc_to == 1 and to_payload["state"] == "failed"
    assert to_payload["data"]["process"]["timed_out"] is True
    assert isinstance(to_payload["data"].get("process_receipt"), dict)
    assert ready_to.exists(), "Synthetic double did not reach synchronized start before timeout."
    assert _count_calls(log_to) == 1
    to_run_id = to_payload["run_id"]
    to_rev = to_payload["run_revision"]

    rc_rec, out_rec, _ = _run(
        [cli, "--state-dir", str(state_to), "reconcile", to_run_id, "--key", "op-rec-3a", "--expected-revision", str(to_rev), "--json"]
    )
    rec_payload = _parse_json(out_rec, "reconcile 3a")
    assert rc_rec == 0 and rec_payload["data"]["status"] == "observed"

    rc_can, out_can, _ = _run(
        [cli, "--state-dir", str(state_to), "cancel", to_run_id, "--key", "op-can-3a", "--expected-revision", str(to_rev), "--json"]
    )
    can_payload = _parse_json(out_can, "cancel 3a")
    assert rc_can == 0 and can_payload["data"]["status"] == "observation_only"

    # Repeat inspection after restart via provider-operation causes zero extra calls.
    rc_to_lookup, out_to_lookup, _ = _run(
        [cli, "--state-dir", str(state_to), "provider-operation", "--provider", "codex", "--request", str(req_path), "--key", "op-to-3a", "--json"]
    )
    to_lookup = _parse_json(out_to_lookup, "provider-operation 3a")
    assert rc_to_lookup == 1 and to_lookup["run_id"] == to_run_id
    assert to_lookup["data"]["process"]["timed_out"] is True
    assert _count_calls(log_to) == 1

    # Control 3b: Missing/conflicting process_receipt with process.json present -> exit 4 uncertain refusal.
    state_conflict = work_dir / "state-timeout-conflict"
    log_conflict = work_dir / "calls-conflict-3b.log"
    w_conflict, sha_conflict = _write_double_wrapper(
        work_dir / "bin",
        "ok",
        log_conflict,
        name="synthetic-codex-conflict-3b",
    )
    c_run_id, c_rev, c_root = _build_conflict_fixture(cli, state_conflict, w_conflict, sha_conflict)
    before_conflict_files = _snapshot_tree(c_root)

    rc_c1, out_c1, _ = _run(
        [cli, "--state-dir", str(state_conflict), "reconcile", c_run_id, "--key", "op-rec-3b-1", "--expected-revision", str(c_rev), "--json"]
    )
    c1_payload = _parse_json(out_c1, "reconcile 3b first")
    assert rc_c1 == 4
    assert c1_payload["errors"][0]["code"] == "provider_control_process_conflict"
    assert c1_payload["errors"][0]["effect_outcome"] == "uncertain"

    # Repeat inspection after restart produces the same refusal without mutating retained evidence.
    rc_c2, out_c2, _ = _run(
        [cli, "--state-dir", str(state_conflict), "reconcile", c_run_id, "--key", "op-rec-3b-2", "--expected-revision", str(c_rev), "--json"]
    )
    c2_payload = _parse_json(out_c2, "reconcile 3b repeat")
    assert rc_c2 == 4
    assert c2_payload["errors"][0]["code"] == "provider_control_process_conflict"
    assert c2_payload["errors"][0]["effect_outcome"] == "uncertain"
    assert _snapshot_tree(c_root) == before_conflict_files
    assert _count_calls(log_conflict) == 0

    # Case 4: Core task lifecycle (failing check vs focused repair -> required_review_missing) + review preflight refusal.
    core_summary = _run_core_lifecycle(cli, work_dir, repo_dir, base_commit)

    return {
        "ok_run_id": run_payload["run_id"],
        "ok_state": run_payload["state"],
        "ok_double_calls": _count_calls(log_ok),
        "repo_clean": git_status.strip() == "",
        "conflict_exit": rc_conflict,
        "conflict_code": conflict_payload["errors"][0]["code"],
        "invalid_exit": rc_inv,
        "invalid_double_calls": _count_calls(log_inv),
        "timeout_3a_exit": rc_to,
        "timeout_3a_calls": _count_calls(log_to),
        "timeout_3a_process_receipt_present": isinstance(to_payload["data"].get("process_receipt"), dict),
        "reconcile_3a_exit": rc_rec,
        "reconcile_3a_status": rec_payload["data"]["status"],
        "cancel_3a_exit": rc_can,
        "cancel_3a_status": can_payload["data"]["status"],
        "reconcile_3b_exit": rc_c1,
        "reconcile_3b_repeat_exit": rc_c2,
        "reconcile_3b_code": c1_payload["errors"][0]["code"],
        "reconcile_3b_effect_outcome": c1_payload["errors"][0]["effect_outcome"],
        "reconcile_3b_evidence_unchanged": _snapshot_tree(c_root) == before_conflict_files,
        "reconcile_3b_double_calls": _count_calls(log_conflict),
        **core_summary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run code-sensei-run offline examples.")
    parser.add_argument("--work-dir", type=Path, default=None, help="Directory for temporary synthetic fixtures.")
    parser.add_argument("--cli", default="code-sensei", help="Path or command name for code-sensei.")
    args = parser.parse_args(argv)

    cleanup = args.work_dir is None
    work_dir = Path(tempfile.mkdtemp(prefix="cs-run-examples-")) if cleanup else args.work_dir
    try:
        summary = run_examples(work_dir, cli=args.cli)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    finally:
        if cleanup:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
