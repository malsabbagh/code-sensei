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
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


SKILL_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = SKILL_DIR / "assets"
DOUBLE_SCRIPT = SKILL_DIR / "scripts" / "synthetic_codex_double.py"


def _run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, check=False)
    return proc.returncode, proc.stdout, proc.stderr


def _parse_json(stdout: str, label: str) -> dict:
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label} did not emit valid JSON: {stdout!r}") from exc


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


def _write_double_wrapper(bin_dir: Path, mode: str, log_path: Path) -> tuple[Path, str]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    wrapper = bin_dir / f"synthetic-codex-{mode}"
    wrapper.write_text(
        f"#!/bin/sh\n"
        f"export CS_DOUBLE_MODE={mode!r}\n"
        f"export CS_DOUBLE_LOG={str(log_path)!r}\n"
        f"exec {sys.executable!r} {str(DOUBLE_SCRIPT)!r} \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    digest = hashlib.sha256(wrapper.read_bytes()).hexdigest()
    return wrapper, digest


def _configure_provider(cli: str, state_dir: Path, wrapper: Path, digest: str, attempt_seconds: int = 5) -> None:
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

    # Case 3: Timeout -> reconcile (observed) and cancel (observation_only).
    state_to = work_dir / "state-timeout"
    state_to.mkdir(mode=0o700, exist_ok=True)
    log_to = work_dir / "calls-timeout.log"
    w_to, sha_to = _write_double_wrapper(work_dir / "bin", "timeout", log_to)
    _configure_provider(cli, state_to, w_to, sha_to, attempt_seconds=2)

    rc_to, out_to, _ = _run(
        [cli, "--state-dir", str(state_to), "run", "--provider", "codex", "--request", str(req_path), "--key", "op-to-1", "--json"]
    )
    to_payload = _parse_json(out_to, "run timeout")
    assert rc_to == 1 and to_payload["state"] == "failed"
    assert to_payload["data"]["process"]["timed_out"] is True
    to_run_id = to_payload["run_id"]
    to_rev = to_payload["run_revision"]

    rc_rec, out_rec, _ = _run(
        [cli, "--state-dir", str(state_to), "reconcile", to_run_id, "--key", "op-rec-1", "--expected-revision", str(to_rev), "--json"]
    )
    rec_payload = _parse_json(out_rec, "reconcile")
    assert rc_rec == 0 and rec_payload["data"]["status"] == "observed"

    rc_can, out_can, _ = _run(
        [cli, "--state-dir", str(state_to), "cancel", to_run_id, "--key", "op-can-1", "--expected-revision", str(to_rev), "--json"]
    )
    can_payload = _parse_json(out_can, "cancel")
    assert rc_can == 0 and can_payload["data"]["status"] == "observation_only"

    return {
        "ok_run_id": run_payload["run_id"],
        "ok_state": run_payload["state"],
        "ok_double_calls": _count_calls(log_ok),
        "repo_clean": git_status.strip() == "",
        "conflict_exit": rc_conflict,
        "invalid_exit": rc_inv,
        "invalid_double_calls": _count_calls(log_inv),
        "timeout_exit": rc_to,
        "reconcile_status": rec_payload["data"]["status"],
        "cancel_status": can_payload["data"]["status"],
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
