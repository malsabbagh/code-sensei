"""Self-contained offline examples for the code-sensei-prepare skill.

Uses only the Python standard library, git, and the installed `code-sensei` CLI.
Never calls a live provider or modifies any repository outside `--work-dir`.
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
        ["git", "config", "user.email", "prepare-example@example.invalid"],
        ["git", "config", "user.name", "Prepare Example"],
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
    rc, out, err = _run(["git", "rev-parse", "HEAD"], cwd=repo_dir)
    if rc != 0:
        raise RuntimeError(f"git rev-parse failed: {err}")
    return out.strip()


def _write_noop_double(bin_dir: Path, call_log: Path) -> tuple[Path, str]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "synthetic-codex-noop"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        f"pathlib.Path({str(call_log)!r}).open('a', encoding='utf-8').write('called\\n')\n"
        "sys.exit(99)\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    return script, digest


def run_examples(work_dir: Path, cli: str = "code-sensei") -> dict:
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    repo_dir = work_dir / "repo"
    base_commit = _init_sample_repo(repo_dir)

    # 1. Capability & policy checks without opening any store.
    rc_ver, out_ver, _ = _run([cli, "--version"])
    rc_guide, out_guide, _ = _run([cli, "guide", "operations"])
    rc_modes, out_modes, _ = _run([cli, "execution-modes", "--json"])
    rc_policy, out_policy, _ = _run([cli, "story-routing-policy", "--json"])
    modes = _parse_json(out_modes, "execution-modes")
    policy = _parse_json(out_policy, "story-routing-policy")
    assert rc_ver == 0 and rc_guide == 0 and "operations" in out_guide.lower()
    assert rc_modes == 0 and modes["data"]["default_backend"] == "direct-local"
    assert modes["data"]["silent_fallback_allowed"] is False
    assert rc_policy == 0 and policy["data"]["new_providers_enabled"] is False
    assert policy["data"]["silent_fallback"] is False
    assert policy["data"]["dispatch_authorized"] is False

    # 2. Absent store with --existing-state must refuse without touching the filesystem.
    absent_state = work_dir / "absent-state"
    rc_absent, out_absent, _ = _run(
        [cli, "--state-dir", str(absent_state), "providers", "--existing-state", "--json"]
    )
    absent_payload = _parse_json(out_absent, "providers absent")
    assert rc_absent == 4
    assert absent_payload["errors"][0]["code"] == "store_missing"
    assert not absent_state.exists()

    # 3. Existing synthetic store read-only inspection (separate setup, then --existing-state).
    state_dir = work_dir / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    call_log = work_dir / "provider-calls.log"
    double_path, double_sha = _write_noop_double(work_dir / "bin", call_log)

    profile_text = (ASSETS_DIR / "provider-profile.template.json").read_text(encoding="utf-8")
    profile_path = work_dir / "provider-profile.json"
    profile_path.write_text(
        profile_text.replace("__EXECUTABLE_PATH__", str(double_path)).replace("__EXECUTABLE_SHA256__", double_sha),
        encoding="utf-8",
    )
    req_text = (ASSETS_DIR / "task-request.template.json").read_text(encoding="utf-8")
    task_req_path = work_dir / "task-request.json"
    task_req_path.write_text(
        req_text.replace("__REPOSITORY_PATH__", str(repo_dir)).replace("__BASE_COMMIT__", base_commit),
        encoding="utf-8",
    )

    rc_cfg, out_cfg, err_cfg = _run(
        [cli, "--state-dir", str(state_dir), "configure-provider", "codex", "--config", str(profile_path), "--json"]
    )
    assert rc_cfg == 0, f"configure-provider failed: {out_cfg} {err_cfg}"

    before_files = sorted(p.relative_to(state_dir).as_posix() for p in state_dir.rglob("*") if not p.name.endswith("-shm"))
    rc_prov, out_prov, _ = _run(
        [cli, "--state-dir", str(state_dir), "providers", "--existing-state", "--json"]
    )
    rc_prep, out_prep, _ = _run(
        [cli, "--state-dir", str(state_dir), "prepare-provider-task", "codex", "--request", str(task_req_path), "--existing-state", "--json"]
    )
    rc_unconf, out_unconf, _ = _run(
        [cli, "--state-dir", str(state_dir), "prepare-provider-task", "claude-code", "--request", str(task_req_path), "--existing-state", "--json"]
    )
    rc_unsup, out_unsup, _ = _run(
        [cli, "--state-dir", str(state_dir), "prepare-provider-task", "cursor", "--request", str(task_req_path), "--existing-state", "--json"]
    )
    rc_budget, out_budget, _ = _run(
        [cli, "--state-dir", str(state_dir), "provider-budget", "codex", "--request", str(task_req_path), "--json"]
    )
    rc_doctor, out_doctor, _ = _run(
        [cli, "--state-dir", str(state_dir), "doctor", "--json"]
    )
    after_files = sorted(p.relative_to(state_dir).as_posix() for p in state_dir.rglob("*") if not p.name.endswith("-shm"))

    prov_payload = _parse_json(out_prov, "providers")
    prep_payload = _parse_json(out_prep, "prepare-provider-task")
    unconf_payload = _parse_json(out_unconf, "prepare unconfigured")
    unsup_payload = _parse_json(out_unsup, "prepare unsupported")
    budget_payload = _parse_json(out_budget, "provider-budget")
    doctor_payload = _parse_json(out_doctor, "doctor")

    assert rc_prov == 0 and rc_prep == 0 and rc_budget == 0 and rc_doctor == 0
    codex_view = prov_payload["data"]["providers"][0]
    assert codex_view["configured"] is True
    assert codex_view["experimental"] is True
    assert codex_view["capabilities"]["production_dispatch"] == "unsupported"
    assert codex_view["capabilities"]["hard_cost_cap"] == "unsupported"
    assert codex_view["capabilities"]["hard_token_cap"] == "unsupported"
    assert doctor_payload["data"]["production_dispatch_qualified"] is False
    assert doctor_payload["data"]["live_inference"] is False
    assert rc_unconf == 3 and unconf_payload["errors"][0]["code"] == "provider_not_configured"
    assert rc_unsup == 3 and unsup_payload["errors"][0]["code"] == "provider_unavailable"
    assert budget_payload["data"]["model_free"] is True
    assert budget_payload["data"]["controller_submissions"] == 0
    assert budget_payload["data"]["response_fit_guaranteed"] is False
    assert before_files == after_files
    assert not call_log.exists()

    # 4. Story-routing selection: simple vs complex, no_qualified_route, and restart recovery.
    routing_state = work_dir / "routing-state"
    routing_state.mkdir(mode=0o700, exist_ok=True)
    routes = json.loads((ASSETS_DIR / "routes-inventory.json").read_text(encoding="utf-8"))

    def _select_request(run_id: str, complexity: str, max_cost: int, routes_override: list | None = None) -> Path:
        payload = {
            "run_id": run_id,
            "workflow_id": "wf-prepare-examples",
            "story_id": f"story-{complexity}",
            "story_revision": 1,
            "task_id": f"task-{complexity}-1",
            "operation_key": f"op-select-{run_id}",
            "repository": str(repo_dir),
            "base_commit": base_commit,
            "criteria": ["add(2, 3) returns 5"],
            "permitted_write_scope": ["arithmetic.py"],
            "permitted_effects": ["local_file_edit"],
            "task_complexity": complexity,
            "required_capabilities": ["code_edit", "unit_test"],
            "data_restrictions": ["local_only", "no_external_egress"],
            "allow_live_routes": False,
            "budget": {"max_cost_units": max_cost, "max_attempts": 2},
            "escalation_policy": {
                "permitted": False,
                "allowed_route_ids": [],
                "max_escalations": 0,
                "require_fresh_authorization": True,
                "require_known_cessation": True,
            },
            "routes": routes if routes_override is None else routes_override,
        }
        path = work_dir / f"select-{run_id}.json"
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path

    simple_id = "11111111-1111-4111-8111-111111111111"
    complex_id = "22222222-2222-4222-8222-222222222222"
    overbudget_id = "33333333-3333-4333-8333-333333333333"

    simple_req = _select_request(simple_id, "simple", 1000)
    complex_req = _select_request(complex_id, "complex", 1000)
    overbudget_req = _select_request(overbudget_id, "simple", 50)

    rc_simple, out_simple, _ = _run(
        [cli, "--state-dir", str(routing_state), "story-routing", "select", "--request", str(simple_req), "--json"]
    )
    rc_complex, out_complex, _ = _run(
        [cli, "--state-dir", str(routing_state), "story-routing", "select", "--request", str(complex_req), "--json"]
    )
    rc_over, out_over, _ = _run(
        [cli, "--state-dir", str(routing_state), "story-routing", "select", "--request", str(overbudget_req), "--json"]
    )
    rc_over_read, out_over_read, _ = _run(
        [cli, "--state-dir", str(routing_state), "story-routing", "read", "--run-id", overbudget_id, "--json"]
    )

    simple_data = _parse_json(out_simple, "select simple")["data"]
    complex_data = _parse_json(out_complex, "select complex")["data"]
    over_payload = _parse_json(out_over, "select overbudget")
    over_read_data = _parse_json(out_over_read, "read overbudget")["data"]

    assert rc_simple == 0 and simple_data["selected_route"]["route_id"] == "fast-local"
    assert rc_complex == 0 and complex_data["selected_route"]["route_id"] == "deep-local"
    ranking_reasons = {
        reason
        for entry in simple_data["selection_ranking"]
        for reason in entry.get("disqualification_reasons", [])
    }
    assert {"route_unavailable", "unqualified", "live_provider_not_enabled"} <= ranking_reasons
    assert rc_over == 3 and over_payload["errors"][0]["code"] == "no_qualified_route"
    assert rc_over_read == 0 and over_read_data["state"] == "refused"
    assert over_read_data["refusal"]["dispatches_attempted"] == 0
    assert "exceeds_cost_budget" in over_read_data["refusal"]["reasons"]

    # Exact replay returns the identical selection digest without re-ranking.
    rc_replay, out_replay, _ = _run(
        [cli, "--state-dir", str(routing_state), "story-routing", "select", "--request", str(simple_req), "--json"]
    )
    replay_data = _parse_json(out_replay, "replay simple")["data"]
    assert rc_replay == 0 and replay_data["replayed"] is True
    assert replay_data["selection_sha256"] == simple_data["selection_sha256"]

    # Changed inventory for existing run_id refuses; read recovers original selection.
    modified_routes = [dict(item, measured_cost_units=999) for item in routes]
    conflict_req = _select_request(simple_id, "simple", 1000, routes_override=modified_routes)
    rc_conflict, out_conflict, _ = _run(
        [cli, "--state-dir", str(routing_state), "story-routing", "select", "--request", str(conflict_req), "--json"]
    )
    conflict_payload = _parse_json(out_conflict, "select conflict")
    assert rc_conflict == 3 and conflict_payload["errors"][0]["code"] == "story_routing_conflict"

    rc_recover, out_recover, _ = _run(
        [cli, "--state-dir", str(routing_state), "story-routing", "read", "--run-id", simple_id, "--json"]
    )
    recover_data = _parse_json(out_recover, "recover simple")["data"]
    assert rc_recover == 0
    assert recover_data["selection_sha256"] == simple_data["selection_sha256"]
    assert recover_data["routes_snapshot_sha256"] == simple_data["routes_snapshot_sha256"]
    assert recover_data["selected_route"]["route_id"] == "fast-local"

    return {
        "cli_version": out_ver.strip(),
        "absent_store_exit": rc_absent,
        "provider_calls": 0,
        "plan_digest": prep_payload["data"]["digest"],
        "simple_selected": simple_data["selected_route"]["route_id"],
        "complex_selected": complex_data["selected_route"]["route_id"],
        "overbudget_exit": rc_over,
        "overbudget_dispatches": over_read_data["refusal"]["dispatches_attempted"],
        "replay_same_digest": replay_data["replayed"] is True and replay_data["selection_sha256"] == simple_data["selection_sha256"],
        "unconfigured_exit": rc_unconf,
        "unsupported_exit": rc_unsup,
        "production_dispatch_qualified": doctor_payload["data"]["production_dispatch_qualified"],
        "conflict_exit": rc_conflict,
        "recovered_selection_sha256": recover_data["selection_sha256"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run code-sensei-prepare offline examples.")
    parser.add_argument("--work-dir", type=Path, default=None, help="Directory for temporary synthetic fixtures.")
    parser.add_argument("--cli", default="code-sensei", help="Path or command name for code-sensei.")
    args = parser.parse_args(argv)

    cleanup = args.work_dir is None
    work_dir = Path(tempfile.mkdtemp(prefix="cs-prepare-examples-")) if cleanup else args.work_dir
    try:
        summary = run_examples(work_dir, cli=args.cli)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    finally:
        if cleanup:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
