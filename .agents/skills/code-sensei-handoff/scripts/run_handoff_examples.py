"""Self-contained offline examples for the code-sensei-handoff skill.

Uses only Python stdlib, git, and the installed `code-sensei` CLI
(no `review` extra required). Never fabricates review acceptance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run(cmd: list[str], *, cwd: Path | None = None) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=False)
    return proc.returncode, proc.stdout, proc.stderr


def _parse_json(stdout: str, label: str) -> dict:
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label} did not emit valid JSON: {stdout!r}") from exc


def _init_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for args in (
        ["git", "init", "-b", "main"],
        ["git", "config", "user.email", "handoff-example@example.invalid"],
        ["git", "config", "user.name", "Handoff Example"],
    ):
        rc, _, err = _run(args, cwd=repo_dir)
        if rc != 0:
            raise RuntimeError(f"git init failed: {err}")
    (repo_dir / "src").mkdir(exist_ok=True)
    (repo_dir / "src" / "store.py").write_text("VALUE = 1\n", encoding="utf-8")
    _run(["git", "add", "."], cwd=repo_dir)
    _run(["git", "commit", "-m", "base"], cwd=repo_dir)
    _, out, _ = _run(["git", "rev-parse", "HEAD"], cwd=repo_dir)
    return out.strip()


def _commit_file(repo_dir: Path, rel_path: str, content: str, msg: str) -> tuple[str, str, str]:
    target = repo_dir / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _run(["git", "add", rel_path], cwd=repo_dir)
    _run(["git", "commit", "-m", msg], cwd=repo_dir)
    _, commit, _ = _run(["git", "rev-parse", "HEAD"], cwd=repo_dir)
    commit = commit.strip()
    _, tree, _ = _run(["git", "rev-parse", f"{commit}^{{tree}}"], cwd=repo_dir)
    tree = tree.strip()
    diff = subprocess.run(
        ["git", "-C", str(repo_dir), "diff", "--no-ext-diff", "--no-textconv", "--binary", "HEAD~1", commit, "--"],
        capture_output=True,
        check=True,
    ).stdout
    return commit, tree, _sha(diff)


def _model_profile() -> dict:
    return {"provider": "local-fixture", "model": "fixture-v1", "tool_profile": "editor/1", "route_mode": "deterministic_local"}


def run_examples(work_dir: Path, cli: str = "code-sensei") -> dict:
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    # 1. Policy check without opening any store.
    rc_pol, out_pol, _ = _run([cli, "requirement-handoff-policy", "--json"])
    pol = _parse_json(out_pol, "requirement-handoff-policy")
    assert rc_pol == 0 and pol["data"]["preselected_hashes"] is False

    # 2. Requirement handoff: admit -> freeze -> read, plus preselected hash and out-of-scope refusals.
    repo = work_dir / "repo"
    base = _init_repo(repo)
    commit_ok, tree_ok, diff_ok = _commit_file(repo, "src/store.py", "VALUE = 2\n", "in-scope change")

    state = work_dir / "state"
    state.mkdir(mode=0o700, exist_ok=True)

    run_id = str(uuid.uuid4())
    admit_req = {
        "run_id": run_id,
        "operation_key": "op-handoff-1",
        "workflow_id": "wf-handoff-examples",
        "story_id": "S1",
        "story_revision": 1,
        "task_id": "task-S1",
        "handoff_id": "H-S1",
        "repository": str(repo),
        "base_commit": base,
        "allowed_paths": ["src/store.py"],
        "criteria": ["VALUE is 2"],
        "permitted_effects": ["write_allowed_paths", "local_test"],
        "developer_checks": ["CHK-unit"],
        "policy_sha256": "a" * 64,
        "authority_refs": ["auth:behavior:1"],
        "model_profile": _model_profile(),
        "limits": {"max_submissions": 1},
        "evidence_mode": "fixture",
    }

    # Preselected hash refusal
    bad_admit = dict(admit_req, run_id=str(uuid.uuid4()), operation_key="op-bad-1", expected_hashes={"src/store.py": "0" * 64})
    bad_admit_p = work_dir / "admit-bad.json"
    bad_admit_p.write_text(json.dumps(bad_admit), encoding="utf-8")
    rc_bad, out_bad, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "admit", "--request", str(bad_admit_p), "--json"])
    bad_payload = _parse_json(out_bad, "admit bad")
    assert rc_bad in (2, 3) and bad_payload["errors"][0]["code"] == "preselected_hashes_forbidden"

    # Valid admit -> freeze -> read
    admit_p = work_dir / "admit.json"
    admit_p.write_text(json.dumps(admit_req), encoding="utf-8")
    rc_admit, _, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "admit", "--request", str(admit_p), "--json"])
    assert rc_admit == 0

    freeze_req = {
        "run_id": run_id,
        "operation_key": "op-handoff-1",
        "commit": commit_ok,
        "proposal_sha256": _sha(b"proposal-seed-1"),
        "model_profile": _model_profile(),
        "developer_check_results": [{
            "check_id": "CHK-unit",
            "passed": True,
            "evidence_sha256": _sha(f"chk:{run_id}:{commit_ok}".encode("utf-8")),
            "run_id": run_id,
            "commit": commit_ok,
            "tree": tree_ok,
        }],
    }
    freeze_p = work_dir / "freeze.json"
    freeze_p.write_text(json.dumps(freeze_req), encoding="utf-8")
    rc_freeze, _, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "freeze", "--request", str(freeze_p), "--json"])
    assert rc_freeze == 0

    rc_read, out_read, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "read", "--run-id", run_id, "--json"])
    read_data = _parse_json(out_read, "read")["data"]
    assert rc_read == 0 and read_data["state"] == "candidate_observed"

    # Out-of-scope edit refusal
    commit_oob, tree_oob, _ = _commit_file(repo, "outside.py", "OOB = True\n", "out of scope")
    oob_run_id = str(uuid.uuid4())
    oob_admit_p = work_dir / "admit-oob.json"
    oob_admit_p.write_text(json.dumps(dict(admit_req, run_id=oob_run_id, operation_key="op-oob-1")), encoding="utf-8")
    rc_oob_a, _, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "admit", "--request", str(oob_admit_p), "--json"])
    assert rc_oob_a == 0
    oob_freeze_p = work_dir / "freeze-oob.json"
    oob_freeze_p.write_text(json.dumps({
        "run_id": oob_run_id,
        "operation_key": "op-oob-1",
        "commit": commit_oob,
        "proposal_sha256": _sha(b"proposal-oob"),
        "model_profile": _model_profile(),
        "developer_check_results": [{
            "check_id": "CHK-unit",
            "passed": True,
            "evidence_sha256": _sha(f"chk:{oob_run_id}:{commit_oob}".encode("utf-8")),
            "run_id": oob_run_id,
            "commit": commit_oob,
            "tree": tree_oob,
        }],
    }), encoding="utf-8")
    rc_oob_f, out_oob_f, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "freeze", "--request", str(oob_freeze_p), "--json"])
    oob_payload = _parse_json(out_oob_f, "freeze oob")
    assert rc_oob_f == 3 and oob_payload["errors"][0]["code"] == "unauthorized_edit"

    # 3. Build-receipt record, read, verify (verified exit 0, unverified exit 3, mismatch exit 3).
    build_req = {
        "operation_id": "op-build-1",
        "plan_sha256": "d" * 64,
        "revision": "rev-1",
        "scope": "integrated_feature",
        "stage": "pre_merge",
        "repository": str(repo),
        "base_commit": base,
        "commit": commit_ok,
        "recipe_sha256": "b" * 64,
        "materials_sha256": "c" * 64,
        "builder_id": "docker-buildx-29.4",
        "builder_profile": "oci-local/1",
        "platform": "linux/amd64",
        "output_kind": "oci-image",
        "digest_algorithm": "sha256",
        "digest_scope": "platform_manifest",
        "output_sha256": "a" * 64,
        "attestation": {
            "producer": "code-sensei-builder/1",
            "operation_id": "op-build-1",
            "stage": "pre_merge",
            "scope": "integrated_feature",
            "base_commit": base,
            "commit": commit_ok,
            "tree": tree_ok,
            "diff_sha256": diff_ok,
            "recipe_sha256": "b" * 64,
            "materials_sha256": "c" * 64,
            "builder_id": "docker-buildx-29.4",
            "builder_profile": "oci-local/1",
            "platform": "linux/amd64",
            "output_kind": "oci-image",
            "digest_algorithm": "sha256",
            "digest_scope": "platform_manifest",
            "output_sha256": "a" * 64,
        },
    }
    build_req_p = work_dir / "build-req.json"
    build_req_p.write_text(json.dumps(build_req), encoding="utf-8")
    rc_rec, out_rec, _ = _run([cli, "--state-dir", str(state), "build-receipt", "--action", "record", "--request", str(build_req_p), "--json"])
    rec_data = _parse_json(out_rec, "build record")["data"]
    assert rc_rec == 0

    rc_bread, out_bread, _ = _run([cli, "--state-dir", str(state), "build-receipt", "--action", "read", "--operation-id", "op-build-1", "--json"])
    assert rc_bread == 0
    assert _parse_json(out_bread, "build read")["data"]["receipt"]["receipt_id"] == rec_data["receipt"]["receipt_id"]

    rcpt_p = work_dir / "receipt.json"
    att_p = work_dir / "attestation.json"
    obs_ok_p = work_dir / "obs-ok.json"
    obs_bad_p = work_dir / "obs-bad.json"
    rcpt_p.write_text(json.dumps(rec_data["receipt"]), encoding="utf-8")
    att_p.write_text(json.dumps(rec_data["attestation"]), encoding="utf-8")
    obs_ok_p.write_text(json.dumps({
        "observed_artifact_sha256": "a" * 64,
        "output_kind": "oci-image",
        "digest_algorithm": "sha256",
        "digest_scope": "platform_manifest",
    }), encoding="utf-8")
    obs_bad_p.write_text(json.dumps({
        "observed_artifact_sha256": "f" * 64,
        "output_kind": "oci-image",
        "digest_algorithm": "sha256",
        "digest_scope": "platform_manifest",
    }), encoding="utf-8")

    rc_v_ok, out_v_ok, _ = _run([cli, "build-receipt", "--action", "verify", "--receipt", str(rcpt_p), "--observation", str(obs_ok_p), "--attestation", str(att_p), "--json"])
    v_ok = _parse_json(out_v_ok, "verify ok")["data"]
    assert rc_v_ok == 0 and v_ok["source_qualified"] is True and v_ok["lineage_status"] == "verified"

    rc_v_unv, out_v_unv, _ = _run([cli, "build-receipt", "--action", "verify", "--receipt", str(rcpt_p), "--observation", str(obs_ok_p), "--json"])
    v_unv = _parse_json(out_v_unv, "verify unverified")["data"]
    assert rc_v_unv == 3 and v_unv["lineage_status"] == "unverified"

    rc_v_mis, out_v_mis, _ = _run([cli, "build-receipt", "--action", "verify", "--receipt", str(rcpt_p), "--observation", str(obs_bad_p), "--attestation", str(att_p), "--json"])
    v_mis = _parse_json(out_v_mis, "verify mismatch")["data"]
    assert rc_v_mis == 3 and v_mis["lineage_status"] == "mismatch"

    return {
        "policy_preselected_hashes": pol["data"]["preselected_hashes"],
        "preselected_refusal_exit": rc_bad,
        "frozen_state": read_data["state"],
        "oob_refusal_exit": rc_oob_f,
        "verify_ok_exit": rc_v_ok,
        "verify_unverified_exit": rc_v_unv,
        "verify_mismatch_exit": rc_v_mis,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run code-sensei-handoff offline examples.")
    parser.add_argument("--work-dir", type=Path, default=None, help="Directory for temporary synthetic fixtures.")
    parser.add_argument("--cli", default="code-sensei", help="Path or command name for code-sensei.")
    args = parser.parse_args(argv)

    cleanup = args.work_dir is None
    work_dir = Path(tempfile.mkdtemp(prefix="cs-handoff-examples-")) if cleanup else args.work_dir
    try:
        summary = run_examples(work_dir, cli=args.cli)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    finally:
        if cleanup:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
