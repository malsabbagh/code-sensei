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

    # 2. Requirement handoff: admit -> freeze -> read, plus preselected hash, OOB, failed check, second freeze, and settle refusals.
    repo = work_dir / "repo"
    base = _init_repo(repo)
    commit_ok, tree_ok, diff_ok = _commit_file(repo, "src/store.py", "VALUE = 2\n", "in-scope change")

    state = work_dir / "state"
    state.mkdir(mode=0o700, exist_ok=True)

    run_id = str(uuid.uuid4())
    proposal_sha = _sha(b"proposal-seed-1")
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

    # Valid admit -> freeze -> read (distinct proposal vs diff identities, exact clean postimages)
    admit_p = work_dir / "admit.json"
    admit_p.write_text(json.dumps(admit_req), encoding="utf-8")
    rc_admit, _, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "admit", "--request", str(admit_p), "--json"])
    assert rc_admit == 0

    freeze_req = {
        "run_id": run_id,
        "operation_key": "op-handoff-1",
        "commit": commit_ok,
        "proposal_sha256": proposal_sha,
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
    assert read_data["base_commit"] == base
    assert read_data["commit"] == commit_ok
    assert read_data["tree"] == tree_ok
    assert read_data["diff_sha256"] == diff_ok
    assert read_data["proposal_sha256"] == proposal_sha
    assert read_data["proposal_sha256"] != read_data["diff_sha256"]
    assert read_data["max_submissions"] == 1
    assert read_data["submissions"] == 1
    assert read_data["changed_paths"] == ["src/store.py"]
    assert "src/store.py" in read_data["observed_postimages"]
    assert read_data["independently_accepted"] is False

    # Candidate receipt on clean HEAD without a reviewer -> blocked (no independent acceptance).
    cand_manifest = {
        "schema": "sensei.candidate/1.0",
        "repository": str(repo),
        "base_commit": base,
        "commit": commit_ok,
        "tree": tree_ok,
        "diff_sha256": diff_ok,
        "dirty": False,
        "untracked_sha256": _sha(b"[]"),
        "fixture_sha256": _sha(b"fixture-cand-1"),
        "environment_sha256": _sha(b"env-cand-1"),
    }
    cand_p = work_dir / "candidate.json"
    cand_p.write_text(json.dumps(cand_manifest), encoding="utf-8")
    rc_cand, out_cand, _ = _run([
        cli, "--state-dir", str(state), "candidate-receipt",
        "--repository", str(repo), "--candidate", str(cand_p), "--json",
    ])
    cand_data = _parse_json(out_cand, "candidate-receipt")["data"]
    assert rc_cand == 3
    assert cand_data["state"] == "blocked"
    assert "implementation_run_not_observed" in cand_data["reason_codes"]
    assert cand_data["independently_accepted"] is False

    # Settle refusals: feature review (settlement_target=None), unkeyed blob references, and stale head.
    base_settle = {
        "run_id": run_id,
        "operation_key": "op-handoff-1",
        "frozen_sha256": read_data["frozen_sha256"],
        "base_commit": base,
        "commit": commit_ok,
        "diff_sha256": diff_ok,
        "story_id": "S1",
        "review": {
            "review_receipt_sha256": "1" * 64,
            "result_sha256": "2" * 64,
            "outcome_sha256": "3" * 64,
            "settlement_target": None,
            "coverage_complete": True,
            "unresolved_blocking_findings": 0,
            "verdict": "approved",
            "covered_paths": ["src/store.py"],
            "covered_hunks": 1,
        },
    }
    settle_feat_p = work_dir / "settle-feature.json"
    settle_feat_p.write_text(json.dumps(base_settle), encoding="utf-8")
    rc_sf, out_sf, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "settle", "--request", str(settle_feat_p), "--json"])
    sf_payload = _parse_json(out_sf, "settle feature review")
    assert rc_sf == 3 and sf_payload["errors"][0]["code"] == "review_scope_mismatch"

    sub_settle = dict(base_settle, review=dict(base_settle["review"], settlement_target="journal:S1:review_candidate"))
    settle_sub_p = work_dir / "settle-substituted.json"
    settle_sub_p.write_text(json.dumps(sub_settle), encoding="utf-8")
    rc_ss, out_ss, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "settle", "--request", str(settle_sub_p), "--json"])
    ss_payload = _parse_json(out_ss, "settle substituted")
    assert rc_ss == 3 and ss_payload["errors"][0]["code"] == "review_import_unobserved"

    stale_settle = dict(sub_settle, commit="0" * 40)
    settle_stale_p = work_dir / "settle-stale.json"
    settle_stale_p.write_text(json.dumps(stale_settle), encoding="utf-8")
    rc_st, out_st, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "settle", "--request", str(settle_stale_p), "--json"])
    st_payload = _parse_json(out_st, "settle stale")
    assert rc_st == 3 and st_payload["errors"][0]["code"] == "requirement_handoff_conflict"

    # Failed developer check refusal consumes submission; second freeze refuses with submission_limit_exceeded.
    fail_run_id = str(uuid.uuid4())
    fail_admit_p = work_dir / "admit-fail.json"
    fail_admit_p.write_text(json.dumps(dict(admit_req, run_id=fail_run_id, operation_key="op-fail-1")), encoding="utf-8")
    rc_fa, _, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "admit", "--request", str(fail_admit_p), "--json"])
    assert rc_fa == 0
    fail_freeze_p = work_dir / "freeze-fail.json"
    fail_freeze_p.write_text(json.dumps({
        "run_id": fail_run_id,
        "operation_key": "op-fail-1",
        "commit": commit_ok,
        "proposal_sha256": _sha(b"proposal-fail"),
        "model_profile": _model_profile(),
        "developer_check_results": [{
            "check_id": "CHK-unit",
            "passed": False,
            "evidence_sha256": _sha(f"chk-fail:{fail_run_id}:{commit_ok}".encode("utf-8")),
            "run_id": fail_run_id,
            "commit": commit_ok,
            "tree": tree_ok,
        }],
    }), encoding="utf-8")
    rc_ff, out_ff, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "freeze", "--request", str(fail_freeze_p), "--json"])
    ff_payload = _parse_json(out_ff, "freeze failed check")
    assert rc_ff == 3 and ff_payload["errors"][0]["code"] == "developer_check_failed"

    rc_fread, out_fread, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "read", "--run-id", fail_run_id, "--json"])
    fread_data = _parse_json(out_fread, "read after failed freeze")["data"]
    assert rc_fread == 0 and fread_data["submissions"] == 1

    second_freeze_p = work_dir / "freeze-second.json"
    second_freeze_p.write_text(json.dumps({
        "run_id": fail_run_id,
        "operation_key": "op-fail-1",
        "commit": commit_ok,
        "proposal_sha256": _sha(b"proposal-second"),
        "model_profile": _model_profile(),
        "developer_check_results": [{
            "check_id": "CHK-unit",
            "passed": True,
            "evidence_sha256": _sha(f"chk-ok2:{fail_run_id}:{commit_ok}".encode("utf-8")),
            "run_id": fail_run_id,
            "commit": commit_ok,
            "tree": tree_ok,
        }],
    }), encoding="utf-8")
    rc_sf2, out_sf2, _ = _run([cli, "--state-dir", str(state), "requirement-handoff", "freeze", "--request", str(second_freeze_p), "--json"])
    sf2_payload = _parse_json(out_sf2, "freeze second")
    assert rc_sf2 == 3 and sf2_payload["errors"][0]["code"] == "submission_limit_exceeded"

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
    obs_scope_p = work_dir / "obs-scope-mismatch.json"
    obs_scope_p.write_text(json.dumps({
        "observed_artifact_sha256": "a" * 64,
        "output_kind": "oci-image",
        "digest_algorithm": "sha256",
        "digest_scope": "tar_archive",
    }), encoding="utf-8")
    obs_kind_p = work_dir / "obs-kind-mismatch.json"
    obs_kind_p.write_text(json.dumps({
        "observed_artifact_sha256": "a" * 64,
        "output_kind": "wheel",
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

    rc_v_scope, out_v_scope, _ = _run([cli, "build-receipt", "--action", "verify", "--receipt", str(rcpt_p), "--observation", str(obs_scope_p), "--attestation", str(att_p), "--json"])
    v_scope = _parse_json(out_v_scope, "verify scope mismatch")["data"]
    assert rc_v_scope == 3 and v_scope["source_qualified"] is False and v_scope["lineage_status"] != "verified"

    rc_v_kind, out_v_kind, _ = _run([cli, "build-receipt", "--action", "verify", "--receipt", str(rcpt_p), "--observation", str(obs_kind_p), "--attestation", str(att_p), "--json"])
    v_kind = _parse_json(out_v_kind, "verify kind mismatch")["data"]
    assert rc_v_kind == 3 and v_kind["source_qualified"] is False and v_kind["lineage_status"] != "verified"

    expected_stale_p = work_dir / "expected-stale-commit.json"
    expected_stale_p.write_text(json.dumps({
        "commit": base,
        "base_commit": base,
    }), encoding="utf-8")
    rc_v_lin, out_v_lin, _ = _run([cli, "build-receipt", "--action", "verify", "--receipt", str(rcpt_p), "--observation", str(obs_ok_p), "--expected", str(expected_stale_p), "--attestation", str(att_p), "--json"])
    v_lin = _parse_json(out_v_lin, "verify lineage mismatch")["data"]
    assert rc_v_lin == 3 and v_lin["source_qualified"] is False and v_lin["lineage_status"] == "mismatch" and "expected_mismatch:commit" in v_lin["reasons"]

    return {
        "policy_preselected_hashes": pol["data"]["preselected_hashes"],
        "preselected_refusal_exit": rc_bad,
        "frozen_state": read_data["state"],
        "proposal_diff_distinct": read_data["proposal_sha256"] != read_data["diff_sha256"],
        "candidate_receipt_exit": rc_cand,
        "candidate_receipt_state": cand_data["state"],
        "candidate_receipt_independently_accepted": cand_data["independently_accepted"],
        "feature_review_refusal_code": sf_payload["errors"][0]["code"],
        "substituted_review_refusal_code": ss_payload["errors"][0]["code"],
        "stale_head_refusal_code": st_payload["errors"][0]["code"],
        "failed_check_refusal_exit": rc_ff,
        "failed_check_submissions_consumed": fread_data["submissions"],
        "second_freeze_refusal_code": sf2_payload["errors"][0]["code"],
        "oob_refusal_exit": rc_oob_f,
        "verify_ok_exit": rc_v_ok,
        "verify_unverified_exit": rc_v_unv,
        "verify_mismatch_exit": rc_v_mis,
        "verify_scope_mismatch_exit": rc_v_scope,
        "verify_scope_mismatch_status": v_scope["lineage_status"],
        "verify_kind_mismatch_exit": rc_v_kind,
        "verify_kind_mismatch_status": v_kind["lineage_status"],
        "verify_lineage_mismatch_exit": rc_v_lin,
        "verify_lineage_mismatch_status": v_lin["lineage_status"],
        "verify_lineage_mismatch_qualified": v_lin["source_qualified"],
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
