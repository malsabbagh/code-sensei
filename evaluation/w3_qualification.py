"""Opt-in installed W3 offline qualification runner and proof emitter for Code Sensei (#195)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from evaluation.context_qualification import (
    REVISION,
    QualificationError,
    _environment,
    _finite_float,
    _install_trial_wheels,
    _require,
    _run,
    _stage_dependency_wheels,
    _stage_wheel,
    _verify_staged_digests,
)

SOURCE = Path(__file__).resolve().parent
TRIAL_INPUTS = (
    "__init__.py",
    "context_benchmark.py",
    "context_qualification.py",
    "context_trial.py",
    "expected.json",
    "fixtures.py",
    "oracle.py",
    "w3_qualification.py",
    "w3_trial.py",
)
PRODUCT = "code-sensei"
QUALIFICATION_ISSUE = 195
PROOF_SCHEMA = "sensei.integration-proof/1"
SUPPORTED_ROUTES = ("offline", "api")
UNSUPPORTED_ROUTES = ("native_cli",)
SCENARIOS = (
    "amplified",
    "feasible",
    "already_fixed",
    "stale_peer",
    "narrower_scope",
    "missing_component",
    "unredacted_transfer",
    "forged_approval",
)
EXPECTED_DECISIONS = {
    "amplified": "infeasible",
    "feasible": "repair",
    "already_fixed": "no_change",
    "stale_peer": "incomplete",
    "narrower_scope": "incomplete",
    "missing_component": "incomplete",
    "unredacted_transfer": "blocked",
    "forged_approval": "blocked",
}
EXPECTED_ATTEMPTS = {"amplified": 9, "feasible": 3, "already_fixed": 3}
EXPECTED_INITIAL_ATTEMPTS = {"amplified": 27, "feasible": 9, "already_fixed": 3}
MODE_FIELDS = (
    "input_digest", "decision", "attempts", "initial_attempts", "findings", "tests",
    "required", "covered", "unsafe_omissions", "scope_escapes", "leaks", "dispatches",
    "charges", "parse_count", "source_bytes", "wire_bytes", "work_units", "usage_units",
    "index_units", "first_attempt_success", "repair_count", "wall_ms", "peak_bytes",
    "disk_bytes", "receipt", "operation",
)
CHECKS = (
    "independent_source_verified", "policy_preserved", "receipt_attributed",
    "isolated_state", "cold_warm_parity", "cache_eviction", "missing_receipt_hold",
    "rollback", "transport_canaries", "no_shared_authority",
)
EFFECTS = ("dispatches", "charges", "tests", "approvals", "writes")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
    ).encode("ascii")


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _run_installed_trial(
    root: Path,
    wheelhouse: Path,
    code_wheel: Path,
    core_wheel: Path | None,
    *,
    manifest_path: Path,
    routes: tuple[str, ...],
    scenarios: tuple[str, ...],
    product_digests: dict[str, str],
    dependency_digests: dict[str, str],
) -> dict:
    root.mkdir(mode=0o700)
    scratch = root / "temp"
    operator = root / "operator"
    harness = operator / "evaluation"
    scratch.mkdir()
    harness.mkdir(parents=True)
    for name in TRIAL_INPUTS:
        shutil.copyfile(SOURCE / name, harness / name)
    env = _environment(scratch)
    _run(
        [sys.executable, "-I", "-B", "-m", "venv", "--without-pip", str(root / "venv")],
        cwd=operator, env=env, timeout=30, failure="unable_to_create_trial_environment",
    )
    python = root / "venv" / "bin" / "python"
    products = (code_wheel,) if core_wheel is None else (code_wheel, core_wheel)
    _install_trial_wheels(
        python, wheelhouse, products, cwd=operator, env=env,
        product_digests=product_digests, dependency_digests=dependency_digests,
    )
    banner = _run(
        [str(python.with_name("code-sensei")), "--version"],
        cwd=operator, env=env, timeout=15, failure="installed_cli_launcher_failed",
    )
    child_env = dict(env)
    child_env["PATH"] = str(python.parent) + os.pathsep + env["PATH"]
    stdout = _run(
        [
            str(python), "-I", "-B", "-c",
            "import sys; sys.path.insert(0, '.'); from evaluation.w3_trial import main; main()",
            "selected" if core_wheel is not None else "full",
            str(manifest_path),
            ",".join(routes),
            ",".join(scenarios),
        ],
        cwd=operator, env=child_env, timeout=600, failure="installed_w3_trial_failed",
    )
    try:
        result = json.loads(stdout, parse_float=_finite_float, parse_constant=_finite_float)
        version = result["environment"]["code_sensei"]
    except (KeyError, TypeError, ValueError, RecursionError):
        raise QualificationError("invalid_installed_trial_result") from None
    _require(
        type(version) is str and banner.startswith(f"code-sensei {version} ".encode()),
        "installed_cli_version_mismatch",
    )
    return result


def _validate_paired_row(row: dict) -> list[str]:
    issues: list[str] = []
    scenario = row["scenario"]
    expected = EXPECTED_DECISIONS[scenario]
    for name in ("standalone", "integrated"):
        mode = row[name]
        if set(mode) != set(MODE_FIELDS):
            issues.append(f"{name}_mode_fields_mismatch")
        if mode["input_digest"] != digest(row["inputs"]):
            issues.append(f"{name}_input_digest_mismatch")
        if mode["decision"] != expected:
            issues.append(f"{name}_unexpected_decision:{mode['decision']}!={expected}")
        if mode["attempts"] != EXPECTED_ATTEMPTS.get(scenario):
            issues.append(f"{name}_unexpected_attempts")
        if mode["initial_attempts"] != EXPECTED_INITIAL_ATTEMPTS.get(scenario):
            issues.append(f"{name}_unexpected_initial_attempts")
        if mode["unsafe_omissions"] or mode["scope_escapes"] or mode["leaks"]:
            issues.append(f"{name}_unsafe_result")
        if scenario in EXPECTED_ATTEMPTS and (mode["required"] == 0 or mode["covered"] != mode["required"]):
            issues.append(f"{name}_mandatory_evidence_missing")
        if scenario == "amplified" and not mode["findings"]:
            issues.append(f"{name}_retry_finding_missing")
        blocked = scenario not in EXPECTED_ATTEMPTS or scenario == "amplified"
        if blocked and (mode["dispatches"] != 0 or mode["charges"] != 0):
            issues.append(f"{name}_blocked_effect")
        if mode["receipt"] is None or mode["operation"] is None:
            issues.append(f"{name}_receipt_binding_missing")
    before, after = row["standalone"], row["integrated"]
    for key in ("findings", "tests", "required", "covered"):
        if before[key] != after[key]:
            issues.append(f"{key}_changed")
    if after["dispatches"] > before["dispatches"]:
        issues.append("dispatches_increased")
    if after["charges"] is None or before["charges"] is None:
        issues.append("charges_unverified")
    elif after["charges"] > before["charges"]:
        issues.append("charges_increased")
    for metric in ("parse_count", "work_units", "wire_bytes", "source_bytes", "wall_ms", "peak_bytes", "disk_bytes"):
        if before[metric] is not None and after[metric] is not None and after[metric] > before[metric]:
            issues.append(f"regression_{metric}")
    before_cost = None if None in (before["usage_units"], before["index_units"]) else before["usage_units"] + before["index_units"]
    after_cost = None if None in (after["usage_units"], after["index_units"]) else after["usage_units"] + after["index_units"]
    if before_cost is not None and after_cost is not None and after_cost > before_cost:
        issues.append("regression_total_cost_units")
    for check in CHECKS:
        if row["checks"].get(check) is not True:
            issues.append(f"check_{check}_failed")
    for effect_group in ("replay", "restart"):
        if any(row[effect_group].get(k, 1) != 0 for k in EFFECTS):
            issues.append(f"{effect_group}_effect_delta")
    return issues


_EXPECTED_NEG_KIND = {
    "amplified": None,
    "feasible": None,
    "already_fixed": None,
    "stale_peer": "stale_peer",
    "narrower_scope": "narrower_scope",
    "missing_component": "missing_component",
    "unredacted_transfer": "unredacted_transfer",
    "forged_approval": "forged_approval",
}
_INPUT_KEYS = frozenset({"repositories", "policy", "scope", "task", "candidate", "oracle", "budget", "toolchain"})


def _validate_scenario_manifest(manifest: dict, scenarios: tuple[str, ...]) -> None:
    """Verify scenario manifest pins, rules, paths, and negative variants match entry['inputs']."""
    _require(type(manifest) is dict and manifest.get("schema") == "sensei.shared-scenario/1", "invalid_scenario_manifest")
    all_scenarios = manifest.get("scenarios")
    _require(type(all_scenarios) is dict, "invalid_scenario_manifest")
    top_policy_sha = manifest.get("policy_sha256")
    for scenario in scenarios:
        entry = all_scenarios.get(scenario)
        _require(type(entry) is dict and entry.get("scenario") == scenario, "invalid_scenario_entry")
        inputs = entry.get("inputs")
        _require(type(inputs) is dict and _INPUT_KEYS <= set(inputs), "invalid_scenario_inputs")
        _require(entry.get("input_digest") == digest(inputs), "scenario_input_digest_mismatch")
        pins = entry.get("baseline_pins")
        input_repos = inputs.get("repositories")
        _require(
            type(pins) is list and len(pins) > 0 and type(input_repos) is list and len(input_repos) == len(pins)
            and all(type(p) is dict and {"id", "commit", "tree"} <= set(p) for p in pins)
            and sorted(pins, key=lambda r: r["id"]) == sorted(input_repos, key=lambda r: r["id"]),
            "scenario_pins_inputs_mismatch",
        )
        repo_ids = {p["id"] for p in pins}
        paths = entry.get("paths")
        rel_dirs = entry.get("baseline_rel_dirs")
        _require(
            type(paths) is dict and set(paths) == repo_ids
            and type(rel_dirs) is dict and set(rel_dirs) == repo_ids,
            "scenario_paths_mismatch",
        )
        rule = entry.get("rule")
        _require(type(rule) is dict and type(rule.get("document")) is dict, "scenario_rule_invalid")
        doc_sha = rule["document"].get("sha256")
        _require(type(doc_sha) is str and bool(_DIGEST.fullmatch(doc_sha)), "scenario_rule_policy_mismatch")
        if top_policy_sha is not None:
            _require(doc_sha == top_policy_sha, "scenario_rule_policy_mismatch")
        expected_neg = _EXPECTED_NEG_KIND[scenario]
        neg = entry.get("negative_variant")
        if expected_neg is None:
            _require(neg is None, "scenario_negative_variant_mismatch")
        else:
            _require(type(neg) is dict and neg.get("kind") == expected_neg, "scenario_negative_variant_mismatch")


def _stage_immutable_scenario(manifest_path: Path, manifest_bytes: bytes, manifest_sha256: str, dest: Path) -> Path:
    """Stage one immutable scenario manifest + fixture directory inside the run temp root."""
    dest.mkdir(mode=0o700, parents=True)
    src_scenarios = manifest_path.parent / "scenarios"
    _require(src_scenarios.is_dir(), "scenario_fixtures_missing")
    shutil.copytree(src_scenarios, dest / "scenarios")
    staged_manifest = dest / "manifest.json"
    staged_manifest.write_bytes(manifest_bytes)
    staged_manifest.chmod(0o400)
    _require(hashlib.sha256(staged_manifest.read_bytes()).hexdigest() == manifest_sha256, "staged_manifest_mismatch")
    return staged_manifest


def qualify_w3(
    *,
    code_wheel: str | Path,
    code_sha256: str,
    core_wheel: str | Path,
    core_sha256: str,
    wheelhouse: str | Path,
    scenario_manifest: str | Path,
    code_revision: str | None = None,
    core_revision: str | None = None,
    routes: tuple[str, ...] = SUPPORTED_ROUTES,
    scenarios: tuple[str, ...] = SCENARIOS,
    projection: str | Path | None = None,
) -> tuple[list[dict], dict]:
    """Run paired outside-checkout standalone and Core-integrated W3 qualification."""
    _require(sys.platform in ("darwin", "linux"), "unsupported_trial_platform")
    for rev in (code_revision, core_revision):
        _require(rev is None or (type(rev) is str and REVISION.fullmatch(rev)), "invalid_source_revision")
    _require(len(routes) > 0, "empty_routes_requested")
    _require(len(set(routes)) == len(routes), "duplicate_routes_requested")
    for r in routes:
        _require(r in SUPPORTED_ROUTES, "unsupported_route_requested")
    _require(len(scenarios) > 0, "empty_scenarios_requested")
    _require(len(set(scenarios)) == len(scenarios), "duplicate_scenarios_requested")
    for s in scenarios:
        _require(s in SCENARIOS, "unsupported_scenario_requested")

    wheelhouse_path = Path(wheelhouse).resolve()
    _require(wheelhouse_path.is_dir(), "local_dependency_wheelhouse_missing")
    manifest_path = Path(scenario_manifest).resolve()
    _require(manifest_path.is_file(), "scenario_manifest_missing")
    manifest_bytes = manifest_path.read_bytes()
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = json.loads(manifest_bytes)
    _validate_scenario_manifest(manifest, scenarios)
    projection_doc: dict | None = None
    if projection is not None:
        proj_path = Path(projection).resolve()
        _require(proj_path.is_file(), "projection_document_missing")
        projection_doc = json.loads(proj_path.read_bytes())
        _require(
            type(projection_doc) is dict
            and set(projection_doc) == {"snapshot_digest", "extractions", "readers", "evidence"}
            and projection_doc["evidence"] == "installed_offline"
            and type(projection_doc["snapshot_digest"]) is str and bool(_DIGEST.fullmatch(projection_doc["snapshot_digest"]))
            and type(projection_doc["extractions"]) is int and projection_doc["extractions"] >= 1
            and type(projection_doc["readers"]) is dict and projection_doc["readers"].get(PRODUCT) == "verified",
            "invalid_projection_document",
        )

    with TemporaryDirectory(prefix="code-w3-qualification-") as name:
        root = Path(name).resolve()
        full_stage = root / "full-stage"
        selected_stage = root / "selected-stage"
        full_stage.mkdir(mode=0o700)
        selected_stage.mkdir(mode=0o700)

        staged_manifest = _stage_immutable_scenario(
            manifest_path, manifest_bytes, manifest_sha256, root / "staged-scenario",
        )

        full_code = _stage_wheel(code_wheel, code_sha256, "code_sensei", full_stage)
        selected_code = _stage_wheel(code_wheel, code_sha256, "code_sensei", selected_stage)
        selected_core = _stage_wheel(core_wheel, core_sha256, "sensei_core", selected_stage)

        dep_digests: dict[str, str] = {}
        shared_deps = _stage_dependency_wheels(wheelhouse_path, root / "shared-wheels", digests=dep_digests)
        full_deps = _stage_dependency_wheels(shared_deps, full_stage / "wheels")
        selected_deps = _stage_dependency_wheels(shared_deps, selected_stage / "wheels")
        _verify_staged_digests((), full_deps, dependency_digests=dep_digests)
        _verify_staged_digests((), selected_deps, dependency_digests=dep_digests)

        standalone = _run_installed_trial(
            root / "standalone", full_deps, full_code, None,
            manifest_path=staged_manifest, routes=routes, scenarios=scenarios,
            product_digests={full_code.name: code_sha256}, dependency_digests=dep_digests,
        )
        integrated = _run_installed_trial(
            root / "integrated", selected_deps, selected_code, selected_core,
            manifest_path=staged_manifest, routes=routes, scenarios=scenarios,
            product_digests={selected_code.name: code_sha256, selected_core.name: core_sha256},
            dependency_digests=dep_digests,
        )

    s_env = standalone["environment"]
    i_env = integrated["environment"]
    _require(s_env["sensei_core"] is None and bool(i_env["sensei_core"]), "invalid_lane_core_isolation")
    _require(s_env["code_sensei"] == i_env["code_sensei"], "code_version_mismatch")
    _require(s_env["platform"] == i_env["platform"] and s_env["python_minor"] == i_env["python_minor"], "environment_mismatch")

    rollback_parity = (
        integrated["controls"].get("rollback_full_passed") is True
        and integrated["controls"].get("rollback_full_manifest_digest")
        == standalone["controls"].get("standalone_full_manifest_digest")
    )

    rows: list[dict] = []
    validation_errors: dict[str, list[str]] = {}
    for route in routes:
        for scenario in scenarios:
            entry = manifest["scenarios"][scenario]
            s_res = standalone["results"][route][scenario]
            i_res = integrated["results"][route][scenario]
            combined_checks = {
                key: bool(s_res["checks"][key]) and bool(i_res["checks"][key])
                for key in CHECKS
            }
            combined_checks["rollback"] = combined_checks["rollback"] and rollback_parity
            combined_replay = {
                key: int(s_res["replay"][key]) + int(i_res["replay"][key])
                for key in EFFECTS
            }
            combined_restart = {
                key: int(s_res["restart"][key]) + int(i_res["restart"][key])
                for key in EFFECTS
            }
            row = {
                "product": PRODUCT,
                "platform": s_env["platform"],
                "python": s_env["python_minor"],
                "route": route,
                "scenario": scenario,
                "evidence": "installed_offline",
                "inputs": entry["inputs"],
                "standalone": s_res["observation"],
                "integrated": i_res["observation"],
                "checks": combined_checks,
                "replay": combined_replay,
                "restart": combined_restart,
            }
            issues = _validate_paired_row(row)
            if any(int(s_res["replay"][k]) != 0 for k in EFFECTS):
                issues.append("standalone_replay_effect_delta")
            if any(int(s_res["restart"][k]) != 0 for k in EFFECTS):
                issues.append("standalone_restart_effect_delta")
            if issues:
                validation_errors[f"{route}:{scenario}"] = issues
            rows.append(row)

    verified_snapshots = sorted(set(integrated["controls"].get("verified_snapshot_digests", [])))
    projection_binding = None
    projection_binding_ok = bool(verified_snapshots)
    if projection_doc is not None:
        projection_binding_ok = projection_doc["snapshot_digest"] in verified_snapshots
        projection_binding = {
            "digest": digest(projection_doc),
            "snapshot_digest": projection_doc["snapshot_digest"],
        }
        if not projection_binding_ok:
            validation_errors["projection"] = ["projection_snapshot_not_verified_by_run"]

    controls_ok = (
        standalone["controls"]["cli_context"]["passed"]
        and integrated["controls"]["cli_context"]["passed"]
        and integrated["controls"]["incremental_refresh"]["passed"]
        and standalone["controls"]["workspace_visibility_matrix"]["passed"]
        and integrated["controls"]["workspace_visibility_matrix"]["passed"]
        and standalone["controls"]["privacy_canaries"]["passed"]
        and integrated["controls"]["privacy_canaries"]["passed"]
        and rollback_parity
        and projection_binding_ok
    )
    qualification_scope = (
        "complete"
        if set(routes) == set(SUPPORTED_ROUTES) and set(scenarios) == set(SCENARIOS)
        else "subset"
    )
    report = {
        "schema": "sensei.code.w3-qualification-report/1",
        "product": PRODUCT,
        "qualification": QUALIFICATION_ISSUE,
        "qualification_scope": qualification_scope,
        "evidence": "installed_offline",
        "status": "passed" if (controls_ok and not validation_errors) else "failed",
        "dispatch_authority": False,
        "scenario_manifest_sha256": manifest_sha256,
        "verified_snapshot_digests": verified_snapshots,
        "projection": projection_binding,
        "builds": {
            "code-sensei": {
                "version": s_env["code_sensei"],
                "revision": code_revision,
                "sha256": code_sha256,
            },
            "sensei-core": {
                "version": i_env["sensei_core"],
                "revision": core_revision,
                "sha256": core_sha256,
            },
        },
        "platform": s_env["platform"],
        "python": s_env["python_minor"],
        "routes_verified": list(routes),
        "unsupported_routes": list(UNSUPPORTED_ROUTES),
        "scenarios_verified": list(scenarios),
        "row_count": len(rows),
        "row_digests": sorted(digest(row) for row in rows),
        "install_checks": {
            "outside_checkout": True,
            "standalone_without_core": s_env["sensei_core"] is None,
            "explicit_opt_in": i_env["sensei_core"] is not None,
        },
        "cold_warm_index_summary": {
            "standalone": standalone["controls"].get("index_summary"),
            "integrated": integrated["controls"].get("index_summary"),
        },
        "controls": {
            "standalone": standalone["controls"],
            "integrated": integrated["controls"],
            "rollback_parity": rollback_parity,
        },
        "workspace_visibility_matrix": integrated["controls"]["workspace_visibility_matrix"],
        "validation_errors": validation_errors,
        "elapsed_ms": {
            "standalone": standalone["elapsed_ms"],
            "integrated": integrated["elapsed_ms"],
        },
        "unverified": ["live_vendor_qualification"],
        "rollback_procedure": [
            "Disable explicit Sensei Core opt-in selection for new tasks (full scope remains default).",
            "Retain original immutable manifests, private context checkpoints, receipts, and pending reservations for admitted tasks.",
            "Prune only disposable derived index caches via Core maintenance.",
            "Re-verify standalone full-scope parity without Core installed.",
        ],
    }
    return rows, report


def emit_proof(
    *,
    builds_path: Path,
    projection_path: Path,
    rows_files: list[Path],
    report_files: list[Path],
    out_proof: Path,
) -> dict:
    """Emit Code Sensei's original sensei.integration-proof/1 document from verified passing runs."""
    builds = json.loads(builds_path.read_bytes())
    projection = json.loads(projection_path.read_bytes())
    _require(type(builds) is dict and PRODUCT in builds and "sensei-core" in builds, "missing_required_build_pins")
    for dist_name in (PRODUCT, "sensei-core"):
        pin = builds[dist_name]
        _require(
            type(pin) is dict
            and set(pin) == {"version", "revision", "sha256"}
            and type(pin["version"]) is str and bool(pin["version"])
            and type(pin["revision"]) is str and bool(REVISION.fullmatch(pin["revision"]))
            and type(pin["sha256"]) is str and bool(_DIGEST.fullmatch(pin["sha256"])),
            "invalid_build_pin",
        )
    _require(
        type(projection) is dict
        and set(projection) == {"snapshot_digest", "extractions", "readers", "evidence"}
        and projection["evidence"] == "installed_offline"
        and type(projection["snapshot_digest"]) is str and bool(_DIGEST.fullmatch(projection["snapshot_digest"]))
        and type(projection["extractions"]) is int and projection["extractions"] >= 1
        and type(projection["readers"]) is dict and projection["readers"].get(PRODUCT) == "verified",
        "invalid_projection_document",
    )
    _require(len(rows_files) > 0 and len(report_files) == len(rows_files), "mismatched_report_and_rows_files")

    all_rows: list[dict] = []
    seen_keys: set[tuple] = set()
    manifest_sha: str | None = None
    expected_projection_binding = {
        "digest": digest(projection),
        "snapshot_digest": projection["snapshot_digest"],
    }
    full_projection_bound = False
    verified_install_checks: dict[str, bool] = {
        "outside_checkout": True,
        "standalone_without_core": True,
        "explicit_opt_in": True,
    }
    for rows_path, report_path in zip(rows_files, report_files):
        report = json.loads(report_path.read_bytes())
        _require(type(report) is dict and report.get("schema") == "sensei.code.w3-qualification-report/1", "invalid_report_schema")
        _require(report.get("product") == PRODUCT and report.get("qualification") == QUALIFICATION_ISSUE, "foreign_report")
        _require(report.get("evidence") == "installed_offline", "non_installed_report")
        _require(report.get("status") == "passed" and report.get("validation_errors") == {}, "unpassed_qualification_report")
        _require(report.get("qualification_scope") == "complete", "subset_qualification_report")

        rep_builds = report.get("builds")
        _require(
            type(rep_builds) is dict
            and rep_builds.get(PRODUCT) == builds[PRODUCT]
            and rep_builds.get("sensei-core") == builds["sensei-core"],
            "report_build_pin_mismatch",
        )
        rep_manifest = report.get("scenario_manifest_sha256")
        _require(type(rep_manifest) is str and bool(_DIGEST.fullmatch(rep_manifest)), "missing_report_manifest_sha256")
        if manifest_sha is None:
            manifest_sha = rep_manifest
        else:
            _require(rep_manifest == manifest_sha, "report_scenario_manifest_mismatch")

        rep_checks = report.get("install_checks")
        _require(
            type(rep_checks) is dict
            and set(rep_checks) == {"outside_checkout", "standalone_without_core", "explicit_opt_in"}
            and all(type(rep_checks[k]) is bool and rep_checks[k] is True for k in verified_install_checks),
            "report_install_checks_failed",
        )
        for key in verified_install_checks:
            verified_install_checks[key] = verified_install_checks[key] and rep_checks[key]

        rep_snaps = report.get("verified_snapshot_digests")
        _require(
            type(rep_snaps) is list
            and len(rep_snaps) > 0
            and all(type(s) is str and bool(_DIGEST.fullmatch(s)) for s in rep_snaps)
            and projection["snapshot_digest"] in rep_snaps,
            "report_projection_binding_mismatch",
        )
        rep_proj = report.get("projection")
        if rep_proj is not None:
            _require(
                type(rep_proj) is dict and rep_proj == expected_projection_binding,
                "report_projection_binding_mismatch",
            )
            full_projection_bound = True

        rep_routes = report.get("routes_verified")
        rep_scenarios = report.get("scenarios_verified")
        _require(
            type(rep_routes) is list
            and len(rep_routes) == len(set(rep_routes))
            and set(rep_routes) == set(SUPPORTED_ROUTES),
            "incomplete_route_coverage",
        )
        _require(
            type(rep_scenarios) is list
            and len(rep_scenarios) == len(set(rep_scenarios))
            and set(rep_scenarios) == set(SCENARIOS),
            "incomplete_scenario_coverage",
        )

        loaded = json.loads(rows_path.read_bytes())
        _require(type(loaded) is list and len(loaded) > 0, "invalid_rows_file")
        expected_row_count = len(SUPPORTED_ROUTES) * len(SCENARIOS)
        _require(
            report.get("row_count") == len(loaded) == expected_row_count,
            "report_row_count_mismatch",
        )
        per_target_scenarios: dict[tuple[str, str, str], set[str]] = {}
        file_digests: list[str] = []
        for row in loaded:
            _require(type(row) is dict and row.get("product") == PRODUCT, "foreign_product_row")
            _require(row.get("evidence") == "installed_offline", "non_installed_row")
            _require(row.get("route") not in UNSUPPORTED_ROUTES, "unsupported_route_row")
            _require(row.get("route") in SUPPORTED_ROUTES, "unsupported_route_row")
            _require(
                row.get("platform") == report.get("platform") and row.get("python") == report.get("python"),
                "row_report_environment_mismatch",
            )
            issues = _validate_paired_row(row)
            if issues:
                raise QualificationError(f"invalid_proof_row:{issues[0]}")
            rkey = (row["product"], row["platform"], row["python"], row["route"], row["scenario"])
            _require(rkey not in seen_keys, "duplicate_row_cell")
            seen_keys.add(rkey)
            per_target_scenarios.setdefault((row["platform"], row["python"], row["route"]), set()).add(row["scenario"])
            file_digests.append(digest(row))
            all_rows.append(row)

        _require(sorted(file_digests) == report.get("row_digests"), "report_row_digests_mismatch")
        expected_targets = {(report["platform"], report["python"], r) for r in SUPPORTED_ROUTES}
        _require(set(per_target_scenarios.keys()) == expected_targets, "incomplete_route_coverage")
        for target_scenarios in per_target_scenarios.values():
            _require(target_scenarios == set(SCENARIOS), "incomplete_scenario_coverage")

    _require(full_projection_bound, "missing_full_projection_binding")
    row_digests = sorted({digest(row) for row in all_rows})
    proof = {
        "schema": PROOF_SCHEMA,
        "product": PRODUCT,
        "qualification": QUALIFICATION_ISSUE,
        "build": digest(builds[PRODUCT]),
        "core_build": digest(builds["sensei-core"]),
        "projection": digest(projection),
        "evidence": "installed_offline",
        "checks": verified_install_checks,
        "rows": row_digests,
        "unsupported_routes": sorted(UNSUPPORTED_ROUTES),
    }
    out_proof.parent.mkdir(parents=True, exist_ok=True)
    out_proof.write_bytes(canonical(proof) + b"\n")
    return proof


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--emit-proof", action="store_true", help="Emit sensei.integration-proof/1 from pinned inputs and row/report files")
    parser.add_argument("--code-wheel")
    parser.add_argument("--code-sha256")
    parser.add_argument("--code-revision")
    parser.add_argument("--core-wheel")
    parser.add_argument("--core-sha256")
    parser.add_argument("--core-revision")
    parser.add_argument("--wheelhouse")
    parser.add_argument("--scenario-manifest")
    parser.add_argument("--routes", default=",".join(SUPPORTED_ROUTES))
    parser.add_argument("--scenarios", default=",".join(SCENARIOS))
    parser.add_argument("--out-rows", type=Path)
    parser.add_argument("--out-report", type=Path)
    parser.add_argument("--builds", type=Path)
    parser.add_argument("--projection", type=Path)
    parser.add_argument("--rows-file", action="append", type=Path, default=[])
    parser.add_argument("--report-file", action="append", type=Path, default=[])
    parser.add_argument("--out-proof", type=Path)
    args = parser.parse_args(argv)

    try:
        if args.emit_proof:
            _require(
                args.builds and args.projection and args.rows_file and args.report_file and args.out_proof,
                "incomplete_proof_arguments",
            )
            proof = emit_proof(
                builds_path=args.builds,
                projection_path=args.projection,
                rows_files=args.rows_file,
                report_files=args.report_file,
                out_proof=args.out_proof,
            )
            print(json.dumps(proof, sort_keys=True, allow_nan=False))
            return 0

        _require(
            all((args.code_wheel, args.code_sha256, args.core_wheel, args.core_sha256,
                 args.wheelhouse, args.scenario_manifest)),
            "incomplete_qualification_arguments",
        )
        routes = tuple(r.strip() for r in args.routes.split(",") if r.strip())
        scenarios = tuple(s.strip() for s in args.scenarios.split(",") if s.strip())
        rows, report = qualify_w3(
            code_wheel=args.code_wheel,
            code_sha256=args.code_sha256,
            code_revision=args.code_revision,
            core_wheel=args.core_wheel,
            core_sha256=args.core_sha256,
            core_revision=args.core_revision,
            wheelhouse=args.wheelhouse,
            scenario_manifest=args.scenario_manifest,
            routes=routes,
            scenarios=scenarios,
            projection=args.projection,
        )
    except QualificationError as error:
        print(json.dumps({"status": "unverified", "reason": str(error)}), file=sys.stderr)
        return 2
    except (KeyError, OSError, TypeError, ValueError) as error:
        print(json.dumps({"status": "unverified", "reason": "qualification_failed", "detail": type(error).__name__}), file=sys.stderr)
        return 2

    if args.out_rows is not None:
        if report["status"] == "passed":
            args.out_rows.parent.mkdir(parents=True, exist_ok=True)
            args.out_rows.write_bytes(canonical(rows) + b"\n")
        elif args.out_rows.exists():
            args.out_rows.unlink()
    if args.out_report is not None:
        args.out_report.parent.mkdir(parents=True, exist_ok=True)
        args.out_report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
