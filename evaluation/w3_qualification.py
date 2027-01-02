"""Opt-in installed W3 offline qualification runner and proof emitter for Code Sensei (#195)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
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
REQUIRED_PLATFORMS = ("linux", "macos")
SUPPORTED_ROUTES = ("offline", "api")
UNSUPPORTED_ROUTES = ("native_cli",)
SHARED_EXPORT_SCHEMA = "sensei.shared-projection-export/1"
SHARED_BASELINE_SCHEMA = "architecture-baseline/v1"
SHARED_EXPORT_FILES = (
    "baseline.json",
    "grant.json",
    "projection.json",
    "roots.json",
    "snapshot.json",
)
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
_SAFE_REPO_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_ALL_READERS = ("code-sensei", "manager-sensei", "qa-sensei", "review-sensei")
_VALID_READER_STATUSES = frozenset({"verified", "unverified", "incomplete", "denied"})


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
    ).encode("ascii")


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=f".{path.name}.tmp-", delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _atomic_write_pair(outputs: list[tuple[Path, bytes]]) -> None:
    """Stage all output files to sibling temp files, fsync, and promote atomically."""
    staged: list[tuple[Path, Path]] = []
    promoted: list[Path] = []
    try:
        for dest, data in outputs:
            dest.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                dir=dest.parent, prefix=f".{dest.name}.tmp-", delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                staged.append((tmp_path, dest))
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        for tmp_path, dest in staged:
            os.replace(tmp_path, dest)
            promoted.append(dest)
    except BaseException:
        for tmp_path, _ in staged:
            tmp_path.unlink(missing_ok=True)
        for dest in promoted:
            _unlink_stale_output(dest)
        raise


def _copy_regular_tree(src: Path, dst: Path) -> None:
    """Copy a directory tree strictly via lstat + O_NOFOLLOW, rejecting symlinks and special files."""
    src_stat = os.lstat(src)
    _require(not stat.S_ISLNK(src_stat.st_mode) and stat.S_ISDIR(src_stat.st_mode), "shared_export_symlink_refused")
    dst.mkdir(mode=0o700, parents=True, exist_ok=False)
    with os.scandir(src) as entries:
        for entry in entries:
            entry_path = Path(entry.path)
            st = os.lstat(entry_path)
            if stat.S_ISLNK(st.st_mode):
                raise QualificationError("shared_export_symlink_refused")
            if stat.S_ISDIR(st.st_mode):
                _copy_regular_tree(entry_path, dst / entry.name)
            elif stat.S_ISREG(st.st_mode):
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK | os.O_NOCTTY
                try:
                    fd = os.open(entry_path, flags)
                except OSError:
                    raise QualificationError("shared_export_unreadable") from None
                with os.fdopen(fd, "rb") as stream:
                    fst = os.fstat(stream.fileno())
                    _require(stat.S_ISREG(fst.st_mode), "shared_export_special_file_refused")
                    data = stream.read()
                target = dst / entry.name
                target.write_bytes(data)
                os.chmod(target, stat.S_IMODE(fst.st_mode) & 0o700)
            else:
                raise QualificationError("shared_export_special_file_refused")


def _unlink_stale_output(path: Path | None) -> None:
    if path is None:
        return
    try:
        if path.is_symlink() or path.is_file():
            path.unlink(missing_ok=True)
    except OSError:
        pass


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
    shared_export_dir: Path | None = None,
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
    cmd = [
        str(python), "-I", "-B", "-c",
        "import sys; sys.path.insert(0, '.'); from evaluation.w3_trial import main; main()",
        "selected" if core_wheel is not None else "full",
        str(manifest_path),
        ",".join(routes),
        ",".join(scenarios),
    ]
    if core_wheel is not None and shared_export_dir is not None:
        cmd.extend(["--shared-export-dir", str(shared_export_dir)])
    stdout = _run(cmd, cwd=operator, env=child_env, timeout=600, failure="installed_w3_trial_failed")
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
        if scenario == "feasible":
            if mode["repair_count"] != 1:
                issues.append(f"{name}_feasible_repair_count_mismatch")
            if not mode["tests"]:
                issues.append(f"{name}_feasible_tests_missing")
            if row.get("route") == "api" and (mode["dispatches"] <= 0 or mode["charges"] != mode["dispatches"]):
                issues.append(f"{name}_feasible_api_effects_mismatch")
        if scenario == "already_fixed":
            if mode["dispatches"] != 0 or mode["charges"] != 0 or mode["repair_count"] != 0 or mode["findings"]:
                issues.append(f"{name}_already_fixed_unexpected_effect")
        blocked = scenario not in EXPECTED_ATTEMPTS or scenario == "amplified"
        if blocked and (mode["dispatches"] != 0 or mode["charges"] != 0):
            issues.append(f"{name}_blocked_effect")
        if (
            type(mode["receipt"]) is not str or not _DIGEST.fullmatch(mode["receipt"])
            or type(mode["operation"]) is not str or not _DIGEST.fullmatch(mode["operation"])
        ):
            issues.append(f"{name}_receipt_binding_missing")
        for s8 in ("wall_ms", "peak_bytes", "disk_bytes"):
            if mode[s8] is not None and (type(mode[s8]) is not int or mode[s8] < 0):
                issues.append(f"{name}_invalid_{s8}")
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


def _resolve_contained_export(root: Path, rel_path: str, *, expect_dir: bool = False) -> Path:
    _require(type(rel_path) is str and bool(rel_path) and "\\" not in rel_path and "\x00" not in rel_path, "shared_export_unsafe_path")
    rel = Path(rel_path)
    _require(not rel.is_absolute() and all(part not in ("", ".", "..") for part in rel.parts), "shared_export_unsafe_path")
    _require(not (rel.parts and ":" in rel.parts[0]), "shared_export_unsafe_path")
    current = root
    for part in rel.parts:
        current = current / part
        _require(not current.is_symlink(), "shared_export_symlink_refused")
    try:
        resolved = current.resolve(strict=True)
    except OSError:
        raise QualificationError("shared_export_missing_entry") from None
    _require(resolved.is_relative_to(root), "shared_export_path_escape")
    if expect_dir:
        _require(resolved.is_dir(), "shared_export_not_directory")
    else:
        _require(resolved.is_file(), "shared_export_not_regular_file")
    return resolved


def _read_contained_export_file(root: Path, rel_path: str, *, limit: int = 2 * 1024 * 1024) -> bytes:
    path = _resolve_contained_export(root, rel_path, expect_dir=False)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK | os.O_NOCTTY
    try:
        fd = os.open(path, flags)
    except OSError:
        raise QualificationError("shared_export_unreadable") from None
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        _require(stat.S_ISREG(before.st_mode) and before.st_size <= limit, "shared_export_file_invalid")
        raw = stream.read(limit + 1)
        _require(len(raw) <= limit, "shared_export_file_invalid")
        after = os.fstat(stream.fileno())
        _require(
            (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "shared_export_file_changed",
        )
    return raw


def _validate_shared_export_dir(shared_export_dir: str | Path | None) -> dict:
    """Validate Core's exported shared projection bundle fail-closed before staging."""
    _require(shared_export_dir is not None, "shared_export_dir_missing")
    target = Path(shared_export_dir)
    _require(not target.is_symlink(), "shared_export_symlink_refused")
    try:
        root = target.resolve(strict=True)
    except OSError:
        raise QualificationError("shared_export_dir_missing") from None
    _require(root.is_dir(), "shared_export_not_directory")

    manifest_raw = _read_contained_export_file(root, "manifest.json")
    manifest = json.loads(manifest_raw.decode("utf-8"))
    expected_keys = {
        "schema", "snapshot_digest", "policy_digest", "raw_policy_digest",
        "scope_digest", "repositories", "files", "repos_relpath",
    }
    _require(
        type(manifest) is dict
        and manifest.keys() == expected_keys
        and manifest["schema"] == SHARED_EXPORT_SCHEMA
        and manifest["repos_relpath"] == "repos",
        "shared_export_invalid_manifest",
    )
    for field in ("snapshot_digest", "policy_digest", "raw_policy_digest", "scope_digest"):
        _require(type(manifest[field]) is str and bool(_DIGEST.fullmatch(manifest[field])), "shared_export_invalid_manifest")
    _require(manifest["policy_digest"] != manifest["raw_policy_digest"], "shared_export_mixed_policy_digest")
    files_map = manifest["files"]
    _require(
        type(files_map) is dict
        and set(files_map) == set(SHARED_EXPORT_FILES)
        and all(type(v) is str and bool(_DIGEST.fullmatch(v)) for v in files_map.values()),
        "shared_export_invalid_manifest",
    )

    raw_files: dict[str, bytes] = {}
    for rel in SHARED_EXPORT_FILES:
        raw = _read_contained_export_file(root, rel)
        _require(hashlib.sha256(raw).hexdigest() == files_map[rel], "shared_export_digest_mismatch")
        raw_files[rel] = raw

    baseline = json.loads(raw_files["baseline.json"].decode("utf-8"))
    _require(type(baseline) is dict and baseline.get("schema") == SHARED_BASELINE_SCHEMA, "shared_export_invalid_baseline")
    computed_policy = digest(baseline)
    _require(
        computed_policy == manifest["policy_digest"] and computed_policy != manifest["raw_policy_digest"],
        "shared_export_policy_digest_mismatch",
    )

    grant = json.loads(raw_files["grant.json"].decode("utf-8"))
    _require(
        type(grant) is dict
        and grant.keys() == {"producer", "extractor", "repositories", "paths", "scope_digest", "policy_digest", "snapshot_digest"}
        and grant["policy_digest"] == computed_policy
        and grant["snapshot_digest"] == manifest["snapshot_digest"]
        and grant["scope_digest"] == manifest["scope_digest"] == digest(grant["paths"])
        and grant["repositories"] == manifest["repositories"],
        "shared_export_invalid_grant",
    )

    projection = json.loads(raw_files["projection.json"].decode("utf-8"))
    _require(
        type(projection) is dict
        and projection.keys() == {"evidence", "extractions", "readers", "snapshot_digest"}
        and projection["evidence"] == "installed_offline"
        and projection["extractions"] == 1
        and projection["snapshot_digest"] == grant["snapshot_digest"]
        and type(projection["readers"]) is dict
        and projection["readers"].get(PRODUCT) == "verified"
        and all(type(v) is str and v in _VALID_READER_STATUSES for v in projection["readers"].values()),
        "shared_export_invalid_projection",
    )
    all_readers_verified = (
        set(projection["readers"]) == set(_ALL_READERS)
        and all(projection["readers"][p] == "verified" for p in _ALL_READERS)
    )

    repo_pins = grant["repositories"]
    _require(type(repo_pins) is list and len(repo_pins) > 0, "shared_export_invalid_grant")
    seen_repo_ids: set[str] = set()
    for pin in repo_pins:
        _require(type(pin) is dict and "id" in pin, "shared_export_invalid_grant")
        rid = pin["id"]
        _require(
            type(rid) is str
            and rid not in (".", "..")
            and bool(_SAFE_REPO_ID.fullmatch(rid))
            and rid not in seen_repo_ids,
            "shared_export_unsafe_repo_id",
        )
        seen_repo_ids.add(rid)

    roots_rel = json.loads(raw_files["roots.json"].decode("utf-8"))
    _require(type(roots_rel) is dict and set(roots_rel) == seen_repo_ids and "app" in seen_repo_ids, "shared_export_invalid_roots")
    repos_root = _resolve_contained_export(root, manifest["repos_relpath"], expect_dir=True)
    declared_repo_dirs: dict[str, tuple[str, Path]] = {}
    for pin in repo_pins:
        rid = pin["id"]
        rel = roots_rel[rid]
        repo_dir = _resolve_contained_export(root, rel, expect_dir=True)
        _require(repo_dir.is_relative_to(repos_root) and repo_dir != repos_root, "shared_export_unsafe_repo_root")
        for item in repo_dir.rglob("*"):
            st = os.lstat(item)
            _require(not stat.S_ISLNK(st.st_mode), "shared_export_symlink_refused")
            _require(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode), "shared_export_special_file_refused")
        declared_repo_dirs[rid] = (rel, repo_dir)

    return {
        "root": root,
        "manifest": manifest,
        "manifest_raw": manifest_raw,
        "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
        "raw_files": raw_files,
        "grant": grant,
        "projection": projection,
        "all_readers_verified": all_readers_verified,
        "roots_rel": roots_rel,
        "declared_repo_dirs": declared_repo_dirs,
    }


def _stage_immutable_shared_export(validated: dict, dest: Path) -> Path:
    """Stage ONLY declared repository roots via regular-file-only copy + immutable metadata."""
    dest.mkdir(mode=0o700, parents=True)
    repos_dir = dest / validated["manifest"]["repos_relpath"]
    repos_dir.mkdir(mode=0o700, parents=True)
    for _rid, (rel, src_repo) in sorted(validated["declared_repo_dirs"].items()):
        rel_path = Path(rel)
        _require(not rel_path.is_absolute() and all(p not in ("", ".", "..") for p in rel_path.parts), "shared_export_unsafe_path")
        target_repo = dest / rel_path
        _require(target_repo.resolve(strict=False).is_relative_to(repos_dir.resolve()), "shared_export_unsafe_repo_root")
        _copy_regular_tree(src_repo, target_repo)
    for rel, raw in validated["raw_files"].items():
        target = dest / rel
        target.write_bytes(raw)
        target.chmod(0o400)
    manifest_target = dest / "manifest.json"
    manifest_target.write_bytes(validated["manifest_raw"])
    manifest_target.chmod(0o400)
    _validate_shared_export_dir(dest)
    return dest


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
    shared_export_dir: str | Path | None = None,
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

    validated_export = _validate_shared_export_dir(shared_export_dir)
    exported_projection = validated_export["projection"]
    projection_doc: dict | None = exported_projection if validated_export["all_readers_verified"] else None
    if projection is not None:
        proj_path = Path(projection).resolve()
        _require(proj_path.is_file(), "projection_document_missing")
        explicit_projection = json.loads(proj_path.read_bytes())
        _require(
            type(explicit_projection) is dict
            and set(explicit_projection) == {"snapshot_digest", "extractions", "readers", "evidence"}
            and explicit_projection["evidence"] == "installed_offline"
            and type(explicit_projection["snapshot_digest"]) is str and bool(_DIGEST.fullmatch(explicit_projection["snapshot_digest"]))
            and type(explicit_projection["extractions"]) is int and explicit_projection["extractions"] >= 1
            and type(explicit_projection["readers"]) is dict
            and set(explicit_projection["readers"]) == set(_ALL_READERS)
            and all(explicit_projection["readers"][p] == "verified" for p in _ALL_READERS),
            "invalid_projection_document",
        )
        _require(explicit_projection == exported_projection, "shared_export_projection_mismatch")
        projection_doc = explicit_projection

    with TemporaryDirectory(prefix="code-w3-qualification-") as name:
        root = Path(name).resolve()
        full_stage = root / "full-stage"
        selected_stage = root / "selected-stage"
        full_stage.mkdir(mode=0o700)
        selected_stage.mkdir(mode=0o700)

        staged_manifest = _stage_immutable_scenario(
            manifest_path, manifest_bytes, manifest_sha256, root / "staged-scenario",
        )
        staged_export = _stage_immutable_shared_export(validated_export, root / "staged-shared-export")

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
            shared_export_dir=staged_export,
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
    export_snap_digest = exported_projection["snapshot_digest"]
    projection_binding_ok = export_snap_digest in verified_snapshots
    projection_binding = (
        {"digest": digest(projection_doc), "snapshot_digest": projection_doc["snapshot_digest"]}
        if projection_doc is not None
        else None
    )
    if not projection_binding_ok:
        validation_errors["projection"] = ["projection_snapshot_not_verified_by_run"]
    shared_export_ctrl = integrated["controls"].get("shared_projection_export") or {}
    if (
        shared_export_ctrl.get("verified") is not True
        or shared_export_ctrl.get("snapshot_digest") != export_snap_digest
        or shared_export_ctrl.get("manifest_sha256") != validated_export["manifest_sha256"]
    ):
        validation_errors["shared_export"] = ["shared_export_not_verified_by_run"]
        projection_binding_ok = False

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
        "shared_export_manifest_sha256": validated_export["manifest_sha256"],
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
        and type(projection["extractions"]) is int and projection["extractions"] == 1
        and type(projection["readers"]) is dict
        and set(projection["readers"]) == set(_ALL_READERS)
        and all(projection["readers"][p] == "verified" for p in _ALL_READERS),
        "invalid_projection_document",
    )
    _require(len(rows_files) > 0 and len(report_files) == len(rows_files), "mismatched_report_and_rows_files")

    all_rows: list[dict] = []
    seen_keys: set[tuple] = set()
    seen_platforms: set[str] = set()
    manifest_sha: str | None = None
    shared_export_sha: str | None = None
    expected_projection_binding = {
        "digest": digest(projection),
        "snapshot_digest": projection["snapshot_digest"],
    }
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

        rep_platform = report.get("platform")
        _require(type(rep_platform) is str and rep_platform in REQUIRED_PLATFORMS, "unsupported_report_platform")
        _require(rep_platform not in seen_platforms, "duplicate_platform_report")
        seen_platforms.add(rep_platform)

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

        # RS-10CC16: Require every contributing platform report to carry and match shared_export_manifest_sha256.
        rep_export_sha = report.get("shared_export_manifest_sha256")
        _require(type(rep_export_sha) is str and bool(_DIGEST.fullmatch(rep_export_sha)), "missing_report_shared_export_sha256")
        if shared_export_sha is None:
            shared_export_sha = rep_export_sha
        else:
            _require(rep_export_sha == shared_export_sha, "report_shared_export_mismatch")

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
        _require(
            type(rep_proj) is dict and rep_proj == expected_projection_binding,
            "report_projection_binding_mismatch",
        )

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
                row.get("platform") == rep_platform and row.get("python") == report.get("python"),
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
        expected_targets = {(rep_platform, report["python"], r) for r in SUPPORTED_ROUTES}
        _require(set(per_target_scenarios.keys()) == expected_targets, "incomplete_route_coverage")
        for target_scenarios in per_target_scenarios.values():
            _require(target_scenarios == set(SCENARIOS), "incomplete_scenario_coverage")

    # Final CE17 proof emission requires the complete Linux + macOS pair (32 rows across 4 targets).
    _require(seen_platforms == set(REQUIRED_PLATFORMS), "incomplete_platform_coverage")
    expected_total_rows = len(REQUIRED_PLATFORMS) * len(SUPPORTED_ROUTES) * len(SCENARIOS)
    _require(len(all_rows) == expected_total_rows, "incomplete_proof_row_count")
    row_digests = sorted({digest(row) for row in all_rows})
    _require(len(row_digests) == expected_total_rows, "duplicate_row_digest")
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
    _atomic_write_bytes(out_proof, canonical(proof) + b"\n")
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
    parser.add_argument("--shared-export-dir", type=Path)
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
                 args.wheelhouse, args.scenario_manifest, args.shared_export_dir)),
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
            shared_export_dir=args.shared_export_dir,
        )
    except QualificationError as error:
        if args.emit_proof:
            _unlink_stale_output(args.out_proof)
        else:
            _unlink_stale_output(args.out_rows)
            _unlink_stale_output(args.out_report)
        print(json.dumps({"status": "unverified", "reason": str(error)}), file=sys.stderr)
        return 2
    except (KeyError, OSError, TypeError, ValueError) as error:
        if args.emit_proof:
            _unlink_stale_output(args.out_proof)
        else:
            _unlink_stale_output(args.out_rows)
            _unlink_stale_output(args.out_report)
        print(json.dumps({"status": "unverified", "reason": "qualification_failed", "detail": type(error).__name__}), file=sys.stderr)
        return 2

    try:
        if report["status"] == "passed":
            outputs: list[tuple[Path, bytes]] = []
            if args.out_rows is not None:
                outputs.append((args.out_rows, canonical(rows) + b"\n"))
            if args.out_report is not None:
                outputs.append((args.out_report, (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")))
            if outputs:
                _atomic_write_pair(outputs)
        else:
            _unlink_stale_output(args.out_rows)
            if args.out_report is not None:
                _atomic_write_bytes(args.out_report, (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    except OSError as error:
        _unlink_stale_output(args.out_rows)
        _unlink_stale_output(args.out_report)
        print(json.dumps({"status": "unverified", "reason": "output_write_failed", "detail": type(error).__name__}), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
