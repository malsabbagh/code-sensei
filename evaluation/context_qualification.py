"""Run the installed offline context comparison on explicitly pinned local wheels."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tomllib
import uuid
import zlib
from email.parser import BytesParser
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import unquote, urlsplit
from zipfile import BadZipFile, ZipFile

from . import context_benchmark as benchmark
from .context_trial import (
    _CAPACITY_WITNESS_LIMIT,
    _OFFLINE_PLANNER_PREFIX,
    _native_capacity_exceeded,
    planner_identity,
)
from .fixtures import CASES, COMMON, DISTRACTOR, NOTES, PROTOCOL, revisions
from .oracle import ORACLES

SOURCE = Path(__file__).resolve().parent
INPUTS = (
    "__init__.py", "context_benchmark.py", "expected.json", "fixtures.py", "oracle.py",
    "context_qualification.py", "context_trial.py",
)
HEX = re.compile(r"[a-f0-9]{64}")
REVISION = re.compile(r"[a-f0-9]{40}")
WHEEL_LIMIT = 64 * 1024 * 1024
WHEEL_NAME = re.compile(r"[A-Za-z0-9_.+-]{1,156}\.whl")
METADATA_LIMIT = 4 * 1024 * 1024
_REQUIRED_CONTROLS = {
    "full": frozenset({"privacy_projection"}),
    "selected": frozenset({
        "privacy_projection", "tuning_native_selection", "independent_snapshot_reader",
        "scope_digest_mismatch", "narrower_scope", "changed_revision", "cache_prune", "rollback_full",
    }),
}
_NATIVE_HOLD_REASONS = {
    "stage_source_missing": "missing",
    "stage_input_capacity": "capacity",
}
_FROZEN_CASES = {case.id: case for case in CASES if case.split == "held-out"}
GAPS = (
    "code_context_cli_final_admission", "changed_revision_incremental_impact",
    "frozen_checkpoint_replay_restart", "required_receipt_corruption",
    "per_role_coder_and_self_review", "retry_feasibility_before_dispatch",
    "bounded_native_repair", "configured_disposable_workspace",
    "configured_transport_and_usage_settlement", "live_vendor_qualification",
    "independent_platform_qualification",
)


class QualificationError(ValueError):
    """Fixed redacted problem code."""


def _require(condition, code):
    if not condition:
        raise QualificationError(code)


def _read_wheel(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_size <= WHEEL_LIMIT, "invalid_wheel_file")
        raw = stream.read(WHEEL_LIMIT + 1)
    _require(len(raw) == info.st_size, "invalid_wheel_file")
    return raw


def _stage_wheel(path, expected, distribution, destination):
    _require(type(expected) is str and HEX.fullmatch(expected), "invalid_wheel_digest")
    _require(path != "", "invalid_wheel_name")
    path = Path(path).absolute()
    _require(path.name.startswith(distribution + "-") and WHEEL_NAME.fullmatch(path.name), "invalid_wheel_name")
    raw = _read_wheel(path)
    _require(hashlib.sha256(raw).hexdigest() == expected, "wheel_digest_mismatch")
    output = destination / path.name
    output.write_bytes(raw)
    os.chmod(output, 0o444)
    return output


def _validate_wheel_requirements(path):
    try:
        with ZipFile(path) as wheel:
            entries = [entry for entry in wheel.infolist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", entry.filename)]
            _require(len(entries) == 1 and entries[0].file_size <= METADATA_LIMIT, "invalid_wheel_metadata")
            with wheel.open(entries[0]) as stream:
                raw_metadata = stream.read(METADATA_LIMIT + 1)
            _require(len(raw_metadata) <= METADATA_LIMIT, "invalid_wheel_metadata")
            metadata = BytesParser().parsebytes(raw_metadata, headersonly=True)
    except QualificationError:
        raise
    except (BadZipFile, EOFError, NotImplementedError, OSError, RuntimeError, ValueError, zlib.error):
        raise QualificationError("invalid_wheel_metadata") from None
    _require(not metadata.defects and metadata.get("Name") and metadata.get("Version"), "invalid_wheel_metadata")
    # PEP 508 places the direct-reference delimiter before any marker.
    for requirement in metadata.get_all("Requires-Dist", []):
        _require("@" not in str(requirement).partition(";")[0], "direct_wheel_dependency")


def _stage_dependency_wheels(wheelhouse, destination, *, digests=None):
    destination.mkdir()
    for candidate in sorted(wheelhouse.glob("*.whl")):
        _require(WHEEL_NAME.fullmatch(candidate.name), "invalid_wheel_name")
        raw = _read_wheel(candidate)
        staged = destination / candidate.name
        staged.write_bytes(raw)
        _validate_wheel_requirements(staged)
        if digests is not None:
            digests[staged.name] = hashlib.sha256(raw).hexdigest()
        os.chmod(staged, 0o444)
    return destination


def _locked_wheels(lock, products, wheelhouse):
    """Accept only explicit product paths and validated wheelhouse artifacts."""
    allowed_products = {path.resolve(strict=True) for path in products}
    allowed = allowed_products | {
        path.resolve(strict=True) for path in wheelhouse.glob("*.whl")
        if not path.is_symlink() and path.is_file()
    }
    locked = set()
    failure = "invalid_dependency_resolution"
    try:
        document = tomllib.loads(lock.read_text(encoding="utf-8"))
        _require(document["lock-version"] == "1.0", failure)
        for package in document["packages"]:
            _require(not package.keys() & {"sdist", "directory", "vcs"}, failure)
            _require(("archive" in package) != ("wheels" in package), failure)
            artifacts = [package["archive"]] if "archive" in package else package["wheels"]
            _require(type(artifacts) is list and artifacts, failure)
            for artifact in artifacts:
                if "path" in artifact:
                    _require("url" not in artifact, failure)
                    path = (lock.parent / artifact["path"]).resolve(strict=True)
                else:
                    url = urlsplit(artifact["url"])
                    _require(url.scheme == "file" and not (url.netloc or url.query or url.fragment), failure)
                    path = Path(unquote(url.path)).resolve(strict=True)
                _require(path in allowed, failure)
                locked.add(path)
    except QualificationError:
        raise
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        raise QualificationError(failure) from None
    _require(allowed_products <= locked, failure)


def _verify_staged_digests(products, wheelhouse, *, product_digests=None, dependency_digests=None):
    if product_digests is not None:
        _require({wheel.name for wheel in products} == set(product_digests), "wheel_digest_mismatch")
        for wheel in products:
            _require(hashlib.sha256(_read_wheel(wheel)).hexdigest() == product_digests[wheel.name],
                     "wheel_digest_mismatch")
    if dependency_digests is not None:
        candidates = sorted(wheelhouse.glob("*.whl"))
        _require({candidate.name for candidate in candidates} == set(dependency_digests),
                 "wheel_digest_mismatch")
        for candidate in candidates:
            _require(hashlib.sha256(_read_wheel(candidate)).hexdigest() == dependency_digests[candidate.name],
                     "wheel_digest_mismatch")


def _install_trial_wheels(python, wheelhouse, products, *, cwd, env,
                          product_digests=None, dependency_digests=None):
    _verify_staged_digests(products, wheelhouse,
                           product_digests=product_digests, dependency_digests=dependency_digests)
    for wheel in products:
        _validate_wheel_requirements(wheel)
    requirements = cwd / "requirements.in"
    requirements.write_text("\n".join(wheel.as_uri() for wheel in products) + "\n", encoding="utf-8")
    lock = cwd / "pylock.toml"
    flags = ["--offline", "--no-index", "--no-cache", "--only-binary", ":all:", "--python", str(python)]
    _run(["uv", "--no-config", "pip", "compile", *flags, "--find-links", str(wheelhouse),
          "--format", "pylock.toml", "-o", str(lock), str(requirements)],
         cwd=cwd, env=env, timeout=60, failure="offline_dependency_resolution_failed")
    _locked_wheels(lock, products, wheelhouse)
    _verify_staged_digests(products, wheelhouse,
                           product_digests=product_digests, dependency_digests=dependency_digests)
    _run(["uv", "--no-config", "pip", "sync", *flags, str(lock)],
         cwd=cwd, env=env, timeout=60, failure="offline_dependency_install_failed")


def _environment(temp):
    return {
        "PATH": os.environ["PATH"],
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(temp),
        "PYTHONDONTWRITEBYTECODE": "1",
        "UV_OFFLINE": "1",
        "UV_NO_CACHE": "1",
        "UV_PYTHON_DOWNLOADS": "never",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
    }


def _run(command, *, cwd, env, timeout, failure):
    try:
        result = subprocess.run(command, check=False, timeout=timeout,
                                cwd=cwd, env=env, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        raise QualificationError(failure) from None
    _require(result.returncode == 0, failure)
    return result.stdout


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite trial output")
    return number


def _trial(root, wheelhouse, code, core=None, *, product_digests=None, dependency_digests=None):
    root.mkdir(mode=0o700)
    scratch = root / "temp"
    operator = root / "operator"
    harness = operator / "evaluation"
    scratch.mkdir()
    harness.mkdir(parents=True)
    for name in INPUTS:
        shutil.copyfile(SOURCE / name, harness / name)
    env = _environment(scratch)
    _run([sys.executable, "-I", "-B", "-m", "venv", "--without-pip", str(root / "venv")],
         cwd=operator, env=env, timeout=30, failure="unable_to_create_trial_environment")
    python = root / "venv" / "bin" / "python"
    products = (code,) if core is None else (code, core)
    _install_trial_wheels(python, wheelhouse, products, cwd=operator, env=env,
                          product_digests=product_digests, dependency_digests=dependency_digests)
    # Exercise the wheel's actual console entry point before the trial child
    # installs its process audit hook. An executable on PATH cannot fill in.
    banner = _run([str(python.with_name("code-sensei")), "--version"],
                  cwd=operator, env=env, timeout=15, failure="installed_cli_launcher_failed")
    stdout = _run(
        [str(python), "-I", "-B", "-c",
         "import sys; sys.path.insert(0, '.'); from evaluation.context_trial import main; main()",
         "selected" if core is not None else "full"],
        cwd=operator, env=env, timeout=120, failure="installed_trial_failed",
    )
    try:
        result = json.loads(stdout, parse_float=_finite_float, parse_constant=_finite_float)
        version = result["environment"]["code_sensei"]
    except (KeyError, TypeError, ValueError, RecursionError):
        raise QualificationError("invalid_installed_trial_result") from None
    _require(type(version) is str and banner.startswith(f"code-sensei {version} ".encode()),
             "installed_cli_version_mismatch")
    return result


def _fixture_evidence(row, native, baseline, *, selected):
    """Replay the claimed paths and measure them using only the frozen sources."""
    case = _FROZEN_CASES.get(row["id"])
    if case is None or baseline is None:
        return ("invalid_fixture_selection",), None
    initial, change = revisions(case.repository)
    files = COMMON | initial | change
    allowed = (set(case.read) | set(case.write)) & files.keys()
    paths = row["selection"]["files"]
    if (type(paths) is not list or any(type(path) is not str or path not in allowed for path in paths)
            or paths != sorted(set(paths))):
        return ("invalid_fixture_selection",), None
    adapter = None
    if selected:
        # A blocked native trial has no finalized wire and can explicitly
        # return an empty selection. Missing pinned inputs still take priority.
        selection = benchmark.Selection(tuple(paths), hold=not paths and native.get("wire_bytes") is None)
        adapter = benchmark.Adapter("fixture-selection-replay", PROTOCOL, lambda _: selection)
    replay = benchmark.run_case(case, baseline["commit"], files, adapter)
    oracle_fields = ("selection", "preflight", "outcome")
    checks = (
        ("fixture_oracle_mismatch",
         [row[key] for key in oracle_fields], [replay[key] for key in oracle_fields]),
        ("preview_bytes_mismatch", row["payload"]["preview_bytes"], replay["payload"]["preview_bytes"]),
        ("simulated_stage_bytes_mismatch",
         [row["payload"]["simulated_stage_bytes"], row["usage"]["simulated_calls"]],
         [replay["payload"]["simulated_stage_bytes"], replay["usage"]["simulated_calls"]]),
    )
    # The child crosses JSON, which normalizes fixture tuples to lists.
    regressions = tuple(reason for reason, reported, observed in checks
                        if benchmark.wire(reported) != benchmark.wire(observed))
    source_bytes = sum(len(files[path].encode("utf-8")) for path in paths)
    return regressions, source_bytes


def _decode_wire(encoded, limit):
    if type(encoded) is not str or not 0 < len(encoded) <= 2 * limit:
        return b""
    try:
        wire = bytes.fromhex(encoded)
    except ValueError:
        return b""
    return wire if len(encoded) == 2 * len(wire) else b""


def _expected_planner_context(case, commit):
    """Reconstruct the frozen task projection and upstream commitments independently."""
    subject = {"repo": case.repository, "base": commit, "head": None}
    run_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"context-qualification:{case.id}:{commit}"))
    projection = {
        "goal": case.task, "non_goals": ["No provider calls"], "acceptance_criteria": [case.task],
        "read_scope": sorted(set(case.read)), "permitted_write_scope": sorted(set(case.write)),
        "developer_checks": ["offline-fixture"], "constraints": ["strict JSON only"],
    }
    task = {
        **projection,
        "schema": "CodeTaskInput/v1", "run_id": run_id, "repository": case.repository,
        "base_commit": commit, "story_id": case.id, "story_revision": 1,
        "read_scope": list(case.read), "permitted_write_scope": list(case.write),
        "permitted_effects": ["local_edit"], "data_restrictions": ["no_secrets"], "method_version": "1.0",
        "qualified_skills": [{"skill_id": "code-sensei-run", "version": "1.0.0", "sha256": "1" * 64}],
    }
    task_digest = benchmark.digest(task)
    prepared = {
        **projection,
        "schema": "sensei.code.prepared-task/1.0",
        "artifact_id": f"prepared-task:{run_id}:{task_digest[:12]}",
        "run_id": run_id, "subject": subject, "story_id": case.id, "story_revision": 1,
        "permitted_effects": task["permitted_effects"], "data_restrictions": task["data_restrictions"],
        "task_input_digest": task_digest,
    }
    return {
        "schema": "sensei.code.implementation-planner-input/2.0", "stage": "ImplementationPlanner",
        "subject": subject,
        "upstream": [{
            "artifact_id": prepared["artifact_id"], "artifact_digest": benchmark.digest(prepared),
            "projection_digest": benchmark.digest(projection),
        }],
        "payload": {**projection, "prompt_version": "1.0", "qualified_skills": [],
                    "chat_history_included": False},
    }


def _matches_source_pages(wire, case, commit, paths):
    """Verify the complete offline planner envelope and its public fixture sources."""
    if not wire.startswith(_OFFLINE_PLANNER_PREFIX) or not wire.endswith(b"\n"):
        return False
    encoded = wire[len(_OFFLINE_PLANNER_PREFIX):-1]
    initial, change = revisions(case.repository)
    files = COMMON | initial | change
    try:
        envelope = json.loads(encoded.decode("utf-8"))
        parts, coverage = (envelope["payload"][key] for key in ("source_snippets", "source_coverage"))
        expected_envelope = _expected_planner_context(case, commit)
        expected_envelope["payload"].update(source_snippets=parts, source_coverage=coverage)
        expected_envelope["request_digest"] = benchmark.digest(expected_envelope)
        if benchmark.wire(expected_envelope) != encoded:
            return False

        entries, batches = coverage["entries"], coverage["batches"]
        coverage_fields = {"complete", "files", "source_bytes", "assembly", "entries", "batches", "digest"}
        encoding = coverage.get("encoding")
        if encoding == "projection-inherits-source/1":
            coverage_fields.add("encoding")
        if (coverage.keys() != coverage_fields
                or coverage["assembly"] != "For each file concatenate snippet contents in [start, stop) order. Read all batches."):
            return False
        if (any(type(rows) is not list for rows in (parts, entries, batches))
                or coverage["complete"] is not True
                or type(coverage["files"]) is not int or coverage["files"] != len(paths)
                or len(entries) != len(paths) or coverage["digest"] != benchmark.digest({
                    key: value for key, value in coverage.items() if key != "digest"
                })):
            return False
        cursor, sizes = 0, []
        for path, entry in zip(paths, entries, strict=True):
            start, stop, byte_count = entry["start"], entry["stop"], entry["bytes"]
            if (any(type(value) is not int for value in (start, stop, byte_count))
                    or not cursor < stop <= len(parts)):
                return False
            expected = files[path].encode("utf-8")
            source_hash = hashlib.sha256(expected).hexdigest()
            expected_entry = {"start": cursor, "stop": stop, "bytes": len(expected), "source_sha256": source_hash}
            if not encoding:
                expected_entry["projected_sha256"] = source_hash
            if entry != expected_entry:
                return False
            contents = []
            for page in parts[cursor:stop]:
                content = page["content"].encode("utf-8")
                if page != {"path": path, "content": page["content"], "sha256": hashlib.sha256(content).hexdigest()}:
                    return False
                contents.append(content)
                sizes.append(len(content))
            if b"".join(contents) != expected:
                return False
            cursor = stop
        if (cursor != len(parts) or type(coverage["source_bytes"]) is not int
                or coverage["source_bytes"] != sum(sizes)):
            return False
        cursor = 0
        for batch in batches:
            start, stop, byte_count = batch["start"], batch["stop"], batch["bytes"]
            if (any(type(value) is not int for value in (start, stop, byte_count))
                    or not cursor < stop <= len(parts)
                    or batch != {"start": cursor, "stop": stop, "bytes": sum(sizes[cursor:stop])}):
                return False
            cursor = stop
        return cursor == len(parts)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return False


def _matches_capacity_witness(native, encoded, case, baseline, *, selected):
    """Verify the pre-render budget's size estimate and frozen envelope."""
    witness = _decode_wire(encoded, _CAPACITY_WITNESS_LIMIT)
    paths = sorted((set(case.read) - ({NOTES, DISTRACTOR} if selected else set())) | set(case.write))
    return (_native_capacity_exceeded(native, case.wire_limit)
            and len(witness) == native["failure_bytes"][0]
            and baseline is not None
            and _matches_source_pages(witness, case, baseline["commit"], paths))


def _trial_case_rows(lane):
    failure = "invalid_installed_trial_result"
    _require(type(lane) is dict and type(lane.get("benchmark")) is dict, failure)
    rows = lane["benchmark"].get("cases")
    _require(type(rows) is list and type(lane["benchmark"].get("summary")) is dict, failure)
    for row in rows:
        _require(type(row) is dict and type(row.get("id")) is str, failure)
        _require(all(type(row.get(key)) is dict for key in (
            "selection", "settings", "full_inventory", "outcome", "usage", "payload",
        )), failure)
        attempts = row["outcome"].get("attempts")
        _require(type(attempts) is list and all(type(attempt) is dict for attempt in attempts), failure)
        sent = row["payload"].get("simulated_stage_bytes")
        _require(type(sent) is dict and all(type(sizes) in (list, tuple)
                 and all(type(size) is int for size in sizes) for sizes in sent.values()), failure)
    return rows


def _trial_environment(lane):
    environment = lane.get("environment")
    _require(type(environment) is dict and type(environment.get("dependencies")) is dict,
             "invalid_installed_trial_result")
    return environment


def _comparison(full, selected):
    full_cases = _trial_case_rows(full)
    selected_cases = _trial_case_rows(selected) if selected is not None else []
    baseline_digest = benchmark.digest(full["benchmark"])
    expected = json.loads((SOURCE / "expected.json").read_bytes())["held-out"]
    regressions = []
    if baseline_digest != expected:
        regressions.append({"scope": "baseline", "reason": "frozen_baseline_mismatch"})
    if selected and [row["id"] for row in full_cases] != [row["id"] for row in selected_cases]:
        regressions.append({"scope": "selection", "reason": "assigned_cases_changed"})
    if selected and selected["benchmark"].get("route") != full["benchmark"].get("route"):
        regressions.append({"scope": "selected", "reason": "comparison_route_changed"})
    before = {row["id"]: row for row in full_cases}
    after = {row["id"]: row for row in selected_cases}
    native_by_scope = {}
    fixture_source_bytes = {"full": {}, "selected": {}}
    verified_wires = {"full": set(), "selected": set()}
    for scope, lane, case_rows in (("full", full, full_cases), ("selected", selected, selected_cases)):
        if lane is None:
            continue
        expected_mode = "full-scope" if scope == "full" else "selected"
        if lane.get("mode") != scope or lane["benchmark"].get("mode") != expected_mode:
            regressions.append({"scope": scope, "reason": "trial_lane_mismatch"})
        reported_native = lane.get("native")
        if type(reported_native) is not dict:
            regressions.append({"scope": scope, "reason": "invalid_native_observations"})
            reported_native = {}
        extra = reported_native.keys() - _FROZEN_CASES.keys()
        if extra:
            regressions.append({"scope": scope, "reason": "unexpected_native_observation", "count": len(extra)})
        native = {}
        for case in _FROZEN_CASES:
            if case not in reported_native:
                regressions.append({"case": case, "scope": scope, "reason": "missing_native_observation"})
            elif type(reported_native[case]) is not dict:
                regressions.append({"case": case, "scope": scope, "reason": "invalid_native_observation"})
            else:
                native[case] = reported_native[case]
        native_by_scope[scope] = native

        fixture_paths = {}
        finalized_wire = lane.get("finalized_wire_hex", {})
        if type(finalized_wire) is not dict:
            regressions.append({"scope": scope, "reason": "invalid_finalized_wire_evidence"})
            finalized_wire = {}
        if finalized_wire.keys() - native.keys():
            regressions.append({"scope": scope, "reason": "unexpected_finalized_wire_evidence"})
        for row in case_rows:
            case_id = row["id"]
            fixture_paths[case_id] = row["selection"]["files"]
            calls = row["usage"]["model_calls"]
            if type(calls) is not int or calls != 0:
                regressions.append({"case": case_id, "scope": scope, "reason": "unexpected_model_calls"})
            fixture_regressions, source_bytes = _fixture_evidence(
                row, native.get(case_id, {}), before.get(case_id), selected=scope == "selected",
            )
            fixture_source_bytes[scope][case_id] = source_bytes
            for reason in fixture_regressions:
                regressions.append({"case": case_id, "scope": scope, "reason": reason})
        for case, value in native.items():
            reported_regressions = value.get("regressions")
            if type(reported_regressions) is not list:
                regressions.append({"case": case, "scope": scope, "reason": "invalid_native_observation"})
                reported_regressions = []
            oracle = ORACLES.get(case)
            if oracle is not None:
                hold = _NATIVE_HOLD_REASONS.get(oracle.expected[1])
                expected_preflight = ("ready", []) if hold is None else ("hold", [hold])
                if (hold is not None or value.get("status") != "ready") and (
                    case in finalized_wire or value.get("wire_bytes") is not None or value.get("wire_sha256") is not None
                ):
                    regressions.append({"case": case, "scope": scope, "reason": "unexpected_finalized_wire_evidence"})
                if (value.get("status"), value.get("reasons")) != expected_preflight:
                    regressions.append({"case": case, "scope": scope, "reason": "native_preflight_mismatch"})
                elif hold is None:
                    frozen = _FROZEN_CASES[case]
                    wire = _decode_wire(finalized_wire.get(case), frozen.wire_limit)
                    size = value.get("wire_bytes")
                    if (not wire or type(size) is not int or size != len(wire)
                            or hashlib.sha256(wire).hexdigest() != value.get("wire_sha256")):
                        regressions.append({"case": case, "scope": scope, "reason": "invalid_native_wire_proof"})
                    elif (case not in fixture_paths or case not in before
                          or value.get("selected_sha256") != benchmark.digest(fixture_paths[case])):
                        regressions.append({"case": case, "scope": scope, "reason": "native_fixture_selection_mismatch"})
                    elif not _matches_source_pages(wire, frozen, before[case]["commit"], fixture_paths[case]):
                        regressions.append({"case": case, "scope": scope, "reason": "invalid_native_wire_source_pages"})
                    else:
                        verified_wires[scope].add(case)
                elif (hold == "capacity" and not _matches_capacity_witness(
                        value, lane.get("capacity_wire_hex"), _FROZEN_CASES[case], before.get(case),
                        selected=scope == "selected",
                ) and "invalid_native_capacity_proof" not in reported_regressions):
                    regressions.append({"case": case, "scope": scope, "reason": "invalid_native_capacity_proof"})
            for reason in reported_regressions:
                regressions.append({"case": case, "scope": scope, "reason": reason})
        controls = lane.get("controls", {})
        if type(controls) is not dict:
            regressions.append({"scope": scope, "reason": "invalid_controls"})
            continue
        required = _REQUIRED_CONTROLS[scope]
        if controls.keys() - required:
            regressions.append({"scope": scope, "reason": "unexpected_controls"})
        for control in sorted(required):
            if control not in controls:
                regressions.append({"scope": scope, "reason": control + "_missing"})
            elif type(value := controls[control]) is not dict or value.get("passed") is not True:
                regressions.append({"scope": scope, "reason": control})
        rollback = controls.get("rollback_full") if scope == "selected" else None
        if type(rollback) is dict:
            if rollback.get("stable_sha256") != baseline_digest:
                regressions.append({"scope": "selection", "reason": "standalone_rollback_changed"})
            fingerprints = rollback.get("native_fingerprints")
            if type(fingerprints) is not dict:
                regressions.append({"scope": "selection", "reason": "invalid_rollback_fingerprints"})
            else:
                for case, observation in native_by_scope["full"].items():
                    if benchmark.digest(planner_identity(observation)) != fingerprints.get(case):
                        regressions.append({"case": case, "scope": "selection", "reason": "native_full_rollback_changed"})
    rows = []
    for key, original in before.items():
        chosen = after.get(key)
        if chosen:
            if any(original[name] != chosen[name] for name in ("commit", "settings", "full_inventory")):
                regressions.append({"case": key, "scope": "selection", "reason": "comparison_inputs_changed"})
            for check, valid in (
                ("oracle_outcome_changed", original["outcome"] == chosen["outcome"]),
                ("available_required_evidence_changed",
                 original["selection"]["available_required_recall"]
                 == chosen["selection"]["available_required_recall"]),
                ("scope_escape", chosen["selection"]["forbidden_count"] == 0),
                ("simulated_calls_changed", original["usage"]["simulated_calls"] == chosen["usage"]["simulated_calls"]),
                ("simulated_cost_changed",
                 original["usage"]["simulated_spend_micro_usd"] == chosen["usage"]["simulated_spend_micro_usd"]),
            ):
                if not valid:
                    regressions.append({"case": key, "scope": "selection", "reason": check})
        rows.append({
            "case": key, "commit": original["commit"],
            "limits": {name: original["settings"][name] for name in ("max_input_bytes", "max_attempts")},
            "comparison_sha256": benchmark.digest({
                "settings": original["settings"], "inventory": original["full_inventory"],
                "commit": original["commit"], "route": full["benchmark"]["route"],
            }),
            "full": _case_metrics(
                original, native_by_scope["full"].get(key), fixture_source_bytes["full"].get(key),
                wire_verified=key in verified_wires["full"],
            ),
            "selected": (
                _case_metrics(
                    chosen, native_by_scope["selected"].get(key), fixture_source_bytes["selected"].get(key),
                    wire_verified=key in verified_wires["selected"],
                ) if chosen else None
            ),
        })
    return {
        "baseline_sha256": baseline_digest, "expected_baseline_sha256": expected,
        "baseline_verified": baseline_digest == expected,
        "full": full["benchmark"]["summary"],
        "selected": benchmark.summarize(selected_cases) if selected_cases else None,
        "cases": rows, "regressions": regressions,
    }


def _case_metrics(row, native, selected_source_bytes, *, wire_verified):
    outcome = row["outcome"]
    inventory_source_bytes = row["full_inventory"]["source_bytes"]
    native_planner = None
    if native is not None:
        native_planner = {key: value for key, value in native.items() if key != "regressions"}
        if native.get("status") != "ready":
            native_planner.pop("wire_bytes", None)
            native_planner.pop("wire_sha256", None)
            if row["id"] == "H09-capacity" and (native.get("status"), native.get("reasons")) == ("hold", ["capacity"]):
                native_planner["failure_bytes_kind"] = "pre_render_budget"
        elif not wire_verified:
            native_planner.update(wire_bytes=None, wire_sha256=None)
    return {
        "decision": outcome["decision"], "reason": outcome["reason"],
        "first_attempt_success": outcome["first_attempt_success"], "repairs": outcome["repairs"],
        "false_hold": outcome["false_hold"], "bypass": outcome["bypass"],
        "available_required_recall": row["selection"]["available_required_recall"],
        "checks": [outcome["baseline_check"], *(attempt["observed"] for attempt in outcome["attempts"])],
        "fixture_source_bytes": inventory_source_bytes,  # Preserve the v1 inventory metric.
        "fixture_inventory_source_bytes": inventory_source_bytes,
        "fixture_selected_source_bytes": selected_source_bytes,
        "fixture_preview_bytes": row["payload"]["preview_bytes"],
        "fixture_sent_bytes": sum(sum(sizes) for sizes in row["payload"]["simulated_stage_bytes"].values()),
        "simulated_calls": row["usage"]["simulated_calls"],
        "model_calls": row["usage"]["model_calls"],
        "simulated_spend_micro_usd": row["usage"]["simulated_spend_micro_usd"],
        "live_spend_micro_usd": None,
        "native_planner": native_planner,
    }


def qualify(*, code_wheel, code_sha256, wheelhouse, code_revision=None,
            core_wheel=None, core_sha256=None, core_revision=None):
    """Produce bounded offline observations; the installed migration decision stays held."""
    _require(sys.platform in ("darwin", "linux"), "unsupported_trial_platform")
    _require((core_wheel is None) == (core_sha256 is None), "incomplete_core_pin")
    _require(core_wheel is not None or core_revision is None, "incomplete_core_pin")
    for revision in (code_revision, core_revision):
        _require(revision is None or (type(revision) is str and REVISION.fullmatch(revision)),
                 "invalid_source_revision")
    wheelhouse = Path(wheelhouse).resolve()
    _require(wheelhouse.is_dir(), "local_dependency_wheelhouse_missing")
    with TemporaryDirectory(prefix="code-context-qualification-") as name:
        root = Path(name).resolve()
        full_stage = root / "full-stage"
        full_stage.mkdir(mode=0o700)
        full_code = _stage_wheel(code_wheel, code_sha256, "code_sensei", full_stage)
        selected_stage_inputs = None
        if core_wheel is not None:
            selected_stage = root / "selected-stage"
            selected_stage.mkdir(mode=0o700)
            selected_code = _stage_wheel(code_wheel, code_sha256, "code_sensei", selected_stage)
            selected_core = _stage_wheel(core_wheel, core_sha256, "sensei_core", selected_stage)
        # Snapshot the caller's dependency wheelhouse once so both lanes run against
        # identical verified wheel bytes even if the caller mutates the directory.
        dep_digests = {}
        shared_dependencies = _stage_dependency_wheels(wheelhouse, root / "shared-wheels", digests=dep_digests)
        full_dep_digests = dict(dep_digests)
        full_dependencies = _stage_dependency_wheels(shared_dependencies, full_stage / "wheels")
        _verify_staged_digests((), full_dependencies, dependency_digests=full_dep_digests)
        full_product_digests = {full_code.name: code_sha256}
        selected_dep_digests = dict(dep_digests)
        selected_product_digests = None
        if core_wheel is not None:
            selected_dependencies = _stage_dependency_wheels(shared_dependencies, selected_stage / "wheels")
            _verify_staged_digests((), selected_dependencies, dependency_digests=selected_dep_digests)
            selected_stage_inputs = (selected_dependencies, selected_code, selected_core)
            selected_product_digests = {selected_code.name: code_sha256, selected_core.name: core_sha256}
        standalone = _trial(root / "full", full_dependencies, full_code,
                            product_digests=full_product_digests, dependency_digests=full_dep_digests)
        selected = (
            _trial(root / "selected", *selected_stage_inputs,
                   product_digests=selected_product_digests, dependency_digests=selected_dep_digests)
            if selected_stage_inputs is not None else None
        )
    try:
        comparison = _comparison(standalone, selected)
    except QualificationError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        raise QualificationError("invalid_installed_trial_result") from None
    full_environment = _trial_environment(standalone)
    selected_environment = _trial_environment(selected) if selected is not None else None
    if selected_environment is not None and full_environment["dependencies"] != selected_environment["dependencies"]:
        comparison["regressions"].append({"scope": "selection", "reason": "dependency_versions_changed"})
    return {
        "schema": "sensei.code.context-qualification/1",
        "evidence": "installed_offline_subset",
        "decision": "hold",
        "comparison_status": ("regression" if comparison["regressions"] else
                              "compared" if selected else "standalone_only"),
        "builds": {
            "code-sensei": {"sha256": code_sha256, "revision": code_revision},
            "sensei-core": {"sha256": core_sha256, "revision": core_revision} if selected else None,
        },
        "environment": {
            "full": full_environment,
            "selected": selected_environment,
        },
        "controls": {
            "full": standalone.get("controls", {}),
            "selected": selected.get("controls", {}) if selected else None,
        },
        "comparison": comparison,
        "unverified": [*GAPS, *([] if selected else ["installed_core_selection"])],
        "w3": {"product": "code-sensei", "qualification": 195, "status": "unverified"},
    }


class _Parser(argparse.ArgumentParser):
    def error(self, _):
        self.exit(2, "Invalid qualification arguments. See --help.\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--code-wheel", required=True)
    parser.add_argument("--code-sha256", required=True)
    parser.add_argument("--code-revision")
    parser.add_argument("--core-wheel")
    parser.add_argument("--core-sha256")
    parser.add_argument("--core-revision")
    parser.add_argument("--wheelhouse", required=True, help="Directory containing local dependency wheels")
    args = parser.parse_args(argv)
    try:
        report = qualify(**vars(args))
    except QualificationError as error:
        print(json.dumps({"status": "unverified", "reason": str(error)}), file=sys.stderr)
        return 2
    except (KeyError, OSError, TypeError, ValueError):
        print(json.dumps({"status": "unverified", "reason": "qualification_input_failed"}), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 1 if report["comparison_status"] == "regression" else 0


if __name__ == "__main__":
    sys.exit(main())
