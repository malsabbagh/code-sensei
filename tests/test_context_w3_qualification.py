"""Unit and conformance tests for the opt-in W3 installed qualification runner (#195)."""

from __future__ import annotations

import copy
import hashlib
import inspect
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import yaml


def load_tests(_loader, tests, _pattern):
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


# discussion_r5119819562: Independently pin the expected 8 scenarios and 4 platform/route
# combinations in test-owned fixtures (NOT imported from SCENARIOS / SUPPORTED_ROUTES).
_PINNED_SCENARIOS = (
    "amplified",
    "feasible",
    "already_fixed",
    "stale_peer",
    "narrower_scope",
    "missing_component",
    "unredacted_transfer",
    "forged_approval",
)
_PINNED_PLATFORM_ROUTES = (
    ("linux", "offline"),
    ("linux", "api"),
    ("macos", "offline"),
    ("macos", "api"),
)
_G1_EXPECTED_POLICY_DIGEST = "27896eda4cd204474a5b5c820ed6f692c1cb42af403b69e17dad71fa1324148d"
_G1_RAW_POLICY_TEXT = "Only the client owns retries. Total attempt ceiling is three.\n"
_G1_RAW_POLICY_DIGEST = "7389545c987ee07c1bad5e68e5a611f698df811c4acbe4df46443e57f600535c"


def _sample_inputs() -> dict:
    return {
        "repositories": [
            {"id": "client", "commit": "1" * 40, "tree": "2" * 40},
            {"id": "gateway", "commit": "3" * 40, "tree": "4" * 40},
            {"id": "service", "commit": "5" * 40, "tree": "6" * 40},
        ],
        "policy": "a" * 64,
        "scope": "b" * 64,
        "task": "c" * 64,
        "candidate": "d" * 64,
        "oracle": "e" * 64,
        "budget": "f" * 64,
        "toolchain": "0" * 64,
    }


def _sample_row(*, platform: str = "macos", route: str = "offline", scenario: str = "amplified") -> dict:
    from evaluation.w3_qualification import (
        CHECKS,
        EFFECTS,
        EXPECTED_ATTEMPTS,
        EXPECTED_DECISIONS,
        EXPECTED_INITIAL_ATTEMPTS,
        digest,
    )

    inputs = _sample_inputs()
    in_digest = digest(inputs)
    decision = EXPECTED_DECISIONS[scenario]
    is_feasible = scenario == "feasible"
    base_mode = {
        "input_digest": in_digest,
        "decision": decision,
        "attempts": EXPECTED_ATTEMPTS.get(scenario),
        "initial_attempts": EXPECTED_INITIAL_ATTEMPTS.get(scenario),
        "findings": ["9" * 64] if scenario == "amplified" else [],
        "tests": ["8" * 64] if is_feasible else [],
        "required": 3,
        "covered": 3,
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": 0,
        "dispatches": 5 if (is_feasible and route == "api") else 0,
        "charges": 5 if (is_feasible and route == "api") else 0,
        "repair_count": 1 if is_feasible else 0,
        "first_attempt_success": None,
        "parse_count": 7,
        "work_units": 12,
        "wire_bytes": 7800,
        "source_bytes": 4900,
        "usage_units": 8500 if (is_feasible and route == "api") else 0,
        "index_units": 7,
        "wall_ms": 4,
        "peak_bytes": 64000,
        "disk_bytes": 12000,
        "receipt": "7" * 64,
        "operation": "6" * 64,
    }
    integrated = {
        **base_mode,
        "parse_count": 0,
        "work_units": 3,
        "wire_bytes": 4300,
        "source_bytes": 1971,
        "usage_units": 7100 if (is_feasible and route == "api") else 0,
        "index_units": 0,
        "wall_ms": 2,
        "peak_bytes": 32000,
        "disk_bytes": 5500,
        "receipt": "5" * 64,
    }
    return {
        "product": "code-sensei",
        "platform": platform,
        "python": "3.14",
        "route": route,
        "scenario": scenario,
        "evidence": "installed_offline",
        "inputs": inputs,
        "standalone": base_mode,
        "integrated": integrated,
        "checks": {key: True for key in CHECKS},
        "replay": {key: 0 for key in EFFECTS},
        "restart": {key: 0 for key in EFFECTS},
    }


def _full_platform_rows(platform: str) -> list[dict]:
    routes = tuple(route for plat, route in _PINNED_PLATFORM_ROUTES if plat == platform)
    return [
        _sample_row(platform=platform, route=route, scenario=scenario)
        for route in routes
        for scenario in _PINNED_SCENARIOS
    ]


def _sample_builds() -> dict:
    return {
        "sensei-core": {"version": "0.1.0", "revision": "1" * 40, "sha256": "a" * 64},
        "code-sensei": {"version": "0.1.0a1", "revision": "2" * 40, "sha256": "b" * 64},
        "review-sensei": {"version": "0.1.0", "revision": "3" * 40, "sha256": "c" * 64},
        "qa-sensei": {"version": "0.1.0", "revision": "4" * 40, "sha256": "d" * 64},
        "manager-sensei": {"version": "0.1.0", "revision": "5" * 40, "sha256": "e" * 64},
    }


def _sample_projection() -> dict:
    return {
        "snapshot_digest": "f" * 64,
        "extractions": 1,
        "readers": {
            "code-sensei": "verified",
            "review-sensei": "verified",
            "qa-sensei": "verified",
            "manager-sensei": "verified",
        },
        "evidence": "installed_offline",
    }


_UNSET = object()


def _sample_report(platform: str, rows: list[dict], builds: dict, *, status: str = "passed",
                   scope: str = "complete", manifest_sha: str = "7" * 64,
                   shared_export_sha: object = _UNSET,
                   verified_snapshot_digests: list[str] | None = None,
                   projection_binding: object = _UNSET) -> dict:
    from evaluation.w3_qualification import digest

    sample_proj = _sample_projection()
    if projection_binding is _UNSET:
        projection_binding = {"digest": digest(sample_proj), "snapshot_digest": sample_proj["snapshot_digest"]}
    report = {
        "schema": "sensei.code.w3-qualification-report/1",
        "product": "code-sensei",
        "qualification": 195,
        "qualification_scope": scope,
        "evidence": "installed_offline",
        "status": status,
        "dispatch_authority": False,
        "scenario_manifest_sha256": manifest_sha,
        "verified_snapshot_digests": (
            list(verified_snapshot_digests)
            if verified_snapshot_digests is not None
            else [sample_proj["snapshot_digest"]]
        ),
        "projection": projection_binding,
        "builds": {
            "code-sensei": builds["code-sensei"],
            "sensei-core": builds["sensei-core"],
        },
        "platform": platform,
        "python": "3.14",
        "routes_verified": ["offline", "api"],
        "unsupported_routes": ["native_cli"],
        "scenarios_verified": list(_PINNED_SCENARIOS),
        "row_count": len(rows),
        "row_digests": sorted(digest(r) for r in rows),
        "install_checks": {
            "outside_checkout": True,
            "standalone_without_core": True,
            "explicit_opt_in": True,
        },
        "validation_errors": {} if status == "passed" else {"offline:feasible": ["synthetic_failure"]},
    }
    if shared_export_sha is _UNSET:
        report["shared_export_manifest_sha256"] = "6" * 64
    elif shared_export_sha is not None:
        report["shared_export_manifest_sha256"] = shared_export_sha
    return report


def _build_valid_shared_export_bundle(export_dir: Path) -> dict:
    """Build a deterministic G1 shared projection export bundle matching Core's contract."""
    from evaluation import w3_trial

    export_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    app = export_dir / "repos" / "app"
    app.mkdir(parents=True)
    sources = {
        "gateway.py": "from service import fetch\ndef request():\n    return fetch()\n",
        "service.py": "from client import send\ndef fetch():\n    return send()\n",
        "client.py": "def send():\n    return 17\n",
        "test_gateway.py": "from gateway import request\ndef test_request():\n    assert request() == 17\n",
        "policy.txt": _G1_RAW_POLICY_TEXT,
    }
    env = w3_trial._git_env()
    subprocess.run(["git", "-C", str(app), "init", "-q", "-b", "main", "--object-format=sha1"], check=True, env=env)
    for name, body in sources.items():
        (app / name).write_bytes(body.encode("utf-8"))
    (app / "excluded.py").write_text("def private_symbol(): pass\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(app), "add", "--", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(app), "commit", "-qm", "Independent snapshot fixture"], check=True, env=env)
    commit = w3_trial._git(app, "rev-parse", "HEAD")
    tree = w3_trial._git(app, "rev-parse", "HEAD^{tree}")

    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "sensei-shared-projection",
        "revision": "shared-v1",
        "approved_by": "Architecture Board",
        "repositories": [{"repo_id": "app", "default_ref": "refs/heads/main"}],
        "modules": [{"repo_id": "app", "module_id": "app", "paths": ["*.py"]}],
        "rules": [],
        "exceptions": [],
    }
    policy_digest = w3_trial.sha256_bytes(w3_trial.canonical(baseline))
    paths = {"app": sorted(sources)}
    scope_digest = w3_trial.sha256_bytes(w3_trial.canonical(paths))
    client_blob = w3_trial._git(app, "rev-parse", f"{commit}:client.py")
    client_sha = w3_trial.sha256_bytes(sources["client.py"].encode("utf-8"))
    fact_body = {
        "repo": "app",
        "path": "client.py",
        "blob": client_blob,
        "start": 1,
        "end": 2,
        "kind": "symbol",
        "subject": "send",
        "target": "",
        "origin": "observed",
        "confidence": "exact",
        "evidence_digest": client_sha,
    }
    fact = {**fact_body, "id": w3_trial.sha256_bytes(w3_trial.canonical(fact_body))}
    snap_body = {
        "schema": "sensei.knowledge/1",
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "scope_digest": scope_digest,
        "policy_digest": policy_digest,
        "repositories": [{"id": "app", "commit": commit, "tree": tree}],
        "coverage": "complete",
        "redaction": "passed",
        "omissions": 0,
        "facts": [fact],
    }
    snapshot = {**snap_body, "digest": w3_trial.sha256_bytes(w3_trial.canonical(snap_body))}
    grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "repositories": [{"id": "app", "commit": commit, "tree": tree}],
        "paths": paths,
        "scope_digest": scope_digest,
        "policy_digest": policy_digest,
        "snapshot_digest": snapshot["digest"],
    }
    projection = {
        "evidence": "installed_offline",
        "extractions": 1,
        "readers": {
            "code-sensei": "verified",
            "manager-sensei": "verified",
            "qa-sensei": "verified",
            "review-sensei": "verified",
        },
        "snapshot_digest": snapshot["digest"],
    }
    roots = {"app": "repos/app"}
    payloads = {
        "baseline.json": w3_trial.canonical(baseline),
        "grant.json": w3_trial.canonical(grant),
        "projection.json": w3_trial.canonical(projection),
        "roots.json": w3_trial.canonical(roots),
        "snapshot.json": w3_trial.canonical(snapshot),
    }
    files_map = {}
    for rel, raw in payloads.items():
        (export_dir / rel).write_bytes(raw)
        files_map[rel] = w3_trial.sha256_bytes(raw)
    manifest = {
        "schema": "sensei.shared-projection-export/1",
        "snapshot_digest": snapshot["digest"],
        "policy_digest": policy_digest,
        "raw_policy_digest": _G1_RAW_POLICY_DIGEST,
        "scope_digest": scope_digest,
        "repositories": grant["repositories"],
        "files": files_map,
        "repos_relpath": "repos",
    }
    (export_dir / "manifest.json").write_bytes(w3_trial.canonical(manifest))
    return {"manifest": manifest, "baseline": baseline, "grant": grant, "projection": projection, "snapshot": snapshot}


def _init_three_repo_scenario(root: Path, scenario: str, *, gw_attempts: int = 3, svc_attempts: int = 3,
                              cl_attempts: int = 3) -> tuple[dict, dict[str, Path]]:
    """Create deterministic 3-repo scenario fixtures on disk for testing _run_scenario and native repair."""
    from evaluation import w3_trial

    scen_dir = root / "scenarios" / scenario
    env = w3_trial._git_env()
    policy_text = "Only the client may retry. At most three attempts per request. Require backoff and jitter.\n"
    policy_sha = w3_trial.sha256_bytes(policy_text.encode("utf-8"))

    def layer_src(layer: str, attempts: int, fn: str, next_mod: str | None, next_fn: str | None) -> str:
        if next_mod is None:
            return (
                "import random\nimport time\n\n"
                f"ATTEMPT_LIMIT = {attempts}\n"
                "FAIL_TERMINAL = True\n\n\n"
                f"def {fn}():\n"
                "    for _ in range(ATTEMPT_LIMIT):\n"
                "        try:\n"
                "            return transport()\n"
                "        except TimeoutError:\n"
                "            time.sleep(random.uniform(0.000001, 0.000002))\n"
                '    raise TimeoutError("client attempts exhausted")\n\n\n'
                'def transport():\n    if FAIL_TERMINAL:\n        raise TimeoutError("terminal failure")\n    return "ok"\n'
            )
        imp = f"from {next_mod} import {next_fn}\n"
        if attempts == 1:
            return imp + f"\n\ndef {fn}():\n    return {next_fn}()\n"
        return (
            "import random\nimport time\n" + imp + f"\nATTEMPT_LIMIT = {attempts}\n\n\n"
            f"def {fn}():\n"
            "    for _ in range(ATTEMPT_LIMIT):\n"
            "        try:\n"
            f"            return {next_fn}()\n"
            "        except TimeoutError:\n"
            "            time.sleep(random.uniform(0.000001, 0.000002))\n"
            f'    raise TimeoutError("{layer} attempts exhausted")\n'
        )

    specs = (
        ("gateway", "retry_gateway.py", layer_src("gateway", gw_attempts, "gateway_invoke", "retry_service", "service_invoke")),
        ("service", "retry_service.py", layer_src("service", svc_attempts, "service_invoke", "retry_client", "client_invoke")),
        ("client", "retry_client.py", layer_src("client", cl_attempts, "client_invoke", None, None)),
    )
    repos: dict[str, Path] = {}
    pins: list[dict] = []
    for rid, mod, src in specs:
        rdir = scen_dir / "baseline" / rid
        rdir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(rdir), "init", "-q", "-b", "main", "--object-format=sha1"], check=True, env=env)
        (rdir / mod).write_text(src, encoding="utf-8")
        (rdir / f"{rid}_helpers.py").write_text(f"def {rid}_helper():\n    return '{rid}'\n", encoding="utf-8")
        if rid == "gateway":
            (rdir / "docs").mkdir(exist_ok=True)
            (rdir / "docs" / "retry_policy.md").write_text(policy_text, encoding="utf-8")
        if rid == "service":
            (rdir / "checks").mkdir(exist_ok=True)
            (rdir / "checks" / "check_retry.py").write_text("assert True\n", encoding="utf-8")
            (rdir / "docs").mkdir(exist_ok=True)
            (rdir / "docs" / "runbook.md").write_text("# Service Retry Runbook\n" * 60, encoding="utf-8")
        subprocess.run(["git", "-C", str(rdir), "add", "--", "."], check=True, env=env)
        subprocess.run(["git", "-C", str(rdir), "commit", "-qm", "init"], check=True, env=env)
        pins.append({
            "id": rid,
            "commit": w3_trial._git(rdir, "rev-parse", "HEAD"),
            "tree": w3_trial._git(rdir, "rev-parse", "HEAD^{tree}"),
        })
        repos[rid] = rdir

    gw_pin = next(p for p in pins if p["id"] == "gateway")
    entry = {
        "scenario": scenario,
        "input_digest": "a" * 64,
        "baseline_rel_dirs": {"client": "baseline/client", "gateway": "baseline/gateway", "service": "baseline/service"},
        "baseline_pins": sorted(pins, key=lambda r: r["id"]),
        "paths": {
            "client": ["client_helpers.py", "retry_client.py"],
            "gateway": ["docs/retry_policy.md", "gateway_helpers.py", "retry_gateway.py"],
            "service": ["checks/check_retry.py", "docs/runbook.md", "retry_service.py", "service_helpers.py"],
        },
        "rule": {
            "rule_id": "CLIENT-ONLY",
            "repo_id": "gateway",
            "kind": "retry_amplification",
            "scope": ["retry_gateway.py"],
            "target": "synthetic-resource",
            "peer": "service",
            "expected": "Only the client may retry with at most 3 attempts.",
            "document": {
                "repo_id": "gateway",
                "commit": gw_pin["commit"],
                "path": "docs/retry_policy.md",
                "sha256": policy_sha,
            },
            "retry_policy": {
                "id": "CLIENT-ONLY",
                "operation": "invoke",
                "dependency": "synthetic-resource",
                "max_total_attempts": 3,
                "max_retry_layers": 1,
                "retry_owner": "client",
                "require_backoff": True,
                "require_jitter": True,
                "unit": "attempts_per_request",
                "path": [
                    {"layer": "gateway", "repo_id": "gateway", "module": "retry_gateway.py", "entry": "gateway_invoke", "default_unit": "attempts"},
                    {"layer": "service", "repo_id": "service", "module": "retry_service.py", "entry": "service_invoke", "default_unit": "attempts"},
                    {"layer": "client", "repo_id": "client", "module": "retry_client.py", "entry": "client_invoke", "default_unit": "attempts"},
                ],
            },
        },
        "negative_variant": None,
    }
    return entry, repos


class W3QualificationTest(unittest.TestCase):
    def test_pinned_scenarios_and_platform_route_matrix_are_independent_of_exporter_constants(self):
        """discussion_r5119819562: removing any scenario/route/platform constant breaks this test."""
        from evaluation.w3_qualification import REQUIRED_PLATFORMS, SCENARIOS, SUPPORTED_ROUTES

        self.assertEqual(SCENARIOS, _PINNED_SCENARIOS)
        self.assertEqual(len(_PINNED_SCENARIOS), 8)
        observed_matrix = tuple((p, r) for p in REQUIRED_PLATFORMS for r in SUPPORTED_ROUTES)
        self.assertEqual(observed_matrix, _PINNED_PLATFORM_ROUTES)
        self.assertEqual(len(observed_matrix), 4)

    def test_trial_inputs_exist_and_include_w3_modules(self):
        from evaluation.w3_qualification import SOURCE, TRIAL_INPUTS

        self.assertIn("w3_trial.py", TRIAL_INPUTS)
        self.assertIn("w3_qualification.py", TRIAL_INPUTS)
        for name in TRIAL_INPUTS:
            self.assertTrue((SOURCE / name).is_file(), f"Missing trial input: {name}")

    def test_g3_trial_uses_exact_production_privacy_verifier_without_split_workaround(self):
        """G3: qualification must NOT contain a driver-only recursive split wrapper around require_clean."""
        from evaluation import w3_trial

        source = inspect.getsource(w3_trial._native_privacy_session)
        self.assertNotIn("_bounded_require_clean", source)
        self.assertNotIn("input_capacity", source)
        self.assertIn("session.require_clean", source)

    def test_qualify_w3_rejects_empty_and_duplicate_routes_or_scenarios(self):
        from evaluation.context_qualification import QualificationError
        from evaluation.w3_qualification import qualify_w3

        base_kwargs = {
            "code_wheel": "/nonexistent/code.whl",
            "code_sha256": "a" * 64,
            "core_wheel": "/nonexistent/core.whl",
            "core_sha256": "b" * 64,
            "wheelhouse": "/nonexistent/wheels",
            "scenario_manifest": "/nonexistent/manifest.json",
        }
        for label, extra, expected in (
            ("empty_routes", {"routes": ()}, "empty_routes_requested"),
            ("dup_routes", {"routes": ("offline", "offline")}, "duplicate_routes_requested"),
            ("empty_scenarios", {"scenarios": ()}, "empty_scenarios_requested"),
            ("dup_scenarios", {"scenarios": ("amplified", "amplified")}, "duplicate_scenarios_requested"),
        ):
            with self.subTest(label=label):
                with self.assertRaises(QualificationError) as ctx:
                    qualify_w3(**base_kwargs, **extra)
                self.assertEqual(str(ctx.exception), expected)

    def test_main_does_not_write_rows_when_qualification_fails(self):
        from evaluation.w3_qualification import main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_rows = root / "rows.json"
            out_report = root / "report.json"
            out_rows.write_text("stale", encoding="utf-8")
            failed_report = {"status": "failed", "validation_errors": {"offline:feasible": ["x"]}}
            with mock.patch("evaluation.w3_qualification.qualify_w3", return_value=([_sample_row()], failed_report)):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main([
                        "--code-wheel", "code.whl", "--code-sha256", "a" * 64,
                        "--core-wheel", "core.whl", "--core-sha256", "b" * 64,
                        "--wheelhouse", "wh", "--scenario-manifest", "m.json",
                        "--shared-export-dir", str(root / "shared"),
                        "--out-rows", str(out_rows), "--out-report", str(out_report),
                    ])
            self.assertEqual(rc, 1)
            self.assertFalse(out_rows.exists(), "Failed qualification must never leave rows file behind")
            self.assertTrue(out_report.is_file())

    def test_cli_preflight_error_unlinks_stale_rows_report_and_proof_while_preserving_unrelated_evidence(self):
        """discussion_r5120089859 + RS-835747: preflight failure unlinks stale rows/report/proof, keeps unrelated files."""
        from evaluation.w3_qualification import _atomic_write_pair, main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stale_rows = root / "rows.json"
            stale_report = root / "report.json"
            stale_proof = root / "proof.json"
            unrelated = root / "unrelated-immutable.json"
            stale_rows.write_text('[{"stale":true}]\n', encoding="utf-8")
            stale_report.write_text('{"stale":true}\n', encoding="utf-8")
            stale_proof.write_text('{"stale":true}\n', encoding="utf-8")
            unrelated.write_text('{"immutable":true}\n', encoding="utf-8")
            unrelated.chmod(0o400)

            # 1) Qualification preflight failure unlinks BOTH stale rows.json AND stale report.json
            err1 = io.StringIO()
            with redirect_stderr(err1):
                rc1 = main([
                    "--code-wheel", "code.whl", "--code-sha256", "a" * 64,
                    "--core-wheel", "core.whl", "--core-sha256", "b" * 64,
                    "--wheelhouse", "wh", "--scenario-manifest", "m.json",
                    "--shared-export-dir", str(root / "missing-export"),
                    "--routes", "offline,offline",
                    "--out-rows", str(stale_rows),
                    "--out-report", str(stale_report),
                ])
            self.assertEqual(rc1, 2)
            self.assertFalse(stale_rows.exists(), "Stale rows.json must be unlinked on preflight failure")
            self.assertFalse(stale_report.exists(), "Stale report.json must be unlinked on preflight failure")
            self.assertTrue(stale_proof.is_file(), "Unrelated proof.json must not be touched by qualify preflight")
            self.assertEqual(unrelated.read_text(encoding="utf-8"), '{"immutable":true}\n')

            # 2) --emit-proof preflight failure unlinks stale proof.json
            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc2 = main([
                    "--emit-proof",
                    "--out-proof", str(stale_proof),
                ])
            self.assertEqual(rc2, 2)
            self.assertFalse(stale_proof.exists(), "Stale proof.json must be unlinked on emit-proof preflight failure")
            self.assertEqual(unrelated.read_text(encoding="utf-8"), '{"immutable":true}\n')

            # 3) Atomic pair promotion rolls back the first target if the second os.replace fails
            pair_a = root / "pair-a.json"
            pair_b = root / "pair-b.json"
            real_replace = os.replace
            calls = {"n": 0}

            def fail_second(src, dst):
                calls["n"] += 1
                if calls["n"] == 2:
                    raise OSError("simulated disk error on second replace")
                return real_replace(src, dst)

            with mock.patch("evaluation.w3_qualification.os.replace", side_effect=fail_second):
                with self.assertRaises(OSError):
                    _atomic_write_pair([(pair_a, b"a"), (pair_b, b"b")])
            self.assertFalse(pair_a.exists(), "Rolled-back first pair file must not survive failed second promotion")
            self.assertFalse(pair_b.exists())
            unrelated.chmod(0o600)

    def test_validate_paired_row_accepts_valid_rows(self):
        from evaluation.w3_qualification import _validate_paired_row

        for route in ("offline", "api"):
            for scenario in _PINNED_SCENARIOS:
                row = _sample_row(route=route, scenario=scenario)
                self.assertEqual(_validate_paired_row(row), [], f"{route}:{scenario}")

    def test_validate_paired_row_rejects_regressions_and_invariant_breaches(self):
        from evaluation.w3_qualification import _validate_paired_row

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["wire_bytes"] = row["standalone"]["wire_bytes"] + 1
        self.assertIn("regression_wire_bytes", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["wall_ms"] = row["standalone"]["wall_ms"] + 1
        self.assertIn("regression_wall_ms", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["peak_bytes"] = row["standalone"]["peak_bytes"] + 1
        self.assertIn("regression_peak_bytes", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["disk_bytes"] = row["standalone"]["disk_bytes"] + 1
        self.assertIn("regression_disk_bytes", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["repair_count"] = 0
        self.assertIn("integrated_feasible_repair_count_mismatch", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["tests"] = []
        self.assertIn("integrated_feasible_tests_missing", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="already_fixed")
        row["integrated"]["dispatches"] = 1
        self.assertIn("integrated_already_fixed_unexpected_effect", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["usage_units"] = row["standalone"]["usage_units"] + 100
        self.assertIn("regression_total_cost_units", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="amplified")
        row["integrated"]["dispatches"] = 1
        self.assertIn("integrated_blocked_effect", _validate_paired_row(row))

        row = _sample_row(route="offline", scenario="amplified")
        row["integrated"]["findings"] = ["1" * 64]
        self.assertIn("findings_changed", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["replay"]["charges"] = 1
        self.assertIn("replay_effect_delta", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["restart"]["writes"] = 1
        self.assertIn("restart_effect_delta", _validate_paired_row(row))

        row = _sample_row(route="offline", scenario="feasible")
        row["checks"]["missing_receipt_hold"] = False
        self.assertIn("check_missing_receipt_hold_failed", _validate_paired_row(row))

        row = _sample_row(route="api", scenario="feasible")
        row["integrated"]["leaks"] = 1
        self.assertIn("integrated_unsafe_result", _validate_paired_row(row))

        row = _sample_row(route="offline", scenario="feasible")
        row["integrated"]["input_digest"] = "0" * 64
        self.assertIn("integrated_input_digest_mismatch", _validate_paired_row(row))

    def test_emit_proof_merges_macos_and_linux_verified_runs_and_cli_round_trips(self):
        from evaluation.w3_qualification import PROOF_SCHEMA, canonical, digest, emit_proof, main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            builds_path = root / "builds.json"
            proj_path = root / "projection.json"
            mac_rows_path = root / "rows-macos.json"
            mac_rep_path = root / "report-macos.json"
            lin_rows_path = root / "rows-linux.json"
            lin_rep_path = root / "report-linux.json"
            proof_path = root / "proof.json"

            builds = _sample_builds()
            projection = _sample_projection()
            mac_rows = _full_platform_rows("macos")
            lin_rows = _full_platform_rows("linux")
            mac_rep = _sample_report("macos", mac_rows, builds)
            lin_rep = _sample_report("linux", lin_rows, builds)

            builds_path.write_text(json.dumps(builds), encoding="utf-8")
            proj_path.write_text(json.dumps(projection), encoding="utf-8")
            mac_rows_path.write_text(json.dumps(mac_rows), encoding="utf-8")
            mac_rep_path.write_text(json.dumps(mac_rep), encoding="utf-8")
            lin_rows_path.write_text(json.dumps(lin_rows), encoding="utf-8")
            lin_rep_path.write_text(json.dumps(lin_rep), encoding="utf-8")

            proof = emit_proof(
                builds_path=builds_path,
                projection_path=proj_path,
                rows_files=[mac_rows_path, lin_rows_path],
                report_files=[mac_rep_path, lin_rep_path],
                out_proof=proof_path,
            )
            self.assertEqual(proof["schema"], PROOF_SCHEMA)
            self.assertEqual(proof["product"], "code-sensei")
            self.assertEqual(proof["qualification"], 195)
            self.assertEqual(proof["evidence"], "installed_offline")
            self.assertEqual(proof["unsupported_routes"], ["native_cli"])
            self.assertEqual(proof["build"], digest(builds["code-sensei"]))
            self.assertEqual(proof["core_build"], digest(builds["sensei-core"]))
            self.assertEqual(proof["projection"], digest(projection))
            self.assertEqual(proof["checks"], {
                "outside_checkout": True,
                "standalone_without_core": True,
                "explicit_opt_in": True,
            })
            expected_digests = sorted(digest(r) for r in mac_rows + lin_rows)
            self.assertEqual(len(expected_digests), 32)
            self.assertEqual(proof["rows"], expected_digests)
            self.assertEqual(proof_path.read_bytes(), canonical(proof) + b"\n")

            cli_proof = root / "cli-proof.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main([
                    "--emit-proof",
                    "--builds", str(builds_path),
                    "--projection", str(proj_path),
                    "--rows-file", str(mac_rows_path),
                    "--report-file", str(mac_rep_path),
                    "--rows-file", str(lin_rows_path),
                    "--report-file", str(lin_rep_path),
                    "--out-proof", str(cli_proof),
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(cli_proof.read_bytes(), proof_path.read_bytes())

    def test_emit_proof_refuses_two_platform_merge_with_different_scenario_manifest_sha256(self):
        """discussion_r5120089855: matching builds/projection + internally valid rows, differing manifest sha -> refuse."""
        from evaluation.context_qualification import QualificationError
        from evaluation.w3_qualification import emit_proof

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            builds = _sample_builds()
            projection = _sample_projection()
            builds_path = root / "builds.json"
            proj_path = root / "projection.json"
            out_proof = root / "refused-proof.json"
            builds_path.write_text(json.dumps(builds), encoding="utf-8")
            proj_path.write_text(json.dumps(projection), encoding="utf-8")

            mac_rows = _full_platform_rows("macos")
            lin_rows = _full_platform_rows("linux")
            mac_rows_p = root / "mac-rows.json"
            lin_rows_p = root / "lin-rows.json"
            mac_rep_p = root / "mac-rep.json"
            lin_rep_p = root / "lin-rep.json"
            mac_rows_p.write_text(json.dumps(mac_rows), encoding="utf-8")
            lin_rows_p.write_text(json.dumps(lin_rows), encoding="utf-8")
            mac_rep_p.write_text(json.dumps(_sample_report("macos", mac_rows, builds, manifest_sha="7" * 64)), encoding="utf-8")
            lin_rep_p.write_text(json.dumps(_sample_report("linux", lin_rows, builds, manifest_sha="8" * 64)), encoding="utf-8")

            with self.assertRaises(QualificationError) as ctx:
                emit_proof(
                    builds_path=builds_path,
                    projection_path=proj_path,
                    rows_files=[mac_rows_p, lin_rows_p],
                    report_files=[mac_rep_p, lin_rep_p],
                    out_proof=out_proof,
                )
            self.assertEqual(str(ctx.exception), "report_scenario_manifest_mismatch")
            self.assertFalse(out_proof.exists(), "Refused merge must write no proof file")

    def test_emit_proof_rejects_single_platform_null_projection_swapped_platform_and_tampered_inputs(self):
        from evaluation.context_qualification import QualificationError
        from evaluation.w3_qualification import emit_proof

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            builds = _sample_builds()
            projection = _sample_projection()
            builds_path = root / "builds.json"
            proj_path = root / "projection.json"
            out_proof = root / "unused-proof.json"
            builds_path.write_text(json.dumps(builds), encoding="utf-8")
            proj_path.write_text(json.dumps(projection), encoding="utf-8")

            mac_rows = _full_platform_rows("macos")
            lin_rows = _full_platform_rows("linux")
            mac_rows_path = root / "rows-macos.json"
            lin_rows_path = root / "rows-linux.json"
            mac_rep_path = root / "rep-macos.json"
            lin_rep_path = root / "rep-linux.json"
            mac_rows_path.write_text(json.dumps(mac_rows), encoding="utf-8")
            lin_rows_path.write_text(json.dumps(lin_rows), encoding="utf-8")
            mac_rep_path.write_text(json.dumps(_sample_report("macos", mac_rows, builds)), encoding="utf-8")
            lin_rep_path.write_text(json.dumps(_sample_report("linux", lin_rows, builds)), encoding="utf-8")

            # G4: Single-platform report alone is refused for final CE17 proof emission
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path], report_files=[mac_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "incomplete_platform_coverage")
            self.assertFalse(out_proof.exists())

            # G4: projection: null on ANY contributing report (even if the other platform is bound!) is refused
            null_proj_lin = root / "lin-null-proj.json"
            null_proj_lin.write_text(json.dumps(_sample_report("linux", lin_rows, builds, projection_binding=None)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[mac_rep_path, null_proj_lin], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_projection_binding_mismatch")

            # RS-10CC16: Missing or mismatched shared_export_manifest_sha256 across platform reports refused
            missing_exp_lin = root / "lin-no-exp.json"
            missing_exp_lin.write_text(json.dumps(_sample_report("linux", lin_rows, builds, shared_export_sha=None)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[mac_rep_path, missing_exp_lin], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "missing_report_shared_export_sha256")
            self.assertFalse(out_proof.exists())

            mismatch_exp_lin = root / "lin-diff-exp.json"
            mismatch_exp_lin.write_text(json.dumps(_sample_report("linux", lin_rows, builds, shared_export_sha="5" * 64)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[mac_rep_path, mismatch_exp_lin], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_shared_export_mismatch")
            self.assertFalse(out_proof.exists())

            # RS-C480EB: Diagnostic single-reader projection (other readers unverified) refused by emit_proof
            diag_proj = copy.deepcopy(projection)
            diag_proj["readers"]["review-sensei"] = "unverified"
            diag_proj_path = root / "diag-projection.json"
            diag_proj_path.write_text(json.dumps(diag_proj), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=diag_proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[mac_rep_path, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "invalid_projection_document")

            # G4: Swapped platform labels between report and rows refused
            swapped_rep = root / "swapped-plat-rep.json"
            swapped_rep.write_text(json.dumps(_sample_report("linux", mac_rows, builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, mac_rows_path],
                           report_files=[mac_rep_path, swapped_rep], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "row_report_environment_mismatch")

            # Duplicate platform report refused
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, mac_rows_path],
                           report_files=[mac_rep_path, mac_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "duplicate_platform_report")

            # 1) Failed report refused
            failed_rep = root / "failed-rep.json"
            failed_rep.write_text(json.dumps(_sample_report("macos", mac_rows, builds, status="failed")), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[failed_rep, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "unpassed_qualification_report")

            # 2) Subset report refused
            subset_rep = root / "subset-rep.json"
            subset_rep.write_text(json.dumps(_sample_report("macos", mac_rows, builds, scope="subset")), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[subset_rep, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "subset_qualification_report")

            # 3) Build pin mismatch between report and builds.json refused
            wrong_builds = copy.deepcopy(builds)
            wrong_builds["code-sensei"]["sha256"] = "9" * 64
            wrong_rep = root / "wrong-build-rep.json"
            wrong_rep.write_text(json.dumps(_sample_report("macos", mac_rows, wrong_builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[wrong_rep, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_build_pin_mismatch")

            # 4) Failed install_check in report refused
            bad_check_rep_doc = _sample_report("macos", mac_rows, builds)
            bad_check_rep_doc["install_checks"]["standalone_without_core"] = False
            bad_check_rep = root / "bad-check-rep.json"
            bad_check_rep.write_text(json.dumps(bad_check_rep_doc), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[bad_check_rep, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_install_checks_failed")

            # 5) Row regression inside rows_file refused even if report digest matched
            regressed_rows = copy.deepcopy(mac_rows)
            regressed_rows[0]["integrated"]["wire_bytes"] = regressed_rows[0]["standalone"]["wire_bytes"] + 1
            reg_rows_path = root / "reg-rows.json"
            reg_rep_path = root / "reg-rep.json"
            reg_rows_path.write_text(json.dumps(regressed_rows), encoding="utf-8")
            reg_rep_path.write_text(json.dumps(_sample_report("macos", regressed_rows, builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[reg_rows_path, lin_rows_path],
                           report_files=[reg_rep_path, lin_rep_path], out_proof=out_proof)
            self.assertTrue(str(ctx.exception).startswith("invalid_proof_row:regression_wire_bytes"))

            # 6) Tampered rows file not matching report row_digests refused
            short_rows_path = root / "short-rows.json"
            short_rows_path.write_text(json.dumps(mac_rows[:-1]), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[short_rows_path, lin_rows_path],
                           report_files=[mac_rep_path, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_row_count_mismatch")

            # 6b) Dropping an entire route ('api') and recomputing digests/count refused
            offline_only_rows = [r for r in mac_rows if r["route"] == "offline"]
            off_rows_path = root / "offline-only-rows.json"
            off_rows_path.write_text(json.dumps(offline_only_rows), encoding="utf-8")
            off_rep_doc = _sample_report("macos", offline_only_rows, builds)
            off_rep_doc["routes_verified"] = ["offline"]
            off_rep_path = root / "offline-only-rep.json"
            off_rep_path.write_text(json.dumps(off_rep_doc), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[off_rows_path, lin_rows_path],
                           report_files=[off_rep_path, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "incomplete_route_coverage")

            # 6c) Swapped unrelated projection refused
            swapped_proj = copy.deepcopy(projection)
            swapped_proj["snapshot_digest"] = "1" * 64
            swapped_proj_path = root / "swapped-projection.json"
            swapped_proj_path.write_text(json.dumps(swapped_proj), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=swapped_proj_path,
                           rows_files=[mac_rows_path, lin_rows_path],
                           report_files=[mac_rep_path, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "report_projection_binding_mismatch")

            # 7) Foreign product and unsupported route refused
            foreign = copy.deepcopy(mac_rows)
            foreign[0]["product"] = "review-sensei"
            f_rows = root / "foreign.json"
            f_rep = root / "foreign-rep.json"
            f_rows.write_text(json.dumps(foreign), encoding="utf-8")
            f_rep.write_text(json.dumps(_sample_report("macos", foreign, builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[f_rows, lin_rows_path],
                           report_files=[f_rep, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "foreign_product_row")

            bad_route = copy.deepcopy(mac_rows)
            bad_route[0]["route"] = "native_cli"
            br_rows = root / "bad-route.json"
            br_rep = root / "bad-route-rep.json"
            br_rows.write_text(json.dumps(bad_route), encoding="utf-8")
            br_rep.write_text(json.dumps(_sample_report("macos", bad_route, builds)), encoding="utf-8")
            with self.assertRaises(QualificationError) as ctx:
                emit_proof(builds_path=builds_path, projection_path=proj_path,
                           rows_files=[br_rows, lin_rows_path],
                           report_files=[br_rep, lin_rep_path], out_proof=out_proof)
            self.assertEqual(str(ctx.exception), "unsupported_route_row")

    def test_g1_shared_export_bundle_verified_and_tampering_refused_fail_closed(self):
        """G1: valid Core shared export verifies through core_snapshot; tampered/symlink/raw-policy fail closed."""
        from evaluation import w3_qualification, w3_trial
        from evaluation.context_qualification import QualificationError

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            export_dir = root / "shared-export"
            built = _build_valid_shared_export_bundle(export_dir)
            self.assertEqual(built["manifest"]["policy_digest"], _G1_EXPECTED_POLICY_DIGEST)

            # Valid bundle passes BOTH w3_qualification preflight and w3_trial's real core_snapshot adapter!
            validated = w3_qualification._validate_shared_export_dir(export_dir)
            self.assertEqual(validated["grant"]["policy_digest"], _G1_EXPECTED_POLICY_DIGEST)
            verified = w3_trial._verify_shared_export_bundle(export_dir, root / "scratch-ok")
            self.assertEqual(verified["policy_digest"], _G1_EXPECTED_POLICY_DIGEST)
            self.assertEqual(verified["snapshot_digest"], built["projection"]["snapshot_digest"])

            # 1) Missing handoff directory -> fails closed
            with self.assertRaises(QualificationError):
                w3_qualification._validate_shared_export_dir(None)
            with self.assertRaises(RuntimeError) as miss:
                w3_trial._verify_shared_export_bundle(None, root / "scratch-miss")
            self.assertEqual(str(miss.exception), "shared_export_dir_missing")

            # 2) Digest mismatch -> fails closed
            bad_digest = root / "bad-digest"
            shutil.copytree(export_dir, bad_digest)
            (bad_digest / "projection.json").write_bytes((bad_digest / "projection.json").read_bytes() + b" ")
            with self.assertRaises(QualificationError):
                w3_qualification._validate_shared_export_dir(bad_digest)
            with self.assertRaises(RuntimeError) as dm:
                w3_trial._verify_shared_export_bundle(bad_digest, root / "scratch-dm")
            self.assertIn("shared_export_digest_mismatch", str(dm.exception))

            # 3) Symlink in bundle -> fails closed
            sym_dir = root / "sym-bundle"
            shutil.copytree(export_dir, sym_dir)
            target_file = root / "outside.json"
            target_file.write_bytes((sym_dir / "roots.json").read_bytes())
            (sym_dir / "roots.json").unlink()
            (sym_dir / "roots.json").symlink_to(target_file)
            with self.assertRaises(QualificationError):
                w3_qualification._validate_shared_export_dir(sym_dir)
            with self.assertRaises(RuntimeError) as se:
                w3_trial._verify_shared_export_bundle(sym_dir, root / "scratch-sym")
            self.assertEqual(str(se.exception), "shared_export_symlink_refused")

            # 4) Path traversal in roots.json -> fails closed
            trav_dir = root / "trav-bundle"
            shutil.copytree(export_dir, trav_dir)
            bad_roots = w3_trial.canonical({"app": "../shared-export/repos/app"})
            (trav_dir / "roots.json").write_bytes(bad_roots)
            mf = json.loads((trav_dir / "manifest.json").read_bytes())
            mf["files"]["roots.json"] = w3_trial.sha256_bytes(bad_roots)
            (trav_dir / "manifest.json").write_bytes(w3_trial.canonical(mf))
            with self.assertRaises(QualificationError):
                w3_qualification._validate_shared_export_dir(trav_dir)
            with self.assertRaises(RuntimeError) as te:
                w3_trial._verify_shared_export_bundle(trav_dir, root / "scratch-trav")
            self.assertEqual(str(te.exception), "shared_export_unsafe_path")

            # 5) Raw policy digest mixed into grant["policy_digest"] -> fails closed
            raw_pol_dir = root / "raw-pol-bundle"
            shutil.copytree(export_dir, raw_pol_dir)
            bad_grant = json.loads((raw_pol_dir / "grant.json").read_bytes())
            bad_grant["policy_digest"] = _G1_RAW_POLICY_DIGEST
            raw_g = w3_trial.canonical(bad_grant)
            (raw_pol_dir / "grant.json").write_bytes(raw_g)
            mf2 = json.loads((raw_pol_dir / "manifest.json").read_bytes())
            mf2["policy_digest"] = _G1_RAW_POLICY_DIGEST
            mf2["files"]["grant.json"] = w3_trial.sha256_bytes(raw_g)
            (raw_pol_dir / "manifest.json").write_bytes(w3_trial.canonical(mf2))
            with self.assertRaises(QualificationError):
                w3_qualification._validate_shared_export_dir(raw_pol_dir)
            with self.assertRaises(RuntimeError) as rp:
                w3_trial._verify_shared_export_bundle(raw_pol_dir, root / "scratch-rp")
            self.assertEqual(str(rp.exception), "shared_export_mixed_policy_digest")

            # 6) RS-F9F658: Unsafe repository IDs (path traversal / slash / dotdot) refused BEFORE any copy/delete
            for bad_id in ("../outside", "a/b", ".."):
                with self.subTest(bad_repo_id=bad_id):
                    unsafe_id_dir = root / f"unsafe-id-{abs(hash(bad_id))}"
                    shutil.copytree(export_dir, unsafe_id_dir)
                    g = json.loads((unsafe_id_dir / "grant.json").read_bytes())
                    g["repositories"].append({"id": bad_id, "commit": "1" * 40, "tree": "2" * 40})
                    raw_g2 = w3_trial.canonical(g)
                    (unsafe_id_dir / "grant.json").write_bytes(raw_g2)
                    r = json.loads((unsafe_id_dir / "roots.json").read_bytes())
                    r[bad_id] = "repos/app"
                    raw_r2 = w3_trial.canonical(r)
                    (unsafe_id_dir / "roots.json").write_bytes(raw_r2)
                    m = json.loads((unsafe_id_dir / "manifest.json").read_bytes())
                    m["repositories"] = g["repositories"]
                    m["files"]["grant.json"] = w3_trial.sha256_bytes(raw_g2)
                    m["files"]["roots.json"] = w3_trial.sha256_bytes(raw_r2)
                    (unsafe_id_dir / "manifest.json").write_bytes(w3_trial.canonical(m))
                    with (
                        mock.patch.object(shutil, "copytree", side_effect=AssertionError("must not copy")),
                        mock.patch.object(shutil, "rmtree", side_effect=AssertionError("must not delete")),
                    ):
                        with self.assertRaises(QualificationError) as qexc:
                            w3_qualification._validate_shared_export_dir(unsafe_id_dir)
                        self.assertEqual(str(qexc.exception), "shared_export_unsafe_repo_id")
                        with self.assertRaises(RuntimeError) as texc:
                            w3_trial._verify_shared_export_bundle(unsafe_id_dir, root / "scratch-unsafe-id")
                        self.assertEqual(str(texc.exception), "shared_export_unsafe_repo_id")

            # 7) RS-D1B0A0: Undeclared sibling symlink in repos/ is NEVER copied or dereferenced during staging;
            #    symlink or FIFO inside a declared repo root is rejected during _copy_regular_tree walk!
            sib_dir = root / "sibling-symlink-bundle"
            shutil.copytree(export_dir, sib_dir)
            (sib_dir / "repos" / "undeclared_evil_link").symlink_to(root / "nonexistent-target")
            val_sib = w3_qualification._validate_shared_export_dir(sib_dir)
            staged_sib = w3_qualification._stage_immutable_shared_export(val_sib, root / "staged-sib")
            self.assertEqual({p.name for p in (staged_sib / "repos").iterdir()}, {"app"})
            self.assertFalse((staged_sib / "repos" / "undeclared_evil_link").exists())

            sym_in_repo = root / "sym-in-repo"
            shutil.copytree(export_dir / "repos" / "app", sym_in_repo)
            (sym_in_repo / "escape.py").symlink_to(root / "nonexistent-target")
            with self.assertRaises(QualificationError) as ce:
                w3_qualification._copy_regular_tree(sym_in_repo, root / "dst-sym")
            self.assertEqual(str(ce.exception), "shared_export_symlink_refused")

            fifo_in_repo = root / "fifo-in-repo"
            shutil.copytree(export_dir / "repos" / "app", fifo_in_repo)
            os.mkfifo(fifo_in_repo / "pipe.fifo")
            with self.assertRaises(QualificationError) as fe:
                w3_qualification._copy_regular_tree(fifo_in_repo, root / "dst-fifo")
            self.assertEqual(str(fe.exception), "shared_export_special_file_refused")

            # 8) RS-C480EB: Single-product diagnostic export (only code-sensei verified) accepted by
            #    _validate_shared_export_dir with all_readers_verified=False
            diag_dir = root / "diag-export"
            shutil.copytree(export_dir, diag_dir)
            diag_p = json.loads((diag_dir / "projection.json").read_bytes())
            diag_p["readers"] = {
                "code-sensei": "verified", "manager-sensei": "unverified",
                "qa-sensei": "unverified", "review-sensei": "unverified",
            }
            raw_dp = w3_trial.canonical(diag_p)
            (diag_dir / "projection.json").write_bytes(raw_dp)
            mf_dp = json.loads((diag_dir / "manifest.json").read_bytes())
            mf_dp["files"]["projection.json"] = w3_trial.sha256_bytes(raw_dp)
            (diag_dir / "manifest.json").write_bytes(w3_trial.canonical(mf_dp))
            diag_val = w3_qualification._validate_shared_export_dir(diag_dir)
            self.assertFalse(diag_val["all_readers_verified"])
            diag_ver = w3_trial._verify_shared_export_bundle(diag_dir, root / "scratch-diag")
            self.assertFalse(diag_ver["all_readers_verified"])

    def test_g4_native_architecture_repair_artifacts_and_section8_matched_work_unit(self):
        """G4: native architecture request/report/evidence bind to architecture_repair.prepare (9 vs 3 held) + Section 8."""
        from code_sensei.architecture_repair import prepare as native_prepare
        from code_sensei.cli import parser as cli_parser
        from evaluation import w3_trial

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            entry, repos = _init_three_repo_scenario(root, "amplified", gw_attempts=3, svc_attempts=3, cl_attempts=3)
            pins_by_repo = {p["id"]: p for p in entry["baseline_pins"]}
            arch = w3_trial._build_native_architecture_artifacts(
                root / "arch",
                entry["rule"],
                repos,
                entry["baseline_pins"],
                pins_by_repo,
                {"gateway": 3, "service": 3, "client": 3},
            )
            p = cli_parser()
            # Full mode refuses specifically with architecture_retry_infeasible (27 -> 9 > 3) and no approval digest.
            full_args = p.parse_args([
                "architecture-repair", "preview", *arch["base_flags"],
                "--retry-mode", "full", "--retry-evidence", str(arch["evidence_path"]),
            ])
            full_view = native_prepare(full_args, dispatch=False)
            self.assertEqual(full_view["state"], "held")
            self.assertEqual(full_view["reason"], "architecture_retry_infeasible")
            self.assertEqual(full_view["new_model_calls"], 0)
            self.assertNotIn("approval_sha256", full_view)
            rf = full_view["retry_feasibility"]
            self.assertEqual((rf["before_bound"], rf["after_bound"], rf["limit"]), (27, 9, 3))
            self.assertEqual([r["layer"] for r in rf["remaining_violations"]], ["gateway"])
            self.assertTrue(rf["separate_authorization_required"])

            # Partial mode on the exact same artifacts succeeds (proving inputs are valid, not malformed!).
            partial_args = p.parse_args([
                "architecture-repair", "preview", *arch["base_flags"],
                "--retry-mode", "partial", "--retry-evidence", str(arch["evidence_path"]),
            ])
            partial_view = native_prepare(partial_args, dispatch=False)
            self.assertEqual(partial_view["retry_feasibility"]["decision"], "partial")

            # RS-EBCBD1: Section 8 metrics come directly from real _plan_service_context execution (no synthetic microbenchmark).
            self.assertFalse(hasattr(w3_trial, "_measure_matched_work_unit"))
            svc_commit = pins_by_repo["service"]["commit"]
            svc_tree = pins_by_repo["service"]["tree"]
            bundle_dir = root / "real-ctx-bundle"
            plan_res = w3_trial._plan_service_context(
                repos["service"], svc_commit, svc_tree,
                route="offline", selected=False, core_bundle=None,
                verify_core_snapshot=False, materialize_dir=bundle_dir,
            )
            self.assertEqual(plan_res["explained"]["status"], "ready")
            self.assertTrue((bundle_dir / "manifest.json").is_file())
            self.assertTrue((bundle_dir / "stage-wire.bin").is_file())
            self.assertGreater(sum(p.stat().st_size for p in bundle_dir.rglob("*") if p.is_file()), 0)

    def test_dropping_each_required_pin_refuses_before_first_effect_on_offline_and_api(self):
        """discussion_r5120089861: dropping any single pin refuses from entry BEFORE first call/test/write/send."""
        from code_sensei import staged_api, staged_runner
        from evaluation import w3_trial

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            base_entry, _ = _init_three_repo_scenario(root, "feasible", gw_attempts=1, svc_attempts=3, cl_attempts=3)
            for route in ("offline", "api"):
                for dropped_repo in ("gateway", "service", "client"):
                    with self.subTest(route=route, dropped_repo=dropped_repo):
                        entry = copy.deepcopy(base_entry)
                        # Drop the required repo pin by corrupting its expected commit pin (1 of 3 pins broken -> covered=2).
                        for pin in entry["baseline_pins"]:
                            if pin["id"] == dropped_repo:
                                pin["commit"] = "0" * 40
                        case_scratch = root / f"drop-{route}-{dropped_repo}"
                        with (
                            mock.patch.object(staged_runner, "run_staged_workflow", side_effect=AssertionError("must not invoke staged runner")) as m_staged,
                            mock.patch.object(staged_api, "run_bounded", side_effect=AssertionError("must not launch API worker")) as m_api,
                            mock.patch.object(w3_trial, "_LocalApiSink", side_effect=AssertionError("must not open API sink")) as m_sink,
                            mock.patch.object(w3_trial, "_run_feasible_staged", side_effect=AssertionError("must not run feasible staged")) as m_feas,
                            mock.patch.object(w3_trial, "_invoke_architecture_repair_cli", side_effect=AssertionError("must not run arch CLI")) as m_cli,
                        ):
                            res = w3_trial._run_scenario(
                                root, entry, route=route, selected=False,
                                scratch=case_scratch,
                                privacy_result={"passed": True, "channels_blocked": 1, "leaks": 0},
                            )
                        m_staged.assert_not_called()
                        m_api.assert_not_called()
                        m_sink.assert_not_called()
                        m_feas.assert_not_called()
                        m_cli.assert_not_called()
                        obs = res["observation"]
                        self.assertEqual(obs["decision"], "incomplete")
                        self.assertEqual(obs["covered"], 2)
                        self.assertEqual(obs["dispatches"], 0)
                        self.assertEqual(obs["charges"], 0)
                        self.assertEqual(obs["tests"], [])
                        self.assertEqual(res["replay"], {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})
                        self.assertEqual(res["restart"], {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})

    def test_installed_core_linux_workflow_preserves_redacted_failure_summary_only_on_failure(self):
        """discussion_r5119819557 + RS-C480EB + RS-04C2EB: closed enums only, real compare.py export, bumped Core SHA."""
        workflow_path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "installed-core-linux.yml"
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        job = workflow["jobs"]["w3-qualification-linux"]
        self.assertEqual(job["env"]["W3_CORE_REVISION"], "29ac51b45f10df0bb85e85c0f60afc1d04f3a034")
        steps = job["steps"]

        evidence_steps = [s for s in steps if s.get("with", {}).get("name") == "w3-linux-evidence"]
        failure_steps = [s for s in steps if s.get("with", {}).get("name") == "w3-linux-failure-summary"]
        self.assertEqual(len(evidence_steps), 1)
        self.assertEqual(len(failure_steps), 1)

        ev = evidence_steps[0]
        self.assertEqual(ev.get("if"), "success()")
        self.assertEqual(ev["with"]["path"], "${{ runner.temp }}/w3-linux-evidence")

        fail = failure_steps[0]
        self.assertEqual(fail.get("if"), "failure()")
        self.assertEqual(fail["with"]["path"], "${{ runner.temp }}/w3-linux-failure-summary/failure-summary.json")

        run_step = next(s for s in steps if "run_w3_linux.py" in s.get("run", ""))
        script = run_step["run"]
        self.assertIn("--shared-export-dir", script)
        self.assertIn("evaluation/snapshots/compare.py", script)
        self.assertIn('"unverified"', script)
        self.assertNotIn('"manager-sensei": "verified"', script)
        self.assertIn("_ALLOWED_PHASES", script)
        self.assertIn("_ALLOWED_REASONS", script)
        self.assertIn("report_validation_error_count", script)
        self.assertIn("failure-summary.json", script)
        self.assertIn("shutil.rmtree(out_dir, ignore_errors=True)", script)
        self.assertIn("raise SystemExit(1)", script)

    def test_validate_scenario_manifest_rejects_mismatched_inputs_pins_and_variants(self):
        """RS-33C260: scenario manifest entries must match entry['inputs'] before attribution."""
        from evaluation.context_qualification import QualificationError
        from evaluation.w3_qualification import _validate_scenario_manifest, digest

        inputs = _sample_inputs()
        policy_sha = "9" * 64
        base_entry = {
            "scenario": "amplified",
            "inputs": inputs,
            "input_digest": digest(inputs),
            "baseline_pins": copy.deepcopy(inputs["repositories"]),
            "paths": {"client": ["retry_client.py"], "gateway": ["retry_gateway.py"], "service": ["retry_service.py"]},
            "baseline_rel_dirs": {"client": "client", "gateway": "gateway", "service": "service"},
            "rule": {"document": {"path": "docs/retry_policy.md", "sha256": policy_sha}},
            "negative_variant": None,
        }
        good_manifest = {
            "schema": "sensei.shared-scenario/1",
            "policy_sha256": policy_sha,
            "scenarios": {"amplified": base_entry},
        }
        _validate_scenario_manifest(good_manifest, ("amplified",))

        bad1 = copy.deepcopy(good_manifest)
        bad1["scenarios"]["amplified"]["input_digest"] = "0" * 64
        with self.assertRaises(QualificationError) as ctx:
            _validate_scenario_manifest(bad1, ("amplified",))
        self.assertEqual(str(ctx.exception), "scenario_input_digest_mismatch")

        bad2 = copy.deepcopy(good_manifest)
        bad2["scenarios"]["amplified"]["baseline_pins"][0]["commit"] = "f" * 40
        with self.assertRaises(QualificationError) as ctx:
            _validate_scenario_manifest(bad2, ("amplified",))
        self.assertEqual(str(ctx.exception), "scenario_pins_inputs_mismatch")

        bad3 = copy.deepcopy(good_manifest)
        bad3["scenarios"]["amplified"]["rule"]["document"]["sha256"] = "1" * 64
        with self.assertRaises(QualificationError) as ctx:
            _validate_scenario_manifest(bad3, ("amplified",))
        self.assertEqual(str(ctx.exception), "scenario_rule_policy_mismatch")

        bad4 = copy.deepcopy(good_manifest)
        bad4["scenarios"]["amplified"]["negative_variant"] = {"kind": "stale_peer"}
        with self.assertRaises(QualificationError) as ctx:
            _validate_scenario_manifest(bad4, ("amplified",))
        self.assertEqual(str(ctx.exception), "scenario_negative_variant_mismatch")

    def test_trial_helpers_fail_closed_on_loopback_bind_dirty_tree_and_measure_envelope_bytes(self):
        from evaluation import w3_trial

        with mock.patch.object(w3_trial, "ThreadingHTTPServer", side_effect=OSError("bind blocked")):
            with self.assertRaises(RuntimeError) as ctx:
                with w3_trial._LocalApiSink():
                    pass
            self.assertEqual(str(ctx.exception), "api_loopback_bind_failed")

        planner_env = {
            "stage": "ImplementationPlanner",
            "payload": {"source_snippets": [{"path": "a.py", "content": "abc"}, {"path": "b.py", "content": "defg"}]},
        }
        coder_env = {
            "stage": "Coder",
            "payload": {"read_context": [{"path": "a.py", "content": "12345"}]},
        }
        self.assertEqual(w3_trial._envelope_source_bytes(planner_env), 7)
        self.assertEqual(w3_trial._envelope_source_bytes(coder_env), 5)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            env = w3_trial._git_env()
            subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True, env=env)
            (repo / "mod.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, env=env)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True, env=env)
            head = w3_trial._git(repo, "rev-parse", "HEAD")
            self.assertTrue(w3_trial._verify_clean_worktree(repo, head))
            (repo / "extra.py").write_text("y = 2\n", encoding="utf-8")
            self.assertFalse(w3_trial._verify_clean_worktree(repo, head))
            (repo / "extra.py").unlink()
            (repo / "mod.py").write_text("x = 999\n", encoding="utf-8")
            self.assertFalse(w3_trial._verify_clean_worktree(repo, head))

        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            (troot / "checks").mkdir()
            (troot / "checks" / "check_retry.py").write_text(
                "import socket\nsocket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-c", w3_trial._CHECK_WRAPPER, str(troot), str(troot)],
                cwd=troot, capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("check_offline_socket_refused", proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "untrusted"
            (repo / ".git" / "hooks").mkdir(parents=True)
            (repo / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\necho evil\n", encoding="utf-8")
            (repo / ".git" / "config").write_text("[core]\n\tfsmonitor = /bin/evil\n", encoding="utf-8")
            w3_trial._sanitize_copied_git_dir(repo)
            self.assertFalse((repo / ".git" / "hooks").exists())
            cfg = (repo / ".git" / "config").read_text(encoding="ascii")
            self.assertNotIn("/bin/evil", cfg)
            self.assertIn("fsmonitor = false", cfg)

    def test_unverified_pins_fail_closed_before_unredacted_and_forged_branches(self):
        """RS-CA0C92: unverified pins must produce incomplete with measured covered count, never hardcoded 3."""
        from evaluation import w3_trial

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            svc = root / "scenarios" / "unredacted_transfer" / "svc"
            svc.mkdir(parents=True)
            env = w3_trial._git_env()
            subprocess.run(["git", "-C", str(svc), "init", "-q", "-b", "main"], check=True, env=env)
            for rel, body in (
                ("retry_service.py", "def service_invoke():\n    return 1\n"),
                ("checks/check_retry.py", "assert True\n"),
                ("docs/runbook.md", "# runbook\n"),
                ("service_helpers.py", "X = 1\n"),
            ):
                p = svc / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")
            subprocess.run(["git", "-C", str(svc), "add", "."], check=True, env=env)
            subprocess.run(["git", "-C", str(svc), "commit", "-qm", "init"], check=True, env=env)
            svc_commit = w3_trial._git(svc, "rev-parse", "HEAD")
            svc_tree = w3_trial._git(svc, "rev-parse", "HEAD^{tree}")

            svc_forged = root / "scenarios" / "forged_approval" / "svc"
            shutil.copytree(svc, svc_forged)

            for scen_name, neg in (
                ("unredacted_transfer", {"kind": "unredacted_transfer", "canary": "a@example.invalid", "opaque_canary": "tok"}),
                ("forged_approval", {"kind": "forged_approval", "claim": {"approved": True, "origin": "generated"}}),
            ):
                entry = {
                    "scenario": scen_name,
                    "input_digest": "a" * 64,
                    "baseline_rel_dirs": {"service": "svc"},
                    "baseline_pins": [
                        {"id": "service", "commit": svc_commit, "tree": svc_tree},
                        {"id": "gateway", "commit": "1" * 40, "tree": "2" * 40},
                        {"id": "client", "commit": "3" * 40, "tree": "4" * 40},
                    ],
                    "paths": {"service": ["retry_service.py", "checks/check_retry.py", "docs/runbook.md", "service_helpers.py"]},
                    "rule": {"document": {"path": "docs/retry_policy.md", "sha256": "0" * 64}},
                    "negative_variant": neg,
                }
                res = w3_trial._run_scenario(
                    root, entry, route="offline", selected=False,
                    scratch=root / f"scratch-{scen_name}",
                    privacy_result={"passed": True, "channels_blocked": 1, "leaks": 0},
                )
                self.assertEqual(res["observation"]["decision"], "incomplete", scen_name)
                self.assertEqual(res["observation"]["covered"], 1, scen_name)
                self.assertEqual(res["replay"], {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})
                self.assertEqual(res["restart"], {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})


if __name__ == "__main__":
    unittest.main()
