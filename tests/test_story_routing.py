"""Acceptance tests for Code #99 bounded story model and harness routing."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import uuid
from pathlib import Path

from jsonschema import Draft202012Validator

from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store
from code_sensei.story_routing import (
    POLICY_SCHEMA,
    ROUTING_SCHEMA,
    _load_routes_snapshot,
    _norm_rel,
    _schema,
    _verify_and_extract_changes,
    begin_attempt,
    freeze_candidate,
    read_story_routing,
    reconcile_dispatch,
    record_outcome,
    select_route,
    story_routing_policy,
)
from code_sensei.validation import canonical_bytes


class _UncertainDispatchError(RuntimeError):
    def __init__(self, message: str, *, dispatch_sha256: str | None = None) -> None:
        super().__init__(message)
        self.dispatch_sha256 = dispatch_sha256


def _run_offline_double(store: Store, begin_request: dict, runner) -> dict:
    """Test-only offline provider double helper driving begin_attempt + record_outcome."""
    begun = begin_attempt(store, begin_request)
    if begun.get("replayed"):
        return begun
    attempt_id = begun["attempt_id"]
    attempt = next(a for a in begun["attempts"] if a["attempt_id"] == attempt_id)
    try:
        response = runner(attempt)
    except Exception as exc:
        outcome_req: dict = {"run_id": begun["run_id"], "attempt_id": attempt_id, "outcome": "unknown", "hold_reason": "Provider raised an uncertain failure."}
        dispatch_sha = getattr(exc, "dispatch_sha256", None)
        if dispatch_sha:
            outcome_req["dispatch_sha256"] = dispatch_sha
        return record_outcome(store, outcome_req)
    req = {"run_id": begun["run_id"], "attempt_id": attempt_id, "outcome": response["outcome"]}
    for key in ("actual_cost_units", "cessation_evidence_sha256", "dispatch_sha256", "result_sha256", "hold_reason"):
        if response.get(key) is not None:
            req[key] = response[key]
    return record_outcome(store, req)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _blob(store: Store, data: bytes) -> str:
    return store.put_blob(data, media_type="application/octet-stream")["sha256"]


def _git(repo: Path, *args: str) -> str:
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
        "GIT_AUTHOR_NAME": "Route Test", "GIT_AUTHOR_EMAIL": "route@example.invalid",
        "GIT_COMMITTER_NAME": "Route Test", "GIT_COMMITTER_EMAIL": "route@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-20T00:00:00+00:00", "GIT_COMMITTER_DATE": "2026-12-20T00:00:00+00:00",
    }
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, env=env).stdout.strip()


def _init_repo(root: Path, name: str = "repo") -> tuple[Path, str]:
    repo = root / name
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _commit_file(repo: Path, rel: str, content: str, msg: str = "impl") -> tuple[str, str]:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _git(repo, "add", rel)
    _git(repo, "commit", "-m", msg)
    commit = _git(repo, "rev-parse", "HEAD")
    return commit, _git(repo, "rev-parse", f"{commit}^{{tree}}")


def _route(route_id: str, *, model: str = "model-a", harness: str = "harness-a", route_mode: str = "deterministic_local", qualified: bool = True, health: str = "healthy", expected_effectiveness: int = 700, measured_cost_units: int | None = 100, estimated_cost_units: int = 120) -> dict:
    return {
        "route_id": route_id, "provider": "fixture-provider", "model": model, "harness": harness,
        "profile_id": f"profile-{route_id}", "route_mode": route_mode, "qualified": qualified, "health": health,
        "capabilities": ["code_edit", "unit_test"], "data_policy_tags": ["local_only", "no_external_egress"],
        "expected_effectiveness": expected_effectiveness, "measured_cost_units": measured_cost_units,
        "estimated_cost_units": estimated_cost_units,
    }


def _default_routes() -> list[dict]:
    return [
        _route("fast-local", model="small-fast-v1", harness="local-fast", expected_effectiveness=650, measured_cost_units=100, estimated_cost_units=110),
        _route("est-only-cheap", model="est-v1", harness="local-est", expected_effectiveness=650, measured_cost_units=None, estimated_cost_units=100),
        _route("deep-local", model="large-reasoner-v1", harness="local-deep", expected_effectiveness=920, measured_cost_units=500, estimated_cost_units=520),
        _route("degraded-ultra", model="ultra-v1", harness="local-ultra", health="degraded", expected_effectiveness=990, measured_cost_units=400, estimated_cost_units=400),
        _route("unqualified-route", model="experimental-v0", harness="local-exp", qualified=False, expected_effectiveness=999, measured_cost_units=10, estimated_cost_units=10),
    ]


def _select_req(repo: Path, base: str, *, run_id: str, op_key: str, complexity: str = "simple", max_cost_units: int = 1000, max_attempts: int = 2, **extra) -> dict:
    req = {
        "run_id": run_id, "operation_key": op_key, "workflow_id": "wf-99", "story_id": "S-99", "story_revision": 1,
        "task_id": "task-99", "repository": str(repo.resolve()), "base_commit": base,
        "criteria": ["C-bounded-edit", "C-tests-pass"], "permitted_write_scope": ["src/app.py", "src/helper.py"],
        "permitted_effects": ["write_allowed_paths", "local_test"], "required_capabilities": ["code_edit", "unit_test"],
        "data_restrictions": ["local_only"], "task_complexity": complexity,
        "budget": {"max_cost_units": max_cost_units, "max_attempts": max_attempts},
        "escalation_policy": {"permitted": True, "max_escalations": 1, "allowed_route_ids": ["deep-local"], "require_known_cessation": True, "require_fresh_authorization": True},
        "routes": _default_routes(), "evidence_mode": "fixture", "allow_live_routes": False,
    }
    req.update(extra)
    return req


def _begin_req(run_id: str, op_key: str, route_id: str, *, auth_ref: str = "auth-1", reserved_cost_units: int = 120, is_escalation: bool = False, escalation_reason: str | None = None, **extra) -> dict:
    req = {
        "run_id": run_id, "operation_key": op_key, "authorization_ref": auth_ref, "route_id": route_id,
        "permitted_write_scope": ["src/app.py", "src/helper.py"],
        "permitted_effects": ["write_allowed_paths", "local_test"], "data_restrictions": ["local_only"],
        "reserved_cost_units": reserved_cost_units, "is_escalation": is_escalation,
    }
    if escalation_reason is not None:
        req["escalation_reason"] = escalation_reason
    req.update(extra)
    return req


class StoryRoutingTests(unittest.TestCase):
    def test_simple_story_prefers_cost_effective_measured_healthy_route(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            try:
                run_id = str(uuid.uuid4())
                selected = select_route(store, _select_req(repo, base, run_id=run_id, op_key="sel-simple"))
                self.assertEqual((selected["schema"], selected["state"], selected["publication"]), (ROUTING_SCHEMA, "selected", None))
                self.assertFalse(selected["independently_verified"] or selected["default_mode_changed"])
                self.assertEqual((selected["selected_route"]["route_id"], selected["selected_route"]["cost_basis"]), ("fast-local", "measured"))
                unqual = next(r for r in selected["selection_ranking"] if r["route_id"] == "unqualified-route")
                self.assertFalse(unqual["eligible"])
                self.assertIn("unqualified", unqual["disqualification_reasons"])
                replayed = select_route(store, _select_req(repo, base, run_id=run_id, op_key="sel-simple"))
                self.assertTrue(replayed["replayed"])
                self.assertEqual(replayed["selection_sha256"], selected["selection_sha256"])
            finally:
                store.close()

    def test_complex_story_selects_highest_effectiveness_healthy_route_within_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            try:
                sel_hi = select_route(store, _select_req(repo, base, run_id=str(uuid.uuid4()), op_key="sel-hi", complexity="complex", max_cost_units=1000))
                self.assertEqual((sel_hi["selected_route"]["route_id"], sel_hi["selected_route"]["health"]), ("deep-local", "healthy"))
                sel_mid = select_route(store, _select_req(repo, base, run_id=str(uuid.uuid4()), op_key="sel-mid", complexity="complex", max_cost_units=450))
                self.assertEqual(sel_mid["selected_route"]["route_id"], "fast-local")
                deep_entry = next(r for r in sel_mid["selection_ranking"] if r["route_id"] == "deep-local")
                self.assertIn("exceeds_cost_budget", deep_entry["disqualification_reasons"])
                sel_deg = select_route(store, _select_req(repo, base, run_id=str(uuid.uuid4()), op_key="sel-deg", complexity="complex", max_cost_units=450, min_expected_effectiveness=800))
                self.assertEqual(sel_deg["selected_route"]["route_id"], "degraded-ultra")
            finally:
                store.close()

    def test_bounded_escalation_requires_cessation_fresh_auth_and_zero_broadening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            commit, tree = _commit_file(repo, "src/app.py", "VALUE = 2\n")
            store = Store(root / "state")
            try:
                run_id = str(uuid.uuid4())
                sel = select_route(store, _select_req(repo, base, run_id=run_id, op_key="sel-esc", max_cost_units=700))
                for label, overrides, code in (
                    ("scope", {"permitted_write_scope": ["src/app.py", "secrets/key.txt"]}, "scope_broadening_forbidden"),
                    ("perm", {"permitted_effects": ["write_allowed_paths", "network_egress"]}, "permission_broadening_forbidden"),
                    ("data", {"data_restrictions": []}, "data_access_broadening_forbidden"),
                ):
                    with self.assertRaises(CodeSenseiError) as err:
                        begin_attempt(store, _begin_req(run_id, f"bad-{label}", "fast-local", **overrides))
                    self.assertEqual(err.exception.code, code)

                calls: list[dict] = []
                def failing_double(packet: dict) -> dict:
                    calls.append(packet)
                    return {"outcome": "ceased_failed", "actual_cost_units": 100, "dispatch_sha256": _blob(store, b"d1"), "cessation_evidence_sha256": _blob(store, b"c1")}

                after_1 = _run_offline_double(store, _begin_req(run_id, "att-1", "fast-local", auth_ref="auth-1"), failing_double)
                self.assertEqual((after_1["state"], after_1["budget"]["spent_cost_units"]), ("ceased", 100))
                a1_id = after_1["attempts"][0]["attempt_id"]

                for label, kwargs, code in (
                    ("stale-auth", {"route_id": "deep-local", "auth_ref": "auth-1", "reserved_cost_units": 500}, "fresh_authorization_required"),
                    ("bad-route", {"route_id": "degraded-ultra", "auth_ref": "auth-2", "reserved_cost_units": 400}, "escalation_route_unauthorized"),
                    ("over-budget", {"route_id": "deep-local", "auth_ref": "auth-2", "reserved_cost_units": 650}, "cost_budget_exceeded"),
                ):
                    with self.assertRaises(CodeSenseiError) as err:
                        begin_attempt(store, _begin_req(run_id, f"bad-{label}", is_escalation=True, escalation_reason="retry", **kwargs))
                    self.assertEqual(err.exception.code, code)

                def succeeding_double(packet: dict) -> dict:
                    calls.append(packet)
                    return {"outcome": "completed", "actual_cost_units": 480, "dispatch_sha256": _blob(store, b"d2"), "result_sha256": _blob(store, b"r2"), "cessation_evidence_sha256": _blob(store, b"c2")}

                after_2 = _run_offline_double(store, _begin_req(run_id, "att-2", "deep-local", auth_ref="auth-2", reserved_cost_units=500, permitted_write_scope=["src/app.py"], permitted_effects=[], is_escalation=True, escalation_reason="fast route failed"), succeeding_double)
                a2_id = after_2["attempts"][1]["attempt_id"]
                self.assertEqual((after_2["state"], after_2["budget"]["spent_cost_units"], len(calls)), ("attempt_completed", 580, 2))
                self.assertEqual(after_2["attempts"][1]["parent_attempt_id"], a1_id)

                bad_freeze_req = {"run_id": run_id, "operation_key": "freeze-bad-p", "attempt_id": a2_id, "commit": commit, "proposal_sha256": _sha(b"wrong-proposal"), "developer_check_results": [{"check_id": "CHK-unit", "passed": True, "evidence_sha256": _sha(b"chk-esc"), "run_id": run_id, "commit": commit, "tree": tree}]}
                with self.assertRaises(CodeSenseiError) as e_pm:
                    freeze_candidate(store, bad_freeze_req)
                self.assertEqual(e_pm.exception.code, "proposal_digest_mismatch")

                freeze_req = {"run_id": run_id, "operation_key": "freeze-esc", "attempt_id": a2_id, "commit": commit, "proposal_sha256": _sha(b"r2"), "developer_check_results": [{"check_id": "CHK-unit", "passed": True, "evidence_sha256": _sha(b"chk-esc"), "run_id": run_id, "commit": commit, "tree": tree}]}
                frozen = freeze_candidate(store, freeze_req)
                cand = frozen["candidate"]
                self.assertEqual((frozen["state"], frozen["publication"], frozen["independently_verified"]), ("candidate_frozen", None, False))
                self.assertTrue(cand["review_required"] and cand["qa_required"])
                self.assertNotEqual(cand["proposal_sha256"], cand["diff_sha256"])
                self.assertEqual(cand["provenance"]["escalation_chain"], [a1_id, a2_id])
                self.assertEqual((cand["provenance"]["route_id"], cand["provenance"]["total_cost_units"], cand["provenance"]["total_attempts"]), ("deep-local", 580, 2))
                self.assertEqual(cand["provenance"]["eligibility_inputs_sha256"], sel["eligibility_inputs_sha256"])
                rep = freeze_candidate(store, freeze_req)
                self.assertTrue(rep["replayed"])
                self.assertEqual(rep["candidate"]["frozen_sha256"], cand["frozen_sha256"])
            finally:
                store.close()

    def test_refusal_matrix_with_zero_dispatches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            esc = {"permitted": False, "max_escalations": 0, "allowed_route_ids": [], "require_known_cessation": True, "require_fresh_authorization": True}
            try:
                for label, overrides, expected in (
                    ("cap", {"required_capabilities": ["formal_proof"]}, "missing_capabilities"),
                    ("data", {"data_restrictions": ["air_gapped"]}, "data_restriction_violated"),
                    ("budget", {"max_cost_units": 50}, "exceeds_cost_budget"),
                    ("floor", {"min_expected_effectiveness": 995}, "below_effectiveness_floor"),
                    ("unavail", {"routes": [_route("down", health="unavailable")]}, "route_unavailable"),
                    ("live", {"routes": [_route("live-1", route_mode="live_provider")]}, "live_provider_not_enabled"),
                ):
                    run_id = str(uuid.uuid4())
                    with self.assertRaises(CodeSenseiError) as err:
                        select_route(store, _select_req(repo, base, run_id=run_id, op_key=f"ref-{label}", escalation_policy=esc, **overrides))
                    self.assertEqual(err.exception.code, "no_qualified_route")
                    rec = read_story_routing(store, run_id=run_id)
                    self.assertEqual((rec["state"], rec["selected_route"], rec["refusal"]["dispatches_attempted"], rec["attempts"]), ("refused", None, 0, []))
                    self.assertIn(expected, rec["refusal"]["reasons"])
            finally:
                store.close()

    def test_unknown_dispatch_hold_reconcile_and_crash_resume_no_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            state_dir, run_id = root / "state", str(uuid.uuid4())
            store = Store(state_dir)
            try:
                sel = select_route(store, _select_req(repo, base, run_id=run_id, op_key="sel-unk", max_cost_units=800))
                def boom(_packet: dict) -> dict:
                    raise _UncertainDispatchError("simulated drop", dispatch_sha256=_blob(store, b"disp-u1"))
                held = _run_offline_double(store, _begin_req(run_id, "att-u1", "fast-local", auth_ref="auth-u1"), boom)
                a1_id = held["attempts"][0]["attempt_id"]
                self.assertEqual((held["state"], held["hold"]["reconciled"], held["hold"]["dispatch_sha256"]), ("held_unknown", False, _sha(b"disp-u1")))
                with self.assertRaises(CodeSenseiError) as err:
                    begin_attempt(store, _begin_req(run_id, "att-u2", "deep-local", auth_ref="auth-u2", reserved_cost_units=500, is_escalation=True, escalation_reason="held"))
                self.assertEqual(err.exception.code, "unknown_dispatch_held")
            finally:
                store.close()

            reopened = Store(state_dir)
            try:
                recovered = read_story_routing(reopened, run_id=run_id)
                self.assertEqual((recovered["state"], recovered["selection_sha256"]), ("held_unknown", sel["selection_sha256"]))
                reinvoke = 0
                def never_called(_p: dict) -> dict:
                    nonlocal reinvoke
                    reinvoke += 1
                    return {"outcome": "unknown"}
                replayed = _run_offline_double(reopened, _begin_req(run_id, "att-u1", "fast-local", auth_ref="auth-u1"), never_called)
                self.assertTrue(replayed["replayed"])
                self.assertEqual((reinvoke, len(replayed["attempts"])), (0, 1))
                reconciled = reconcile_dispatch(reopened, {"run_id": run_id, "operation_key": "rec-u1", "attempt_id": a1_id, "resolution": "confirmed_ceased_failed", "cessation_evidence_sha256": _blob(reopened, b"proof"), "actual_cost_units": 80})
                self.assertEqual((reconciled["state"], reconciled["hold"]["reconciled"], reconciled["budget"]["spent_cost_units"]), ("ceased", True, 80))
                escalated = begin_attempt(reopened, _begin_req(run_id, "att-u2", "deep-local", auth_ref="auth-u2", reserved_cost_units=500, is_escalation=True, escalation_reason="after reconcile"))
                self.assertEqual((escalated["state"], len(escalated["attempts"])), ("dispatched", 2))
                with self.assertRaises(CodeSenseiError) as e_dup:
                    record_outcome(reopened, {"run_id": run_id, "attempt_id": a1_id, "outcome": "completed", "dispatch_sha256": _blob(reopened, b"d"), "result_sha256": _blob(reopened, b"r"), "cessation_evidence_sha256": _blob(reopened, b"c")})
                self.assertEqual(e_dup.exception.code, "story_routing_conflict")
            finally:
                reopened.close()

    def test_freeze_rejects_unauthorized_edit_and_cli_round_trip(self) -> None:
        pol = story_routing_policy()
        self.assertEqual((pol["schema"], pol["profile"]), (POLICY_SCHEMA, ROUTING_SCHEMA))
        self.assertFalse(pol["new_providers_enabled"] or pol["default_mode_changed"] or pol["automatic_publication"])
        p_out = subprocess.run([sys.executable, "-m", "code_sensei", "story-routing-policy", "--json"], capture_output=True, text=True, check=False)
        self.assertEqual(p_out.returncode, 0, p_out.stderr or p_out.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            bad_commit, bad_tree = _commit_file(repo, "outside/bad.py", "X = 1\n")
            run_id, state = str(uuid.uuid4()), root / "state"
            def run_cli(phase: str, flag: str, val: str, expect: int = 0) -> dict:
                proc = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "story-routing", phase, flag, val, "--json"], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, expect, proc.stderr or proc.stdout)
                return json.loads(proc.stdout)
            state_store = Store(state)
            try:
                d_sha, r_sha, c_sha = _blob(state_store, b"d"), _blob(state_store, b"r"), _blob(state_store, b"c")
            finally:
                state_store.close()
            sel_p, beg_p, out_p, frz_p = root / "s.json", root / "b.json", root / "o.json", root / "f.json"
            sel_p.write_bytes(canonical_bytes(_select_req(repo, base, run_id=run_id, op_key="cli-s")))
            beg_p.write_bytes(canonical_bytes(_begin_req(run_id, "cli-b", "fast-local", auth_ref="cli-a1", reserved_cost_units=100)))
            run_cli("select", "--request", str(sel_p))
            att_id = run_cli("begin-attempt", "--request", str(beg_p))["data"]["attempt_id"]
            out_p.write_bytes(canonical_bytes({"run_id": run_id, "attempt_id": att_id, "outcome": "completed", "actual_cost_units": 90, "dispatch_sha256": d_sha, "result_sha256": r_sha, "cessation_evidence_sha256": c_sha}))
            run_cli("record-outcome", "--request", str(out_p))
            frz_p.write_bytes(canonical_bytes({"run_id": run_id, "operation_key": "cli-f", "attempt_id": att_id, "commit": bad_commit, "proposal_sha256": r_sha, "developer_check_results": [{"check_id": "CHK-unit", "passed": True, "evidence_sha256": _sha(b"chk"), "run_id": run_id, "commit": bad_commit, "tree": bad_tree}]}))
            self.assertEqual(run_cli("freeze", "--request", str(frz_p), expect=3)["errors"][0]["code"], "unauthorized_edit")
            self.assertEqual(run_cli("read", "--run-id", run_id)["data"]["state"], "attempt_completed")

    def test_reconcile_then_freeze_malformed_diff_schema_and_concurrent_begin(self) -> None:
        # Verify tightened permitted_write_scope pattern rejects traversal/dot paths in schema.
        scope_item = _schema()["properties"]["permitted_write_scope"]["items"]
        validator = Draft202012Validator(scope_item)
        for good in ("src/app.py", "src/a.b.py", "src/foo..bar.py"):
            self.assertTrue(validator.is_valid(good), good)
        for bad in (".", "./", "./a.py", "a/../b", "../x", "/abs", "a/./b", "a\\b"):
            self.assertFalse(validator.is_valid(bad), bad)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            commit, tree = _commit_file(repo, "src/app.py", "VALUE = 3\n")
            # Malformed git diff --name-status output must fail with typed candidate_diff_failed.
            with mock.patch("code_sensei.story_routing.git") as m_git:
                m_git.side_effect = [commit, base, tree, b"diff", b"M\x00src/app.py\x00M\x00"]
                with self.assertRaises(CodeSenseiError) as e_mal:
                    _verify_and_extract_changes(str(repo), base, commit, ["src/app.py"])
                self.assertEqual(e_mal.exception.code, "candidate_diff_failed")

            # Path injection characters rejected by _norm_rel.
            for bad_rel in ("-opt", "src/a:b", "src/*.py", "src/a?b", "src/a\nb", "src/[a].py"):
                with self.assertRaises(CodeSenseiError) as e_path:
                    _norm_rel(bad_rel)
                self.assertEqual(e_path.exception.code, "story_routing_invalid")

            # Reconcile confirmed_completed -> freeze must match result_sha256 == proposal_sha256.
            store = Store(root / "state")
            try:
                # Tampered routes snapshot returns typed story_routing_corrupt (no KeyError).
                bad_snap = _blob(store, canonical_bytes({"routes": [{"route_id": "incomplete"}]}))
                with self.assertRaises(CodeSenseiError) as e_corrupt:
                    _load_routes_snapshot(store, bad_snap)
                self.assertEqual(e_corrupt.exception.code, "story_routing_corrupt")

                # Unresolvable evidence digest refused.
                r_miss = str(uuid.uuid4())
                select_route(store, _select_req(repo, base, run_id=r_miss, op_key="miss-sel"))
                a_miss = begin_attempt(store, _begin_req(r_miss, "miss-a1", "fast-local"))["attempt_id"]
                with self.assertRaises(CodeSenseiError) as e_ev:
                    record_outcome(store, {"run_id": r_miss, "attempt_id": a_miss, "outcome": "completed", "dispatch_sha256": "1" * 64, "result_sha256": "2" * 64, "cessation_evidence_sha256": "3" * 64})
                self.assertEqual(e_ev.exception.code, "evidence_blob_missing")

                # confirmed_completed without dispatch_sha256 refused.
                r_nodisp = str(uuid.uuid4())
                select_route(store, _select_req(repo, base, run_id=r_nodisp, op_key="nd-sel"))
                a_nd = begin_attempt(store, _begin_req(r_nodisp, "nd-a1", "fast-local"))["attempt_id"]
                record_outcome(store, {"run_id": r_nodisp, "attempt_id": a_nd, "outcome": "unknown"})
                with self.assertRaises(CodeSenseiError) as e_nd:
                    reconcile_dispatch(store, {"run_id": r_nodisp, "operation_key": "nd-r", "attempt_id": a_nd, "resolution": "confirmed_completed", "cessation_evidence_sha256": _blob(store, b"c-nd"), "result_sha256": _blob(store, b"r-nd")})
                self.assertEqual(e_nd.exception.code, "dispatch_evidence_missing")

                run_id = str(uuid.uuid4())
                select_route(store, _select_req(repo, base, run_id=run_id, op_key="rec-frz-sel"))
                held = _run_offline_double(store, _begin_req(run_id, "rec-frz-a1", "fast-local"), lambda _p: {"outcome": "unknown", "dispatch_sha256": _blob(store, b"d-rf")})
                a1_id = held["attempts"][0]["attempt_id"]
                c_rf, r_rf = _blob(store, b"c-rf"), _blob(store, b"r-rf")
                reconcile_dispatch(store, {"run_id": run_id, "operation_key": "rec-frz-r", "attempt_id": a1_id, "resolution": "confirmed_completed", "cessation_evidence_sha256": c_rf, "result_sha256": r_rf})
                chk = [{"check_id": "CHK-unit", "passed": True, "evidence_sha256": _sha(b"chk-rf"), "run_id": run_id, "commit": commit, "tree": tree}]
                with self.assertRaises(CodeSenseiError) as e_mis:
                    freeze_candidate(store, {"run_id": run_id, "operation_key": "frz-bad", "attempt_id": a1_id, "commit": commit, "proposal_sha256": _sha(b"other"), "developer_check_results": chk})
                self.assertEqual(e_mis.exception.code, "proposal_digest_mismatch")
                frozen = freeze_candidate(store, {"run_id": run_id, "operation_key": "frz-ok", "attempt_id": a1_id, "commit": commit, "proposal_sha256": r_rf, "developer_check_results": chk})
                self.assertEqual((frozen["state"], frozen["candidate"]["provenance"]["result_sha256"]), ("candidate_frozen", r_rf))

                # Concurrent begin_attempt race with distinct operation keys: strictly one wins.
                r_race = str(uuid.uuid4())
                select_route(store, _select_req(repo, base, run_id=r_race, op_key="race-sel"))
                barrier = threading.Barrier(2)
                outcomes: list[str] = []
                lock = threading.Lock()
                def worker(idx: int) -> None:
                    local = Store(root / "state")
                    try:
                        barrier.wait()
                        begin_attempt(local, _begin_req(r_race, f"race-op-{idx}", "fast-local", auth_ref=f"race-auth-{idx}"))
                        with lock:
                            outcomes.append("ok")
                    except CodeSenseiError as exc:
                        with lock:
                            outcomes.append(exc.code)
                    finally:
                        local.close()
                t1, t2 = threading.Thread(target=worker, args=(1,)), threading.Thread(target=worker, args=(2,))
                t1.start(); t2.start(); t1.join(); t2.join()
                self.assertEqual(outcomes.count("ok"), 1, outcomes)
                self.assertEqual(len(read_story_routing(store, run_id=r_race)["attempts"]), 1)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
