"""Acceptance tests for Code #99 bounded story model and harness routing."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store
from code_sensei.story_routing import (
    POLICY_SCHEMA,
    ROUTING_SCHEMA,
    begin_attempt,
    dispatch_attempt,
    freeze_candidate,
    read_story_routing,
    reconcile_dispatch,
    record_outcome,
    select_route,
    story_routing_policy,
)
from code_sensei.validation import canonical_bytes


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "GIT_AUTHOR_NAME": "Route Test",
            "GIT_AUTHOR_EMAIL": "route@example.invalid",
            "GIT_COMMITTER_NAME": "Route Test",
            "GIT_COMMITTER_EMAIL": "route@example.invalid",
            "GIT_AUTHOR_DATE": "2026-12-20T00:00:00+00:00",
            "GIT_COMMITTER_DATE": "2026-12-20T00:00:00+00:00",
        },
    ).stdout.strip()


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
    tree = _git(repo, "rev-parse", f"{commit}^{{tree}}")
    return commit, tree


def _route(
    route_id: str,
    *,
    provider: str = "fixture-provider",
    model: str = "model-a",
    harness: str = "harness-a",
    profile_id: str | None = None,
    route_mode: str = "deterministic_local",
    qualified: bool = True,
    health: str = "healthy",
    capabilities: list[str] | None = None,
    data_policy_tags: list[str] | None = None,
    expected_effectiveness: int = 700,
    measured_cost_units: int | None = 100,
    estimated_cost_units: int = 120,
) -> dict:
    return {
        "route_id": route_id,
        "provider": provider,
        "model": model,
        "harness": harness,
        "profile_id": profile_id or f"profile-{route_id}",
        "route_mode": route_mode,
        "qualified": qualified,
        "health": health,
        "capabilities": capabilities if capabilities is not None else ["code_edit", "unit_test"],
        "data_policy_tags": data_policy_tags if data_policy_tags is not None else ["local_only", "no_external_egress"],
        "expected_effectiveness": expected_effectiveness,
        "measured_cost_units": measured_cost_units,
        "estimated_cost_units": estimated_cost_units,
    }


def _default_routes() -> list[dict]:
    return [
        _route(
            "fast-local",
            model="small-fast-v1",
            harness="local-fast",
            expected_effectiveness=650,
            measured_cost_units=100,
            estimated_cost_units=110,
        ),
        _route(
            "est-only-cheap",
            model="est-v1",
            harness="local-est",
            expected_effectiveness=650,
            measured_cost_units=None,
            estimated_cost_units=100,
        ),
        _route(
            "deep-local",
            model="large-reasoner-v1",
            harness="local-deep",
            expected_effectiveness=920,
            measured_cost_units=500,
            estimated_cost_units=520,
        ),
        _route(
            "degraded-ultra",
            model="ultra-v1",
            harness="local-ultra",
            health="degraded",
            expected_effectiveness=990,
            measured_cost_units=400,
            estimated_cost_units=400,
        ),
        _route(
            "unqualified-route",
            model="experimental-v0",
            harness="local-exp",
            qualified=False,
            expected_effectiveness=999,
            measured_cost_units=10,
            estimated_cost_units=10,
        ),
    ]


def _select_req(
    repo: Path,
    base: str,
    *,
    run_id: str,
    op_key: str,
    complexity: str = "simple",
    max_cost_units: int = 1000,
    max_attempts: int = 2,
    required_capabilities: list[str] | None = None,
    data_restrictions: list[str] | None = None,
    escalation_policy: dict | None = None,
    routes: list[dict] | None = None,
    min_expected_effectiveness: int | None = None,
    allow_live_routes: bool = False,
) -> dict:
    req: dict = {
        "run_id": run_id,
        "operation_key": op_key,
        "workflow_id": "wf-99",
        "story_id": "S-99",
        "story_revision": 1,
        "task_id": "task-99",
        "repository": str(repo.resolve()),
        "base_commit": base,
        "criteria": ["C-bounded-edit", "C-tests-pass"],
        "permitted_write_scope": ["src/app.py", "src/helper.py"],
        "permitted_effects": ["write_allowed_paths", "local_test"],
        "required_capabilities": required_capabilities if required_capabilities is not None else ["code_edit", "unit_test"],
        "data_restrictions": data_restrictions if data_restrictions is not None else ["local_only"],
        "task_complexity": complexity,
        "budget": {"max_cost_units": max_cost_units, "max_attempts": max_attempts},
        "escalation_policy": escalation_policy if escalation_policy is not None else {
            "permitted": True,
            "max_escalations": 1,
            "allowed_route_ids": ["deep-local"],
            "require_known_cessation": True,
            "require_fresh_authorization": True,
        },
        "routes": routes if routes is not None else _default_routes(),
        "evidence_mode": "fixture",
        "allow_live_routes": allow_live_routes,
    }
    if min_expected_effectiveness is not None:
        req["min_expected_effectiveness"] = min_expected_effectiveness
    return req


def _begin_req(
    run_id: str,
    op_key: str,
    route_id: str,
    *,
    auth_ref: str = "auth-1",
    reserved_cost_units: int = 120,
    scope: list[str] | None = None,
    effects: list[str] | None = None,
    restrictions: list[str] | None = None,
    is_escalation: bool = False,
    escalation_reason: str | None = None,
) -> dict:
    req: dict = {
        "run_id": run_id,
        "operation_key": op_key,
        "authorization_ref": auth_ref,
        "route_id": route_id,
        "permitted_write_scope": scope if scope is not None else ["src/app.py", "src/helper.py"],
        "permitted_effects": effects if effects is not None else ["write_allowed_paths", "local_test"],
        "data_restrictions": restrictions if restrictions is not None else ["local_only"],
        "reserved_cost_units": reserved_cost_units,
        "is_escalation": is_escalation,
    }
    if escalation_reason is not None:
        req["escalation_reason"] = escalation_reason
    return req


class StoryRoutingTests(unittest.TestCase):
    def test_simple_story_prefers_cost_effective_measured_healthy_route(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            try:
                run_id = str(uuid.uuid4())
                selected = select_route(store, _select_req(repo, base, run_id=run_id, op_key="sel-simple", complexity="simple"))
                self.assertEqual(selected["schema"], ROUTING_SCHEMA)
                self.assertEqual(selected["state"], "selected")
                self.assertIsNone(selected["publication"])
                self.assertFalse(selected["independently_verified"])
                self.assertFalse(selected["default_mode_changed"])
                # fast-local ties est-only-cheap on cost=100 & effectiveness=650, wins via measured cost basis.
                self.assertEqual(selected["selected_route"]["route_id"], "fast-local")
                self.assertEqual(selected["selected_route"]["cost_basis"], "measured")
                self.assertEqual(selected["selected_route"]["model"], "small-fast-v1")
                self.assertIn("fast-local", selected["selection_reason"])
                # Unqualified route must be disqualified despite highest effectiveness & lowest cost.
                unqual = next(r for r in selected["selection_ranking"] if r["route_id"] == "unqualified-route")
                self.assertFalse(unqual["eligible"])
                self.assertIn("unqualified", unqual["disqualification_reasons"])
                # Replay recovers exact original selection even if we re-read.
                replayed = select_route(store, _select_req(repo, base, run_id=run_id, op_key="sel-simple", complexity="simple"))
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
                r_hi = str(uuid.uuid4())
                sel_hi = select_route(store, _select_req(repo, base, run_id=r_hi, op_key="sel-complex-hi", complexity="complex", max_cost_units=1000))
                # Healthy deep-local (920) beats degraded-ultra (990) and fast-local (650).
                self.assertEqual(sel_hi["selected_route"]["route_id"], "deep-local")
                self.assertEqual(sel_hi["selected_route"]["health"], "healthy")

                # When budget caps out deep-local (500), healthy fast-local (650) still beats degraded-ultra (990).
                r_mid = str(uuid.uuid4())
                sel_mid = select_route(store, _select_req(repo, base, run_id=r_mid, op_key="sel-complex-mid", complexity="complex", max_cost_units=450))
                self.assertEqual(sel_mid["selected_route"]["route_id"], "fast-local")
                deep_entry = next(r for r in sel_mid["selection_ranking"] if r["route_id"] == "deep-local")
                self.assertFalse(deep_entry["eligible"])
                self.assertIn("exceeds_cost_budget", deep_entry["disqualification_reasons"])

                # When an effectiveness floor disqualifies fast-local too, degraded-ultra is chosen within budget.
                r_deg = str(uuid.uuid4())
                sel_deg = select_route(
                    store,
                    _select_req(
                        repo, base, run_id=r_deg, op_key="sel-complex-deg",
                        complexity="complex", max_cost_units=450, min_expected_effectiveness=800,
                    ),
                )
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
                sel = select_route(
                    store,
                    _select_req(repo, base, run_id=run_id, op_key="sel-esc", complexity="simple", max_cost_units=700, max_attempts=2),
                )
                self.assertEqual(sel["selected_route"]["route_id"], "fast-local")

                # Scope, permission, and data-access broadening must be refused before any dispatch.
                with self.assertRaises(CodeSenseiError) as e_scope:
                    begin_attempt(store, _begin_req(run_id, "bad-scope", "fast-local", scope=["src/app.py", "secrets/key.txt"]))
                self.assertEqual(e_scope.exception.code, "scope_broadening_forbidden")

                with self.assertRaises(CodeSenseiError) as e_perm:
                    begin_attempt(store, _begin_req(run_id, "bad-perm", "fast-local", effects=["write_allowed_paths", "network_egress"]))
                self.assertEqual(e_perm.exception.code, "permission_broadening_forbidden")

                with self.assertRaises(CodeSenseiError) as e_data:
                    begin_attempt(store, _begin_req(run_id, "bad-data", "fast-local", restrictions=[]))
                self.assertEqual(e_data.exception.code, "data_access_broadening_forbidden")

                calls: list[dict] = []

                def failing_double(packet: dict) -> dict:
                    calls.append(packet)
                    return {
                        "outcome": "ceased_failed",
                        "actual_cost_units": 100,
                        "dispatch_sha256": _sha(b"dispatch-1"),
                        "cessation_evidence_sha256": _sha(b"ceased-1"),
                    }

                after_1 = dispatch_attempt(
                    store,
                    _begin_req(run_id, "att-1", "fast-local", auth_ref="auth-1", reserved_cost_units=120),
                    runner=failing_double,
                )
                self.assertEqual(after_1["state"], "ceased")
                self.assertEqual(len(calls), 1)
                self.assertEqual(after_1["budget"]["spent_cost_units"], 100)
                self.assertEqual(after_1["budget"]["used_attempts"], 1)
                a1_id = after_1["attempts"][0]["attempt_id"]

                # Reusing authorization_ref must be refused.
                with self.assertRaises(CodeSenseiError) as e_auth:
                    begin_attempt(
                        store,
                        _begin_req(
                            run_id, "att-2-stale-auth", "deep-local",
                            auth_ref="auth-1", reserved_cost_units=500,
                            is_escalation=True, escalation_reason="complex edge case",
                        ),
                    )
                self.assertEqual(e_auth.exception.code, "fresh_authorization_required")

                # Unauthorized escalation target must be refused.
                with self.assertRaises(CodeSenseiError) as e_route:
                    begin_attempt(
                        store,
                        _begin_req(
                            run_id, "att-2-bad-route", "degraded-ultra",
                            auth_ref="auth-2", reserved_cost_units=400,
                            is_escalation=True, escalation_reason="try degraded",
                        ),
                    )
                self.assertEqual(e_route.exception.code, "escalation_route_unauthorized")

                # Overspending remaining budget (600 left) must be refused.
                with self.assertRaises(CodeSenseiError) as e_bud:
                    begin_attempt(
                        store,
                        _begin_req(
                            run_id, "att-2-over-budget", "deep-local",
                            auth_ref="auth-2", reserved_cost_units=650,
                            is_escalation=True, escalation_reason="over budget",
                        ),
                    )
                self.assertEqual(e_bud.exception.code, "cost_budget_exceeded")

                # Valid bounded escalation with fresh auth and narrower scope succeeds.
                def succeeding_double(packet: dict) -> dict:
                    calls.append(packet)
                    return {
                        "outcome": "completed",
                        "actual_cost_units": 480,
                        "dispatch_sha256": _sha(b"dispatch-2"),
                        "result_sha256": _sha(b"result-2"),
                        "cessation_evidence_sha256": _sha(b"ceased-2"),
                    }

                after_2 = dispatch_attempt(
                    store,
                    _begin_req(
                        run_id, "att-2", "deep-local",
                        auth_ref="auth-2", reserved_cost_units=500,
                        scope=["src/app.py"],
                        is_escalation=True, escalation_reason="fast route failed bounded check",
                    ),
                    runner=succeeding_double,
                )
                self.assertEqual(after_2["state"], "attempt_completed")
                self.assertEqual(len(calls), 2)
                self.assertEqual(after_2["budget"]["spent_cost_units"], 580)
                a2_id = after_2["attempts"][1]["attempt_id"]
                self.assertEqual(after_2["attempts"][1]["parent_attempt_id"], a1_id)

                # Freeze exact candidate with provenance and publication: null.
                frozen = freeze_candidate(store, {
                    "run_id": run_id,
                    "operation_key": "freeze-esc",
                    "attempt_id": a2_id,
                    "commit": commit,
                    "proposal_sha256": _sha(b"proposal-esc"),
                    "developer_check_results": [{
                        "check_id": "CHK-unit",
                        "passed": True,
                        "evidence_sha256": _sha(b"chk-esc"),
                        "run_id": run_id,
                        "commit": commit,
                        "tree": tree,
                    }],
                })
                self.assertEqual(frozen["state"], "candidate_frozen")
                self.assertIsNone(frozen["publication"])
                self.assertFalse(frozen["independently_verified"])
                cand = frozen["candidate"]
                self.assertTrue(cand["review_required"])
                self.assertTrue(cand["qa_required"])
                self.assertNotEqual(cand["proposal_sha256"], cand["diff_sha256"])
                self.assertEqual(cand["changed_paths"], ["src/app.py"])
                self.assertIn("src/app.py", cand["observed_postimages"])
                prov = cand["provenance"]
                self.assertEqual(prov["escalation_chain"], [a1_id, a2_id])
                self.assertEqual(prov["route_id"], "deep-local")
                self.assertEqual(prov["effective_model"], "large-reasoner-v1")
                self.assertEqual(prov["total_cost_units"], 580)
                self.assertEqual(prov["total_attempts"], 2)
                self.assertEqual(prov["eligibility_inputs_sha256"], sel["eligibility_inputs_sha256"])

                # Exact replay of freeze returns identical frozen record.
                replayed_freeze = freeze_candidate(store, {
                    "run_id": run_id,
                    "operation_key": "freeze-esc",
                    "attempt_id": a2_id,
                    "commit": commit,
                    "proposal_sha256": _sha(b"proposal-esc"),
                    "developer_check_results": [{
                        "check_id": "CHK-unit",
                        "passed": True,
                        "evidence_sha256": _sha(b"chk-esc"),
                        "run_id": run_id,
                        "commit": commit,
                        "tree": tree,
                    }],
                })
                self.assertTrue(replayed_freeze["replayed"])
                self.assertEqual(replayed_freeze["candidate"]["frozen_sha256"], cand["frozen_sha256"])
            finally:
                store.close()

    def test_refusal_matrix_with_zero_dispatches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            store = Store(root / "state")
            try:
                cases = [
                    ("cap", {"required_capabilities": ["formal_proof"]}, "missing_capabilities"),
                    ("data", {"data_restrictions": ["air_gapped"]}, "data_restriction_violated"),
                    ("budget", {"max_cost_units": 50}, "exceeds_cost_budget"),
                    ("floor", {"min_expected_effectiveness": 995}, "below_effectiveness_floor"),
                    ("unavail", {"routes": [_route("down", health="unavailable")]}, "route_unavailable"),
                    ("live", {"routes": [_route("live-1", route_mode="live_provider")]}, "live_provider_not_enabled"),
                ]
                for label, overrides, expected_reason in cases:
                    run_id = str(uuid.uuid4())
                    esc = {"permitted": False, "max_escalations": 0, "allowed_route_ids": [], "require_known_cessation": True, "require_fresh_authorization": True}
                    with self.assertRaises(CodeSenseiError) as err:
                        select_route(store, _select_req(repo, base, run_id=run_id, op_key=f"ref-{label}", escalation_policy=esc, **overrides))
                    self.assertEqual(err.exception.code, "no_qualified_route", label)
                    rec = read_story_routing(store, run_id=run_id)
                    self.assertEqual(rec["state"], "refused")
                    self.assertIsNone(rec["selected_route"])
                    self.assertEqual(rec["refusal"]["dispatches_attempted"], 0)
                    self.assertEqual(rec["attempts"], [])
                    self.assertIn(expected_reason, rec["refusal"]["reasons"])
            finally:
                store.close()

    def test_unknown_dispatch_hold_reconcile_and_crash_resume_no_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            state_dir = root / "state"
            run_id = str(uuid.uuid4())

            store = Store(state_dir)
            try:
                sel = select_route(store, _select_req(repo, base, run_id=run_id, op_key="sel-unk", max_cost_units=800, max_attempts=2))
                orig_sel_sha = sel["selection_sha256"]

                calls = 0

                def uncertain_runner(_packet: dict) -> dict:
                    nonlocal calls
                    calls += 1
                    raise RuntimeError("simulated transport drop")

                held = dispatch_attempt(
                    store,
                    _begin_req(run_id, "att-unk-1", "fast-local", auth_ref="auth-u1", reserved_cost_units=120),
                    runner=uncertain_runner,
                )
                self.assertEqual(held["state"], "held_unknown")
                self.assertFalse(held["hold"]["reconciled"])
                self.assertEqual(calls, 1)
                a1_id = held["attempts"][0]["attempt_id"]

                # Escalation and second attempt blocked while dispatch is held unknown.
                with self.assertRaises(CodeSenseiError) as e_held:
                    begin_attempt(
                        store,
                        _begin_req(
                            run_id, "att-unk-2", "deep-local",
                            auth_ref="auth-u2", reserved_cost_units=500,
                            is_escalation=True, escalation_reason="try escalate while held",
                        ),
                    )
                self.assertEqual(e_held.exception.code, "unknown_dispatch_held")
            finally:
                store.close()

            # Simulate crash-resume by reopening Store from disk.
            reopened = Store(state_dir)
            try:
                recovered = read_story_routing(reopened, run_id=run_id)
                self.assertEqual(recovered["state"], "held_unknown")
                self.assertEqual(recovered["selection_sha256"], orig_sel_sha)
                self.assertEqual(recovered["selected_route"]["route_id"], "fast-local")

                # Re-running dispatch_attempt with same operation_key must NOT invoke runner again.
                reinvoke_calls = 0

                def never_called(_packet: dict) -> dict:
                    nonlocal reinvoke_calls
                    reinvoke_calls += 1
                    return {"outcome": "unknown"}

                replayed = dispatch_attempt(
                    reopened,
                    _begin_req(run_id, "att-unk-1", "fast-local", auth_ref="auth-u1", reserved_cost_units=120),
                    runner=never_called,
                )
                self.assertTrue(replayed["replayed"])
                self.assertEqual(reinvoke_calls, 0)
                self.assertEqual(len(replayed["attempts"]), 1)

                # Explicit reconciliation clears hold while preserving audit trail.
                reconciled = reconcile_dispatch(reopened, {
                    "run_id": run_id,
                    "operation_key": "rec-u1",
                    "attempt_id": a1_id,
                    "resolution": "confirmed_ceased_failed",
                    "cessation_evidence_sha256": _sha(b"provider-ceased-proof"),
                    "actual_cost_units": 80,
                })
                self.assertEqual(reconciled["state"], "ceased")
                self.assertTrue(reconciled["hold"]["reconciled"])
                self.assertEqual(reconciled["hold"]["resolution"], "confirmed_ceased_failed")
                self.assertIsNone(reconciled["active_attempt_id"])
                self.assertEqual(reconciled["budget"]["spent_cost_units"], 80)

                # Now a fresh authorized escalation can proceed cleanly.
                escalated = begin_attempt(
                    reopened,
                    _begin_req(
                        run_id, "att-unk-2", "deep-local",
                        auth_ref="auth-u2", reserved_cost_units=500,
                        is_escalation=True, escalation_reason="after reconciled cessation",
                    ),
                )
                self.assertEqual(escalated["state"], "dispatched")
                self.assertEqual(len(escalated["attempts"]), 2)
                # Duplicate active attempt rejected.
                with self.assertRaises(CodeSenseiError) as e_dup:
                    record_outcome(reopened, {
                        "run_id": run_id,
                        "attempt_id": a1_id,
                        "outcome": "completed",
                        "dispatch_sha256": _sha(b"d"),
                        "result_sha256": _sha(b"r"),
                        "cessation_evidence_sha256": _sha(b"c"),
                    })
                self.assertEqual(e_dup.exception.code, "story_routing_conflict")
            finally:
                reopened.close()

    def test_freeze_rejects_unauthorized_edit_and_cli_round_trip(self) -> None:
        pol = story_routing_policy()
        self.assertEqual((pol["schema"], pol["profile"]), (POLICY_SCHEMA, ROUTING_SCHEMA))
        self.assertFalse(pol["new_providers_enabled"])
        self.assertFalse(pol["default_mode_changed"])
        self.assertFalse(pol["automatic_publication"])

        p_out = subprocess.run([sys.executable, "-m", "code_sensei", "story-routing-policy", "--json"], capture_output=True, text=True, check=False)
        self.assertEqual(p_out.returncode, 0, p_out.stderr or p_out.stdout)
        self.assertFalse(json.loads(p_out.stdout)["data"]["new_providers_enabled"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base = _init_repo(root)
            bad_commit, bad_tree = _commit_file(repo, "outside/bad.py", "X = 1\n")
            run_id = str(uuid.uuid4())
            state = root / "state"

            sel_p = root / "select.json"
            beg_p = root / "begin.json"
            out_p = root / "outcome.json"
            frz_p = root / "freeze.json"
            sel_p.write_bytes(canonical_bytes(_select_req(repo, base, run_id=run_id, op_key="cli-sel-99")))
            beg_p.write_bytes(canonical_bytes(_begin_req(run_id, "cli-beg-99", "fast-local", auth_ref="cli-auth-1", reserved_cost_units=100)))

            r1 = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "story-routing", "select", "--request", str(sel_p), "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(r1.returncode, 0, r1.stderr or r1.stdout)
            r2 = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "story-routing", "begin-attempt", "--request", str(beg_p), "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(r2.returncode, 0, r2.stderr or r2.stdout)
            att_id = json.loads(r2.stdout)["data"]["attempt_id"]

            out_p.write_bytes(canonical_bytes({
                "run_id": run_id,
                "attempt_id": att_id,
                "outcome": "completed",
                "actual_cost_units": 90,
                "dispatch_sha256": _sha(b"cli-d"),
                "result_sha256": _sha(b"cli-r"),
                "cessation_evidence_sha256": _sha(b"cli-c"),
            }))
            r3 = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "story-routing", "record-outcome", "--request", str(out_p), "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(r3.returncode, 0, r3.stderr or r3.stdout)

            # Freezing an edit outside permitted_write_scope fails closed.
            frz_p.write_bytes(canonical_bytes({
                "run_id": run_id,
                "operation_key": "cli-frz-bad",
                "attempt_id": att_id,
                "commit": bad_commit,
                "proposal_sha256": _sha(b"cli-p"),
                "developer_check_results": [{
                    "check_id": "CHK-unit",
                    "passed": True,
                    "evidence_sha256": _sha(b"cli-chk"),
                    "run_id": run_id,
                    "commit": bad_commit,
                    "tree": bad_tree,
                }],
            }))
            r_bad = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "story-routing", "freeze", "--request", str(frz_p), "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(r_bad.returncode, 3, r_bad.stderr or r_bad.stdout)
            self.assertEqual(json.loads(r_bad.stdout)["errors"][0]["code"], "unauthorized_edit")

            r4 = subprocess.run([sys.executable, "-m", "code_sensei", "--state-dir", str(state), "story-routing", "read", "--run-id", run_id, "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(r4.returncode, 0, r4.stderr or r4.stdout)
            self.assertEqual(json.loads(r4.stdout)["data"]["state"], "attempt_completed")


if __name__ == "__main__":
    unittest.main()
