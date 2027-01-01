"""One explicit local grant, one staged attempt, independent receipts only."""
from __future__ import annotations

import hashlib
import re
import shutil
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .outbound_privacy import refuse_opaque_outbound
from .provider_contracts import refuse_unintegrated_provider
from . import requirement_handoff as requirements, story_routing as routing
from .architecture_evidence import _alias, closed, document, h, instant, label, manifest, preview, require
from .architecture_retry import retry_stage_goal, validate_selected_evidence
from .errors import CodeSenseiError
from .llm_routing import CodeRouteOverrides
from .paths import safe_relative
from .staged_runner import replay_staged_workflow, run_staged_workflow
from .staged_workflow import STAGE_CONFIG_SCHEMA, resolve_stage_route
from .store import key_check
from .validation import canonical_bytes, loads
from .workspace import git, isolated_git


def fingerprint(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _repo_pin(request, repo_id):
    return next(p for p in request["snapshot"] if p["repo_id"] == repo_id)


def _subject(request):
    return _repo_pin(request, request["repo_id"])


def _repair_target(view):
    repair = view.get("retry_repair")
    if repair is not None:
        return repair["repo_id"], repair["path"]
    return view["request"]["repo_id"], view["finding"]["scope"]


_STAGES = (("ImplementationPlanner", "plan"), ("Coder", "edit"), ("SelfReviewer", "review"))


def _stage_config(route):
    fields = "provider model profile_id route_id qualified health capabilities harness route_mode"
    closed(route, fields)
    return dict(schema=STAGE_CONFIG_SCHEMA, default_route={k: route[k] for k in fields.split()})


def require_retry_qa_checks(check_ids):
    require("FinalError" in check_ids, "architecture_qa_final_error_required")
    require("SuccessfulCall" in check_ids, "architecture_qa_success_required")
    require("RetryBound" in check_ids, "architecture_qa_retry_bound_required")


def _plan(args, view):
    # document() screens the entire nested plan before any route resolution.
    plan = document(args.plan)[0]
    fields = "schema key expires_at route checks qa effect scope evidence_mode"
    if "retry_criteria_expected_sha256" in view:
        require(isinstance(plan, dict) and "retry_criteria" in plan, "architecture_retry_criteria_required")
        fields += " retry_criteria"
    closed(plan, fields)
    require(plan["schema"] == "sensei.code.architecture-plan/1.0" and plan["key"] == args.key
            and plan["evidence_mode"] in ("actual", "fixture")
            and plan["effect"] == "propose_only" and plan["scope"] == view["proposed_scope"],
            "architecture_scope_mismatch")
    if "retry_criteria" in plan:
        # The operator binds the full audit criterion to the supplemental
        # requirements approved for this file. An empty list attests the
        # generated retry criteria cover every applicable requirement.
        projection = plan["retry_criteria"]
        closed(projection, "expected_sha256 additional")
        additional = projection["additional"]
        require(projection["expected_sha256"] == view["retry_criteria_expected_sha256"]
                and type(additional) is list and len(additional) <= 16
                and all(label(item) and len(item) <= 512 and view["finding"]["expected"] not in item
                        for item in additional)
                and len(set(additional)) == len(additional), "architecture_retry_criteria_invalid")
    require(instant(plan["expires_at"]) > datetime.now(timezone.utc), "architecture_approval_expired")
    req = view["request"]
    repo, scope = _repair_target(view)
    root = Path(view["repositories"][repo])
    require(not re.search(r"(^|[/._-])(tests?|specs?|oracle|baseline|policy|rules?|adr|checks?)([/._-]|$)",
                          scope, re.I), "architecture_protected_scope")
    require((root / scope).stat().st_size <= 65536 and b"\0" not in (root / scope).read_bytes(),
            "architecture_source_unsupported")
    (root / scope).read_text(encoding="utf-8")
    checks = plan["checks"]
    require(type(checks) is list and 1 <= len(checks) <= 16)
    seen = set()
    for check in checks:
        closed(check, "check_id path sha256")
        path = safe_relative(check["path"])
        require(path != scope and path.endswith(".py") and not path.startswith(("-", ":"))
                and label(check["check_id"]) and check["check_id"] not in seen
                and git(root, "ls-files", "--error-unmatch", "--", ":(literal)" + path) == path
                and fingerprint(root / path) == check["sha256"], "architecture_check_mismatch")
        seen.add(check["check_id"])
    qa = plan["qa"]
    closed(qa, "obligation_id frozen_sha256 check_ids")
    require(label(qa["obligation_id"]) and type(qa["frozen_sha256"]) is str
            and re.fullmatch("[a-f0-9]{64}", qa["frozen_sha256"])
            and type(qa["check_ids"]) is list and qa["check_ids"] and all(map(label, qa["check_ids"]))
            and sorted(set(qa["check_ids"])) == qa["check_ids"], "architecture_qa_contract_invalid")
    if view.get("retry_repair") is not None:
        require_retry_qa_checks(qa["check_ids"])
    route = plan["route"]
    config = _stage_config(route)
    require(all(label(route[k]) for k in ("model", "profile_id", "route_id", "harness", "provider")),
            "no_qualified_route")
    # Preview the same pinned, single-pass budget that the staged runner records.
    timeout_seconds = 120
    projection = CodeRouteOverrides.load(environ={}).with_limits({"timeout_seconds": timeout_seconds})
    resolved = [resolve_stage_route(config, stage, required_capabilities=[cap],
                                    routing=projection, max_repairs=0) for stage, cap in _STAGES]
    require(route["provider"] in ("codex", "claude-code") and route["route_mode"] == "live_provider"
            and route["harness"] == route["provider"] and route["qualified"] is True
            and route["health"] == "healthy" and {"plan", "edit", "review"} <= set(route["capabilities"]),
            "no_qualified_route")
    effective = _verify_routes(route, _STAGES, resolved)
    executable = shutil.which("codex" if effective["provider"] == "codex" else "claude")
    require(executable and Path(executable).is_absolute(), "stage_route_unavailable")
    return dict(plan=plan, resolved_routes=resolved, executable=executable, executable_sha256=fingerprint(executable),
                python=sys.executable, python_sha256=fingerprint(sys.executable),
                max_attempts=1, max_repairs=0, max_stage_calls=3, timeout_seconds=timeout_seconds,
                manager_sha256=document(args.manager)[1] if args.manager else None)


def _verify_routes(route, stages, resolved):
    require(stages and len(stages) == len(resolved), "no_qualified_route")
    for (stage, capability), effective in zip(stages, resolved, strict=True):
        requested = effective.get("requested_route") or {}
        require(effective["stage"] == stage and effective["qualified"] is True
                and effective["health"] == "healthy" and effective["fallback_used"] is False
                and effective["capabilities"] == sorted(set(route["capabilities"]))
                and capability in effective["capabilities"]
                and all(effective.get(k) == route[k] for k in ("provider", "model", "route_id", "route_mode"))
                and all(requested.get(k) == route[k] for k in ("provider", "model", "route_id", "harness", "profile_id")),
                "no_qualified_route")
    # All stages agree on the same route. The resolver retains harness and
    # profile in requested_route and normalizes capabilities on the effective one.
    first = resolved[0]
    return dict(provider=first["provider"], model=first["model"], route_id=first["route_id"],
                route_mode=first["route_mode"], capabilities=first["capabilities"],
                qualified=first["qualified"], health=first["health"],
                harness=first["requested_route"]["harness"], profile_id=first["requested_route"]["profile_id"])


def require_repair_coverage(view):
    """A grant covers one finding and cannot change another retry path."""
    request = view["request"]
    target_repo, target_path = _repair_target(view)
    target_alias = _alias(safe_relative(target_path))

    def uses_target(repo, path):
        return repo == target_repo and _alias(safe_relative(path)) == target_alias

    for rule in request["baseline"]["rules"]:
        outside = rule["repo_id"] != request["repo_id"]
        if not outside and rule["rule_id"] == view["finding"]["rule_id"]:
            continue
        # An aligned policy can remain under its maxima after its owner
        # loses retries. A second policy needs its own authorization.
        retry = rule["kind"] == "retry_amplification" and any(
            uses_target(step["repo_id"], step["module"]) for step in rule["retry_policy"]["path"]
        )
        peer = rule["kind"] == "contract" and uses_target(rule["peer"], rule["target"])
        if retry or (outside and (rule["repo_id"] == target_repo or peer)):
            raise CodeSenseiError(
                "architecture_incomplete",
                "Another retry policy uses this module or a rule outside the audit subject "
                "depends on the edit. The current grant cannot establish independent coverage.",
                exit_code=3,
            )


def _retry_selection(args):
    """Read the selected evidence and its identity without checking freshness."""
    mode = getattr(args, "retry_mode", None)
    path = getattr(args, "retry_evidence", None)
    if mode is None and path is None:
        require(getattr(args, "approve_partial", None) is None, "architecture_partial_approval_unexpected")
        return None
    require(mode in ("full", "partial") and path, "architecture_retry_evidence_required")
    if mode == "full":
        require(getattr(args, "approve_partial", None) is None, "architecture_partial_approval_unexpected")
    try:
        evidence, raw = document(path)
    except OSError:
        require(False, "architecture_retry_evidence_required")
    return mode, evidence, raw


_CLARIFY = frozenset({
    "architecture_coverage_mismatch", "architecture_incomplete", "architecture_missing_endpoint",
    "architecture_retry_bound_unknown", "architecture_retry_entry_required", "architecture_retry_incomplete_path",
    "architecture_retry_path_evidence_required", "architecture_vector_mismatch",
})


def prepare(args, *, dispatch=False):
    selection = _retry_selection(args)
    if selection is not None:
        validate_selected_evidence(selection[1])
    try:
        view = preview(args, retry_selection=selection) if selection else preview(args)
    except CodeSenseiError as exc:
        if selection is None or exc.code not in _CLARIFY:
            raise
        mode, _, evidence_sha = selection
        return dict(
            schema="sensei.code.architecture-preview/1.0", state="held", reason=exc.code, proposed_scope=[],
            retry_feasibility=dict(mode=mode, decision="clarification_required", evidence_complete=False,
                                   evidence_sha256=evidence_sha),
            delivery_authorized=False, independently_accepted=False, publication=None, new_model_calls=0,
        )
    if view.get("state") == "no_change":
        return view
    require_repair_coverage(view)
    selected = view.get("retry_feasibility")
    if selected is not None and selected["decision"] not in ("feasible", "partial"):
        reasons = dict(
            infeasible="architecture_retry_infeasible",
            clarification_required="architecture_retry_evidence_required",
            partial_not_needed="architecture_partial_not_needed",
        )
        view.update(state="held", reason=reasons[selected["decision"]], new_model_calls=0)
        return view
    if selected is not None:
        view["retry_criteria_expected_sha256"] = h(view["finding"]["expected"])
    if dispatch:
        refuse_unintegrated_provider()
        refuse_opaque_outbound()
    if args.plan:
        key_check(args.key)
        view["authorization_subject"] = _plan(args, view)
        view["approval_sha256"] = h(view)
        if selected is not None and selected["decision"] == "partial":
            view["partial_intent_sha256"] = h({
                "purpose": "partial-retry-repair",
                "approval_sha256": view["approval_sha256"],
                "scope": view["proposed_scope"],
                "remaining_violations": selected["remaining_violations"],
            })
    return view


def _retry_preview(view):
    """Share the admitted facts and file grant without the raw audit inputs."""
    result = {key: view[key] for key in (
        "schema", "state", "reason", "retry_feasibility", "proposed_scope", "approval_sha256",
        "partial_intent_sha256", "retry_criteria_expected_sha256", "delivery_authorized", "independently_accepted",
        "publication", "new_model_calls",
    ) if key in view}
    if "authorization_subject" in view:
        auth = view["authorization_subject"]
        result["authorization_subject"] = {k: auth[k] for k in (
            "plan", "resolved_routes", "executable_sha256", "python_sha256", "manager_sha256",
            "max_attempts", "max_repairs", "max_stage_calls", "timeout_seconds",
        )}
    return result


def _require_selected_approval(view, args):
    selected = view.get("retry_feasibility")
    if selected is None:
        return
    require(selected["decision"] in ("feasible", "partial"), "architecture_retry_infeasible")
    if selected["decision"] == "partial":
        require(view.get("partial_intent_sha256") is not None
                and view["partial_intent_sha256"] == getattr(args, "approve_partial", None),
                "architecture_partial_approval_required")


def _blob(store, value):
    # Content-addressed writes are repeatable after a crash. Verify registered
    # bytes before publishing any reference, including on an existing blob.
    data = canonical_bytes(value)
    digest = store.put_blob(data)["sha256"]
    require(store.get_blob(digest) == data, "architecture_blob_mismatch")
    return digest


def _load(store, name):
    ref = store.setting(name)
    return loads(store.get_blob(ref["sha256"])) if ref else None


def _save(store, name, value):
    sha = _blob(store, value)
    with store.transaction() as db:
        prior = store.setting(name)
        if prior is None:
            db.execute("INSERT INTO settings VALUES (?,?)", (name, canonical_bytes({"sha256": sha}).decode()))
        else:
            require(prior == {"sha256": sha}, "architecture_observation_conflict")


def _name(key):
    key_check(key)
    return "architecture-v1:" + h(key)


def read(store, key):
    name = _name(key)
    reserved = _load(store, name)
    require(reserved, "architecture_not_found")
    preview_bytes = store.get_blob(reserved["preview_sha256"])
    if "retry_feasibility" in reserved:
        bound = loads(preview_bytes)
        require(bound["retry_feasibility"] == reserved["retry_feasibility"]
                and bound.get("partial_intent_sha256") == reserved.get("partial_intent_sha256"),
                "architecture_claim_conflict")
    store.get_blob(reserved["retained_report_sha256"])
    result = _load(store, name + ":result")
    if result and result.get("staged_sha256"):
        store.get_blob(result["staged_sha256"])
    if not result:
        result = {**reserved, "state": "held_unknown", "publication": None, "delivery_authorized": False}
    return {**result, "replayed": True, "new_model_calls": 0}


def _selected_retry_task(selected, target_path, max_retry_layers):
    """Project approved retry obligations without copying local audit prose."""
    goal = retry_stage_goal(selected, target_path)
    goal += " The original audit criterion remains local for independent review."
    criteria = [
        "Reduce the target service to one attempt and satisfy the frozen developer checks.",
        "Preserve successful calls.",
        "Preserve final error identity.",
    ]
    policy_criteria = {
        "budget": ("total attempt limit", f"Keep the total bound within {selected['limit']} attempts per request."),
        "retry_layers": ("retry layer limit", f"Limit retrying layers to {max_retry_layers}."),
        "owner": ("retry ownership", "Only the approved retry owner may retry."),
        "backoff": ("backoff", "Preserve required backoff on layers that still retry."),
        "jitter": ("jitter", "Preserve required jitter on layers that still retry."),
    }
    projected = selected["projected_obligations"]
    criteria.extend(requirement for key, (_, requirement) in policy_criteria.items() if projected[key] == "pass")
    deferred = [label for key, (label, _) in policy_criteria.items() if projected[key] == "fail"]
    if deferred:
        goal += f" Deferred to separate authorization: {', '.join(deferred)}."
    return goal, criteria


def _admit(store, view, run):
    auth = view["authorization_subject"]
    plan, req, finding = auth["plan"], view["request"], view["finding"]
    route = _verify_routes(plan["route"], _STAGES, auth["resolved_routes"])
    model = dict(provider=route["provider"], model=route["model"], tool_profile=route["profile_id"],
                 route_mode=route["route_mode"])
    checks = [dict(check_id=c["check_id"], command=[auth["python"], "-B", c["path"]],
                   mandatory=True, kind="behavioral", outcome_ids=["ac-1"]) for c in plan["checks"]]
    repo, target_path = _repair_target(view)
    paths = [target_path]
    common = dict(run_id=run, workflow_id=req["project_id"], story_id=finding["finding_id"],
                  story_revision=1, task_id=run, repository=view["repositories"][repo],
                  base_commit=_repo_pin(req, repo)["commit"], criteria=[finding["expected"]],
                  permitted_effects=["modify"], evidence_mode=plan["evidence_mode"])
    approval = view["approval_sha256"]
    restrictions = dict(permitted_write_scope=paths, data_restrictions=["scoped_context"])
    routing.select_route(store, dict(
        **common, **restrictions, operation_key=run + ":select", required_capabilities=["plan", "edit", "review"],
        task_complexity="simple", budget=dict(max_attempts=1, max_cost_units=3), allow_live_routes=True,
        escalation_policy=dict(permitted=False, max_escalations=0, allowed_route_ids=[],
                               require_known_cessation=True, require_fresh_authorization=True),
        routes=[dict(**route, data_policy_tags=["scoped_context"], expected_effectiveness=0,
                     measured_cost_units=None, estimated_cost_units=3)]))
    requirements.admit_requirement_handoff(store, dict(
        **common, operation_key=run + ":admit", handoff_id=approval, allowed_paths=paths,
        developer_checks=[c["check_id"] for c in checks], policy_sha256=req["baseline_digest"],
        authority_refs=[approval], model_profile=model, limits={"max_submissions": 1}))
    attempt = routing.begin_attempt(store, dict(
        **restrictions, run_id=run, operation_key=run + ":begin", route_id=route["route_id"],
        permitted_effects=["modify"], authorization_ref=approval, reserved_cost_units=3))
    require(not attempt["replayed"], "architecture_attempt_consumed")
    goal = f"Repair {finding['rule_id']} in {target_path}. {finding['expected']}"
    non_goals = ["Do not change checks, baseline or other files. No publication."]
    stage_criteria = common["criteria"]
    repair = view.get("retry_repair")
    selected = view.get("retry_feasibility")
    if repair is not None:
        if selected is None:
            goal += (f" Remove only the redundant retry loop in {target_path}; preserve owner retries in "
                     f"{repair['owner_path']}, backoff, jitter, and final error propagation.")
        else:
            goal, stage_criteria = _selected_retry_task(selected, target_path, repair["max_retry_layers"])
            stage_criteria.extend(plan["retry_criteria"]["additional"])
        non_goals.append("Do not modify retry owner, gateway, client, baseline, policy, or max_total_attempts.")
    task = dict(repository=repo, story_id=finding["finding_id"], story_revision=1,
                goal=goal,
                acceptance_criteria=stage_criteria, permitted_write_scope=paths, read_scope=paths,
                permitted_effects=["modify"], checks=checks,
                non_goals=non_goals)
    if selected is not None:
        # The projected criteria describe the one approved, checked outcome.
        task["intended_outcome_ids"] = ["ac-1"]
    return model, attempt["attempt_id"], task


def _verify_developer_checks(root, candidate, auth, checks):
    approved = {row["check_id"]: row for row in auth["plan"]["checks"]}
    require(approved and len(checks) == len(approved)
            and {row.get("check_id") for row in checks} == set(approved),
            "architecture_check_mismatch")
    for row in checks:
        spec = approved[row["check_id"]]
        require(row.get("status") == "passed" and row.get("exit_code") == 0
                and row.get("observed_by") == "code-sensei-runner" and row.get("phase") == "candidate"
                and row.get("commit") == candidate["commit"] and row.get("tree") == candidate["tree"]
                and row.get("command") == " ".join([auth["python"], "-B", spec["path"]])
                and fingerprint(root / spec["path"]) == spec["sha256"], "architecture_check_mismatch")


def _verify_staged(store, run, auth, staged, proposal):
    # Native replay reloads the frozen run and inspects its handoff and receipts.
    # Only the replay flag and incremental call count change on that read.
    replay = replay_staged_workflow(store, run_id=run)
    subject = staged["subject"]
    handoff = staged["handoff"]
    expected = dict(repo=subject["repo"], base=subject["base_commit"], head=subject["candidate_commit"],
                    tree=subject["candidate_tree"], diff_sha256=subject["diff_sha256"])
    require(staged["run_id"] == run and staged["replayed"] is False
            and h(dict(staged, replayed=True, new_model_calls=0)) == h(replay)
            and staged["stage_routes"] == {r["stage"]: r for r in auth["resolved_routes"]}
            and handoff["subject"] == expected and handoff["integrity_status"] == "verified_pass"
            and handoff["integrity_receipt_digest"] == staged["integrity_receipt"]["digest"]
            and proposal == h(dict(run_id=run, proposal_digest=staged["proposal_digest"], subject=subject)),
            "architecture_lineage_mismatch")


def _freeze(store, view, run, attempt, model, staged, proposal):
    _verify_staged(store, run, view["authorization_subject"], staged, proposal)
    subject = staged["subject"]
    req, plan = view["request"], view["authorization_subject"]["plan"]
    target_repo, target_path = _repair_target(view)
    candidate = dict(repo_id=target_repo, commit=subject["candidate_commit"], tree=subject["candidate_tree"])
    root = Path(staged["worktree_output"])
    require(git(root, "rev-list", "--parents", "-n", "1", candidate["commit"]).split()
            == [candidate["commit"], _repo_pin(req, target_repo)["commit"]], "architecture_lineage_mismatch")
    portable = manifest(root, candidate, subject["base_commit"], subject["diff_sha256"],
                        h(plan["checks"]), h(view["authorization_subject"]))
    _verify_developer_checks(root, candidate, view["authorization_subject"], staged["candidate_checks"])
    checks = [dict(check_id=c["check_id"], passed=True, run_id=run,
                   commit=c["commit"], tree=c["tree"], evidence_sha256=_blob(store, c))
              for c in staged["candidate_checks"]]
    freeze = dict(run_id=run, commit=candidate["commit"], proposal_sha256=proposal,
                  developer_check_results=checks)
    frozen = requirements.freeze_requirement_handoff(store, dict(
        **freeze, operation_key=run + ":admit", model_profile=model))
    routed = routing.freeze_candidate(store, dict(
        **freeze, operation_key=run + ":freeze", attempt_id=attempt))["candidate"]
    require(frozen["changed_paths"] == [target_path]
            and frozen["tree"] == portable["tree"] and frozen["diff_sha256"] == portable["diff_sha256"]
            and all(frozen[k] == routed[k] for k in ("tree", "diff_sha256", "changed_paths", "observed_postimages")),
            "architecture_lineage_mismatch")
    after = [candidate if p["repo_id"] == target_repo else p for p in req["snapshot"]]
    binding = dict(finding=view["finding"], rule=view["rule"], report_digest=view["report_digest"],
                   approval_sha256=view["approval_sha256"], baseline_digest=req["baseline_digest"],
                   baseline_revision=req["baseline"]["revision"], project_id=req["project_id"],
                   before=req["snapshot"], after=after, diff_sha256=portable["diff_sha256"],
                   scope=plan["scope"], candidate_handoff=staged["handoff"], delivery_authorized=False,
                   publication=None, independently_accepted=False)
    repair = view.get("retry_repair")
    if repair is not None:
        binding.update(
            repair_repo_id=target_repo,
            repair_path=target_path,
            policy_digest=repair["policy_digest"],
            retry_policy=view["rule"]["retry_policy"],
            retry_repair=repair,
            expected_finding_ids=sorted(f["finding_id"] for f in view.get("sibling_findings", [view["finding"]])),
        )
    frozen_result = dict(state="candidate_frozen", portable=portable, subject=subject, developer_checks=checks,
                requirement_sha256=frozen["frozen_sha256"], routing_sha256=routed["frozen_sha256"],
                staged_sha256=_blob(store, staged), build_receipt=None,
                review=dict(**binding, schema="sensei.code.architecture-review/1.0", profile=req["profile"],
                            analyzer_version=view["analyzer_version"], mode="full"),
                qa=dict(**binding, schema="sensei.code.architecture-qa/1.0", contract=plan["qa"],
                        required_observations=["original_failed", "candidate_passed"]))
    if repair is not None:
        frozen_result["retry_repair"] = repair
    return frozen_result


def _input_digest(args):
    """Bind the run command only. Preview has no grant and never calls this."""
    grant = getattr(args, "approve", None)
    selection = _retry_selection(args)
    require(grant or selection is not None, "architecture_unapproved")
    identity = dict(inputs=[document(path)[1] if path else None for path in
                            (args.request, args.report, args.baseline, args.manager, args.plan)],
                    finding=args.finding, repos=sorted(args.repo), baseline=args.approved_baseline,
                    report=args.report_digest, approval=grant)
    if selection is not None:
        mode, _, raw = selection
        identity["retry"] = dict(mode=mode, evidence_sha256=raw,
                                 partial_approval=getattr(args, "approve_partial", None))
    return h(identity)


def execute(store, args):
    """Never re-enter the runner after a reservation, even after abrupt process death."""
    name = _name(args.key)
    input_digest = _input_digest(args)
    with store.guard(str(uuid.uuid5(uuid.NAMESPACE_URL, name)), "dispatch"):
        prior = _load(store, name)
        if prior:
            if prior["input_digest"] != input_digest:
                raise CodeSenseiError("operation_key_conflict", "The approved repair inputs changed.", exit_code=4)
            # The reserved digest binds the original inputs and approvals.
            # Historical replay verifies the retained blobs, without preparing a new dispatch.
            return read(store, args.key)
        view = prepare(args, dispatch=True)
        if view.get("state") in ("held", "no_change"):
            return _retry_preview(view)
        require(view.get("approval_sha256") is not None
                and view["approval_sha256"] == getattr(args, "approve", None)
                and _input_digest(args) == input_digest, "architecture_unapproved")
        _require_selected_approval(view, args)
        if args.manager:
            require(document(args.manager)[0]["approval"] is not None, "architecture_manager_unapproved")
        req = view["request"]
        repo, path = _repair_target(view)
        source = Path(view["repositories"][repo])
        auth = view["authorization_subject"]
        run = str(uuid.uuid4())
        lock = h([view["repository_identities"][repo], path])
        with store.guard(str(uuid.uuid5(uuid.NAMESPACE_OID, lock)), "dispatch"):
            pending = "architecture-active:" + lock
            if store.setting(pending):
                _reconciliation_required(pending)
            # Re-resolve all three routes, executable and plan under both guards.
            # Persist only the in-memory snapshots checked against the grant.
            report, report_sha = document(args.report)
            require(report_sha == view["report_sha256"], "architecture_reapproval_required")

            def guard():
                require(_input_digest(args) == input_digest and prepare(args) == view,
                        "architecture_reapproval_required")

            guard()
            _require_selected_approval(view, args)
            record = dict(run_id=run, input_digest=input_digest, approval_sha256=view["approval_sha256"],
                          evidence_mode=auth["plan"]["evidence_mode"], pending=pending, key=args.key,
                          preview_sha256=_blob(store, view), original_report_sha256=report_sha,
                          retained_report_sha256=_blob(store, report))
            if view.get("retry_feasibility") is not None:
                record["retry_feasibility"] = view["retry_feasibility"]
                if view.get("partial_intent_sha256"):
                    record["partial_intent_sha256"] = view["partial_intent_sha256"]
            model, attempt, task = _admit(store, view, run)
            task["check_timeout_seconds"] = auth["timeout_seconds"]
            record["attempt_id"] = attempt
            claim = canonical_bytes(dict(sha256=_blob(store, record))).decode()
            with store.transaction() as db:
                db.executemany("INSERT INTO settings VALUES (?,?)", [(name, claim), (pending, claim)])

            outcome = dict(run_id=run, attempt_id=attempt, dispatch_sha256=_blob(store, record))
            try:
                staged = run_staged_workflow(
                    store, repository=source, base_commit=_repo_pin(req, repo)["commit"], task=task,
                    config=_stage_config(auth["plan"]["route"]),
                    executable_pin=(auth["executable"], auth["executable_sha256"]),
                    run_id=run, operation_key=run + ":staged", max_repairs=0, timeout_seconds=auth["timeout_seconds"],
                    worktree_output=store.root / ("candidate-" + run), before_dispatch=guard,
                    exact_modify_path=path)
            except (Exception, KeyboardInterrupt) as exc:
                routing.record_outcome(store, dict(**outcome, outcome="unknown", hold_reason=getattr(exc, "code", "interrupted")))
                raise CodeSenseiError("architecture_dispatch_held", "Inspect native dispatch before reconciliation.",
                                      exit_code=5, effect_outcome="unknown") from None
            proposal = _blob(store, dict(run_id=run, proposal_digest=staged["proposal_digest"],
                                         subject=staged["subject"]))
            routing.record_outcome(store, dict(**outcome, outcome="completed", result_sha256=proposal,
                                                cessation_evidence_sha256=_blob(store, staged)))
            result = dict(**record, publication=None, delivery_authorized=False, independently_accepted=False,
                          new_model_calls=staged["new_model_calls"], total_model_calls=staged["total_model_calls"],
                          replayed=False)
            if staged["verified_pass"]:
                try:
                    guard()
                    result.update(_freeze(store, view, run, attempt, model, staged, proposal))
                except CodeSenseiError as exc:
                    result.update(state="held", reason=exc.code, staged_sha256=_blob(store, staged))
            else:
                result.update(state="held", reason=staged["status"], staged_sha256=_blob(store, staged))
            return _finish(store, name, record, result)


def _reconciliation_required(pending):
    raise CodeSenseiError("architecture_reconciliation_required",
                          f"Inspect the retained claim {pending} and the original dispatch before proceeding.",
                          exit_code=3, effect_outcome="unknown")


def reconcile(store, args):
    """Close a consumed dispatch after external cessation proof. Never resume it."""
    name = _name(args.key)
    with store.guard(str(uuid.uuid5(uuid.NAMESPACE_URL, name)), "dispatch"):
        record = _load(store, name)
        require(record, "architecture_not_found")
        proof, raw = document(args.cessation)
        closed(proof, "schema run_id attempt_id approval_sha256 resolution authority_ref evidence_ref")
        require(proof["schema"] == "sensei.code.architecture-cessation/1.0" and raw == args.confirm
                and all(proof[k] == record[k] for k in ("run_id", "attempt_id", "approval_sha256"))
                and proof["resolution"] in ("confirmed_ceased_failed", "confirmed_ceased_cancelled")
                and label(proof["authority_ref"]) and label(proof["evidence_ref"]), "architecture_cessation_mismatch")
        prior = _load(store, name + ":result")
        if prior:
            require(prior.get("cessation_sha256") == raw, "architecture_already_settled")
            return read(store, args.key)
        run = record["run_id"]
        try:
            native = routing.read_story_routing(store, run_id=run)
        except CodeSenseiError as exc:
            if exc.code != "story_routing_not_found":
                raise
            _reconciliation_required(record["pending"])
        if native["active_attempt_id"] == record["attempt_id"] and not native["hold"]:
            native = routing.record_outcome(store, dict(run_id=run, attempt_id=record["attempt_id"],
                                                         dispatch_sha256=h(record), outcome="unknown"))
        # A previously reconciled hold may replay only its exact routing operation
        # if the process stopped before the architecture result was committed.
        hold = native["hold"]
        require(isinstance(hold, dict) and hold.get("attempt_id") == record["attempt_id"]
                and (native["state"] == "held_unknown" or hold.get("reconciled") is True),
                "architecture_already_settled")
        routing.reconcile_dispatch(store, dict(run_id=run, operation_key=run + ":reconcile",
            attempt_id=record["attempt_id"], resolution=proof["resolution"],
            cessation_evidence_sha256=_blob(store, proof)))
        result = dict(**record, state="ceased", cessation_sha256=raw, new_model_calls=0,
                      delivery_authorized=False, publication=None, independently_accepted=False)
        return _finish(store, name, record, result)


def _finish(store, name, record, result):
    claim = canonical_bytes(dict(sha256=h(record))).decode()
    ref = canonical_bytes(dict(sha256=_blob(store, result))).decode()
    with store.transaction() as db:
        require(_load(store, name) == record, "architecture_claim_conflict")
        inserted = db.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO NOTHING",
                              (name + ":result", ref)).rowcount
        if not inserted:
            prior = _load(store, name + ":result")
            # Never overwrite a settled result or consume another run's claim.
            require(all(prior.get(k) == v for k, v in record.items()), "architecture_claim_conflict")
            db.execute("DELETE FROM settings WHERE name=? AND document=?", (record["pending"], claim))
        else:
            released = db.execute("DELETE FROM settings WHERE name=? AND document=?", (record["pending"], claim))
            require(released.rowcount == 1, "architecture_claim_conflict")
    if not inserted:
        return read(store, record["key"])
    return result


def command(args):
    from .store import Store
    with isolated_git():
        if args.action == "preview":
            view = prepare(args)
            return _retry_preview(view) if "retry_feasibility" in view else view
        require(args.state_dir and Path(args.state_dir).is_absolute(), "state_dir_required")
        if args.action == "observe":
            for file, pin in ((args.original_index, args.original_sha256), (args.candidate_index, args.candidate_sha256)):
                require(bool(file) == bool(pin), "architecture_qa_incomplete")
            review = (args.review_bin, args.request, args.report, args.report_digest)
            if args.candidate_index or any(review):
                require(all(review), "architecture_reaudit_incomplete")
        if args.action == "run":
            state = Path(args.state_dir).resolve()
            for spec in args.repo:
                require(not state.is_relative_to(Path(spec.partition("=")[2]).resolve()), "architecture_state_in_source")
        store = Store(args.state_dir, _existing_only=args.action != "run")
        try:
            if args.action == "run":
                return execute(store, args)
            if args.action == "read":
                if args.observation:
                    record = _load(store, _name(args.key) + ":observation:" + args.observation)
                    require(record and h(record) == args.observation, "architecture_not_found")
                    return dict(record, replayed=True, observation_sha256=args.observation)
                return read(store, args.key)
            if args.action == "reconcile":
                return reconcile(store, args)
            from .architecture_observation import observe
            return observe(store, args)
        finally:
            store.close()
