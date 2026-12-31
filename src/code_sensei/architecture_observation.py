"""Verify native re-audit and QA exports at the operator-selected installed CLIs."""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

from .architecture_evidence import audit, document, h, instant, require, sha, unique
from .architecture_repair import (
    _blob,
    _name,
    _save,
    fingerprint,
    read,
    require_repair_coverage,
    require_retry_qa_checks,
)
from .process import ProcessBoundaryError, minimal_environment, run_bounded
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, loads


def _native(binary, argv, cwd):
    require(binary and Path(binary).is_absolute(), "architecture_verifier_missing")
    identity = fingerprint(binary)
    try:
        result = run_bounded([binary, *argv], cwd=cwd, env=minimal_environment(),
                             timeout_seconds=120, max_output_bytes=MAX_DOCUMENT_BYTES)
    except (OSError, ProcessBoundaryError):
        require(False, "architecture_verifier_unavailable")
    require(result.exit_code == 0 and not (result.timed_out or result.cancelled or result.output_limited)
            and result.group_termination_confirmed and result.protocol_error is None
            and fingerprint(binary) == identity, "architecture_verifier_refused")
    # These commands only replay evidence. Git forks on Darwin cannot establish
    # descendant cessation. Preserve that distinction with the observation.
    lifetime = dict(backend=result.lifetime_backend, termination_confirmed=result.termination_confirmed,
                    unaccounted_descendants=result.unaccounted_descendants)
    return loads(result.stdout), identity, lifetime


def _replay(args, request, report, roots, work):
    request_path, report_path = work / "request.json", work / "report.json"
    request_path.write_bytes(canonical_bytes(request))
    report_path.write_bytes(canonical_bytes(report))
    argv = ["architecture-audit", "--request", str(request_path), "--approved-baseline", args.approved_baseline,
            "--verify", str(report_path), "--report-digest", report["report_digest"], "--format", "json"]
    for repo, path in sorted(roots.items()):
        argv.extend(["--repo", f"{repo}={path}"])
    verified, binary, lifetime = _native(args.review_bin, argv, work)
    require(h(verified) == h(report), "architecture_reaudit_mismatch")
    return binary, lifetime


def _remaining_drift(finding, original, current):
    """Block the target and all new drift, including a different rule or file.

    Both reports have passed native replay. Compare the actual finding and
    its evidence, since an R6 ID can survive a change in the retry bound.
    """
    def scope(row):
        return row["repo_id"], row["rule_id"], row["scope"]

    def key(row):
        return (*scope(row), row["obligation"]) if "obligation" in row else scope(row)

    confirmed = {key(row): row for row in original
                 if row["disposition"] == "confirmed_drift"}
    target = scope(finding)
    require(confirmed.get(key(finding)) == finding, "architecture_reaudit_mismatch")

    def unchanged(row):
        previous = confirmed.get(key(row))
        if previous is None or "obligation" not in row:
            return previous == row
        # R6 comparison describes the prior snapshot, not the current violation.
        # Retain every other field, including anchors, factors and the bound.
        return {**previous, "comparison": None} == {**row, "comparison": None}

    return sorted(row["finding_id"] for row in current
                  if row["disposition"] == "confirmed_drift"
                  and (scope(row) == target or not unchanged(row)))


def _retain(pending, value):
    digest = h(value)
    pending[digest] = value
    return digest


def _verify_retry_transition(before, after, repair):
    """Bind the candidate to the projected service edit and unchanged other layers."""
    require(before["proven_bound"] == repair["original_bound"]
            and after["proven_bound"] == repair["expected_bound_after_repair"]
            and len(before["ordered_factors"]) == len(after["ordered_factors"]),
            "architecture_reaudit_mismatch")
    target = (repair["layer"], repair["repo_id"], repair["path"])
    matches = 0
    for old, new in zip(before["ordered_factors"], after["ordered_factors"], strict=True):
        if (old["layer"], old["repo"], old["file"]) == target:
            matches += 1
            require(old["normalized_attempts"] > 1 and new["normalized_attempts"] == 1,
                    "architecture_reaudit_mismatch")
        else:
            require(old == new, "architecture_reaudit_mismatch")
    require(matches == 1, "architecture_reaudit_mismatch")


def _review(pending, args, view, result, work, original_report):
    # Previously frozen candidates may predate the admission check.
    require_repair_coverage(view)
    expected = result["review"]
    original = view["request"]
    request, _ = document(args.request)
    report, raw = document(args.report)
    subject = result["subject"]
    repo = original["repo_id"]
    repair_repo = expected.get("repair_repo_id") or repo
    candidate = dict(repo_id=repair_repo, commit=subject["candidate_commit"], tree=subject["candidate_tree"])
    vector = [candidate if pin["repo_id"] == repair_repo else pin for pin in original["snapshot"]]
    require(repair_repo == subject["repo"] and repo == view["finding"]["repo_id"]
            and expected["after"] == vector == report.get("snapshot")
            and report.get("repo_id") == request.get("repo_id") == repo
            and report.get("project_id") == original["project_id"],
            "architecture_reaudit_mismatch")
    if repair_repo != repo:
        orig_subject_pin = next(p for p in original["snapshot"] if p["repo_id"] == repo)
        after_subject_pin = next(p for p in vector if p["repo_id"] == repo)
        require(orig_subject_pin == after_subject_pin, "architecture_reaudit_mismatch")
    require(request == {**original, "snapshot": vector, "mode": "full",
                        "evaluated_at": request.get("evaluated_at")}
            and instant(request["evaluated_at"]) >= instant(original["evaluated_at"]),
            "architecture_reaudit_mismatch")
    roots = {k: Path(v) for k, v in view["repositories"].items()}
    require(original_report["report_digest"] == view["report_digest"], "architecture_reaudit_mismatch")
    candidate_roots = dict(roots)
    candidate_roots[repair_repo] = Path(result["portable"]["repository"])
    identities, entries, rules, coverage, findings = audit(
        request, report, original["baseline"], args.approved_baseline, args.report_digest, candidate_roots)
    if expected.get("policy_digest") is not None:
        repair = expected.get("retry_repair")
        require(isinstance(repair, dict) and repair == view.get("retry_repair")
                and repair["repo_id"] == repair_repo and repair["path"] == expected.get("repair_path"),
                "architecture_reaudit_mismatch")
    if repair_repo != repo and expected.get("repair_path"):
        require(expected["repair_path"] in entries.get(repair_repo, {}), "architecture_reaudit_mismatch")
    require(identities == view["repository_identities"] and report["analyzer_version"] == view["analyzer_version"],
            "architecture_reaudit_mismatch")
    finding = view["finding"]
    key = (finding["rule_id"], finding["scope"])
    require(key in coverage, "architecture_incomplete")
    original_bin, original_lifetime = _replay(args, original, original_report, roots, work)
    binary, lifetime = _replay(args, request, report, candidate_roots, work)
    require(original_bin == binary, "architecture_reaudit_mismatch")
    blocked = _remaining_drift(finding, original_report["findings"], findings.values())
    review_record = dict(original_lifetime=original_lifetime, status="failed" if blocked else "passed",
                blocking_finding_ids=blocked, report_digest=report["report_digest"],
                report_sha256=raw, retained_sha256=_retain(pending, report), request_sha256=_retain(pending, request),
                verifier_sha256=binary, lifetime=lifetime, coverage=coverage[key])
    if expected.get("policy_digest") is not None:
        from .architecture_retry import is_retry_assessment_passing
        rule = rules[finding["rule_id"]]
        require(h(rule["retry_policy"]) == expected["policy_digest"], "architecture_policy_conflict")
        before_assessments = unique(original_report.get("retry_assessments") or [],
                                    lambda a: (a["repo_id"], a["rule_id"]))
        after_assessments = unique(report.get("retry_assessments") or [],
                                   lambda a: (a["repo_id"], a["rule_id"]))
        before_a = before_assessments.get((repo, finding["rule_id"]))
        after_a = after_assessments.get((repo, finding["rule_id"]))
        require(before_a is not None and after_a is not None, "architecture_incomplete")
        _verify_retry_transition(before_a, after_a, repair)
        retry_ok = is_retry_assessment_passing(after_a, rule)
        if not retry_ok:
            review_record["status"] = "failed"
        review_record["retry_assessment"] = dict(
            policy_digest=expected["policy_digest"],
            before_bound=before_a["proven_bound"],
            after_bound=after_a["proven_bound"],
            limit=after_a["limit"],
            bound_status=after_a["bound_status"],
            active_retry_layers=after_a["active_retry_layers"],
            obligations=after_a["obligations"],
            ordered_factors=after_a["ordered_factors"],
        )
    return review_record


def _qa_retry_site(binding, observed, expected, code):
    policy = binding["retry_policy"]
    repair = binding.get("retry_repair")
    require(type(repair) is dict and repair.get("repo_id") == binding.get("repair_repo_id")
            and repair.get("path") == binding.get("repair_path"), code)
    # Select the repaired layer even when a module has multiple policy entries.
    steps = [step for step in policy["path"] if step["layer"] == repair["layer"]
             and step["repo_id"] == repair["repo_id"] and step["module"] == repair["path"]]
    require(len(steps) == 1, code)
    boundary = {
        "operation": policy.get("operation"),
        "dependency": policy.get("dependency"),
        "repair_repo_id": binding.get("repair_repo_id"),
        "repair_path": binding.get("repair_path"),
        "entry": steps[0].get("entry"),
    }
    require(all(type(value) is str and value.strip() and expected.get(key) == observed.get(key) == value
                for key, value in boundary.items()), code)


def _qa_retry_behavior(binding, phase, check_id, observed, expected):
    code = ("architecture_qa_success_required" if check_id == "SuccessfulCall"
            else "architecture_qa_final_error_required")
    _qa_retry_site(binding, observed, expected, code)
    if check_id == "SuccessfulCall":
        # The oracle supplies a known request and an immediate successful result.
        # Observe what reached the dependency and what the caller actually received.
        require(type(expected.get("calls")) is int and expected["calls"] == 1
                and type(observed.get("calls")) is int and observed["calls"] >= 0
                and all(type(payload.get(key)) is str and re.fullmatch("[a-f0-9]{64}", payload[key])
                        for payload in (expected, observed) for key in ("request_sha256", "result_sha256"))
                and (phase != "before" or h(expected) == h(observed)), code)
        return
    # A gateway may translate distinct errors to one public failure. Re-raising
    # the same object also preserves identity after an in-place change to its code.
    for field in ("injected_failure", "outgoing_failure"):
        for payload in (expected, observed):
            failure = payload.get(field)
            require(type(failure) is dict and failure.keys() == {"error", "error_code"}
                    and all(type(value) is str and value.strip() for value in failure.values()), code)
    for payload in (expected, observed):
        require(type(payload.get("scenario_sha256")) is str
                and re.fullmatch("[a-f0-9]{64}", payload["scenario_sha256"])
                and type(payload.get("attempts")) is int and payload["attempts"] > 0, code)
    require(expected["scenario_sha256"] == observed["scenario_sha256"], code)
    require(expected["outgoing_failure"] == expected["injected_failure"] == observed["injected_failure"], code)
    before_expected = {k: v for k, v in expected.items() if k != "attempts"}
    before_observed = {k: v for k, v in observed.items() if k != "attempts"}
    require(expected.get("propagated_last_failure") is True
            and type(observed.get("propagated_last_failure")) is bool
            and all(type(expected.get(key)) is str and expected[key].strip()
                    and type(observed.get(key)) is str and observed[key].strip()
                    for key in ("error", "error_code"))
            and (phase != "before" or h(before_expected) == h(before_observed)), code)


def _qa_row(index, binding, phase, expected_bound=None):
    contract = binding["contract"]
    require(index.get("schema") == "sensei.qa.architecture-evidence/1.0"
            and index.get("stage") == "pre_merge" and index.get("snapshot") == binding[phase]
            and index.get("frozen_sha256") == contract["frozen_sha256"]
            and all(index.get(k) == binding[k] for k in ("project_id", "baseline_digest", "baseline_revision")),
            "architecture_qa_mismatch")
    finding = binding["finding"]
    rows = unique(index["rules"], lambda r: (r["repo_id"], r["rule_id"]))
    row = rows.get((finding["repo_id"], finding["rule_id"]))
    require(row and row["obligation_id"] == contract["obligation_id"], "architecture_qa_mismatch")
    if row["status"] in ("unsupported", "manual", "incomplete"):
        return dict(status=row["status"], reason=row["reason"])
    if phase == "before":
        allowed_ids = binding.get("expected_finding_ids")
        if allowed_ids:
            require(sorted(row["finding_ids"]) == sorted(allowed_ids)
                    or row["finding_ids"] == [finding["finding_id"]], "architecture_qa_mismatch")
        else:
            require(row["finding_ids"] == [finding["finding_id"]], "architecture_qa_mismatch")
    else:
        require(row["finding_ids"] == [], "architecture_qa_mismatch")
    evidence = row["evidence"]
    require(type(evidence) is dict and all(type(evidence.get(k)) is str and
            re.fullmatch("[a-f0-9]{64}", evidence[k]) for k in
            ("oracle_sha256", "plan_sha256", "receipt_sha256", "export_sha256", "artifact_sha256")),
            "architecture_qa_incomplete")
    gate = evidence["gate"]
    require(type(gate) is dict and gate["source_qualified"] is True and gate["lineage_status"] == "verified"
            and gate["cleanup_status"] == "clean" and gate["verdict"] == row["status"],
            "architecture_qa_incomplete")
    checks = unique(evidence["checks"], lambda c: c["check_id"])
    require(sorted(checks) == contract["check_ids"], "architecture_qa_mismatch")
    mismatch = False
    retry = binding.get("policy_digest") is not None
    if retry:
        policy = binding.get("retry_policy")
        require(type(policy) is dict and h(policy) == binding["policy_digest"], "architecture_policy_conflict")
        require_retry_qa_checks(checks)
    for check_id in contract["check_ids"]:
        check = checks[check_id]
        observed, expected = check["observed"], check["expected"]
        require(check["required"] is True and type(observed) is dict and type(expected) is dict
                and observed.keys() == expected.keys() and expected, "architecture_qa_incomplete")
        if retry and check_id in ("FinalError", "SuccessfulCall"):
            _qa_retry_behavior(binding, phase, check_id, observed, expected)
        # An incidental count on another check cannot replace RetryBound, and
        # other checks compare scenario-specific counts to their own expectations.
        bound_keys = [k for k in ("proven_bound", "total_attempts") if k in expected]
        if retry and check_id == "RetryBound":
            require(bool(bound_keys), "architecture_qa_mismatch")
            _qa_retry_site(binding, observed, expected, "architecture_qa_retry_bound_required")
            for payload in (expected, observed):
                require(type(payload.get("scenario_sha256")) is str
                        and re.fullmatch("[a-f0-9]{64}", payload["scenario_sha256"]),
                        "architecture_qa_retry_bound_required")
            require(expected["scenario_sha256"] == observed["scenario_sha256"],
                    "architecture_qa_retry_bound_required")
            require(expected.get("policy_digest") == observed.get("policy_digest") == binding["policy_digest"],
                    "architecture_policy_conflict")
            limit_keys = [k for k in ("max_total_attempts", "limit") if k in expected]
            require(bool(limit_keys), "architecture_policy_conflict")
            for limit_key in limit_keys:
                require(type(expected[limit_key]) is int and type(observed[limit_key]) is int
                        and expected[limit_key] == observed[limit_key] == binding["retry_policy"]["max_total_attempts"],
                        "architecture_policy_conflict")
            for bound_key in bound_keys:
                require(type(observed[bound_key]) is int and type(expected[bound_key]) is int
                        and type(expected_bound) is int and observed[bound_key] == expected_bound > 0,
                        "architecture_qa_mismatch")
                # An over-budget measurement is useful failure evidence. An
                # oracle that expects it to pass contradicts the frozen policy.
                require(1 <= expected[bound_key] <= policy["max_total_attempts"], "architecture_policy_conflict")
        if h(observed) == h(expected):
            require(check["status"] == "passed" and check["reason"] is None, "architecture_qa_incomplete")
        else:
            require(check["status"] == "failed" and check["reason"] == "expected_mismatch",
                    "architecture_qa_incomplete")
            mismatch = True
    if retry:
        # Both RetryBound and FinalError must describe the same persistent-failure
        # scenario and the same counted attempt total.
        count_check, final_check = checks["RetryBound"], checks["FinalError"]
        count_keys = [k for k in ("proven_bound", "total_attempts") if k in count_check["expected"]]
        require(
            count_check["expected"]["scenario_sha256"] == final_check["expected"]["scenario_sha256"]
            and count_check["observed"]["scenario_sha256"] == final_check["observed"]["scenario_sha256"]
            and all(count_check["expected"][k] == final_check["expected"]["attempts"]
                    and count_check["observed"][k] == final_check["observed"]["attempts"]
                    for k in count_keys),
            "architecture_qa_final_error_required",
        )
    require(row["status"] == ("failed" if mismatch else "passed")
            and row["reason"] == ("expected_mismatch" if mismatch else None), "architecture_qa_mismatch")
    verified_contract = dict(obligation_id=row["obligation_id"], frozen_sha256=index["frozen_sha256"],
                             check_ids=sorted(checks))
    require(verified_contract == contract, "architecture_qa_mismatch")
    return dict(status=row["status"], evidence=evidence, contract=verified_contract,
                expectations=h({k: c["expected"] for k, c in checks.items()}))


def _verify_runtime_peers(context, binding, phase, evidence, repair_repo, repair_receipt=None):
    """Bind every exercised retry module (service and peers) to QA context and checks."""
    if binding.get("policy_digest") is None:
        return
    checks = unique(evidence["checks"], lambda check: check["check_id"])
    pins = unique(binding[phase], lambda pin: pin["repo_id"])
    if repair_receipt is not None:
        repair_pin = pins[repair_repo]
        expected_service = dict(
            commit=repair_pin["commit"],
            tree=repair_pin["tree"],
            artifact_sha256=repair_receipt["output_sha256"],
        )
        for check_id in ("RetryBound", "FinalError", "SuccessfulCall"):
            require(checks[check_id].get("runtime_service") == expected_service, "architecture_build_mismatch")
    peers = {step["repo_id"] for step in binding["retry_policy"]["path"]} - {repair_repo}
    if not peers:
        return
    subject = context["subject"]
    require(subject["snapshot"] == binding[phase], "architecture_qa_mismatch")
    expected = {}
    for repo in sorted(peers):
        pin = pins[repo]
        source = context["candidates"][repo]
        path = subject["repositories"][repo]
        require(type(path) is str and Path(path).is_absolute()
                and source["schema"] == "sensei.candidate/1.0" and source["repository"] == path
                and source["base_commit"] == source["commit"] == pin["commit"]
                and source["tree"] == pin["tree"] and source["diff_sha256"] == sha(b"")
                and source["dirty"] is False and source["untracked_sha256"] == h([]),
                "architecture_build_mismatch")
        identity = dict(commit=pin["commit"], tree=pin["tree"])
        if repo in subject["builds"]:
            receipt = subject["builds"][repo]["receipt"]
            require(receipt["schema"] == "sensei.code.build-receipt/1.0"
                    and receipt["repository"] == repo and receipt["stage"] == "pre_merge"
                    and receipt["base_commit"] == receipt["commit"] == pin["commit"]
                    and receipt["tree"] == pin["tree"] and receipt["diff_sha256"] == sha(b"")
                    and receipt["materials_sha256"] == h(pin) and receipt["output_kind"] == "wheel"
                    and receipt["digest_algorithm"] == "sha256" and receipt["digest_scope"] == "wheel_archive"
                    and re.fullmatch("[a-f0-9]{64}", receipt["output_sha256"]),
                    "architecture_build_mismatch")
            identity["artifact_sha256"] = receipt["output_sha256"]
        expected[repo] = identity
    # An inventory names the intended revisions. The independent oracle must
    # also witness what each probe loaded, including the failure path.
    for check_id in ("RetryBound", "FinalError", "SuccessfulCall"):
        check = checks[check_id]
        require(check["expected"]["runtime_peers"] == check["observed"]["runtime_peers"] == expected,
                "architecture_build_mismatch")


def _build_receipt(file, index, binding, phase, evidence):
    try:
        context, context_sha = document(Path(file).parent / "context.json")
        require(context_sha == index["context_sha256"], "architecture_qa_mismatch")
        repo = binding.get("repair_repo_id") or binding["finding"]["repo_id"]
        receipt = context["subject"]["builds"][repo]["receipt"]
        pin = next(p for p in binding[phase] if p["repo_id"] == repo)
        base = next(p for p in binding["before"] if p["repo_id"] == repo)
        # The original source is pinned at both ends of the verified base-to-base
        # binary diff. Its digest is therefore the digest of zero bytes.
        require(receipt["base_commit"] == base["commit"] and receipt["commit"] == pin["commit"]
                and receipt["tree"] == pin["tree"] and receipt["repository"] == repo
                and receipt["diff_sha256"] == (binding["diff_sha256"] if phase == "after" else sha(b""))
                and receipt["output_sha256"] == evidence["artifact_sha256"],
                "architecture_build_mismatch")
        _verify_runtime_peers(context, binding, phase, evidence, repo, repair_receipt=receipt)
        return receipt
    except (OSError, KeyError, TypeError, StopIteration):
        require(False, "architecture_qa_incomplete")


def _qa_transition(before, after):
    if "evidence" not in before or "evidence" not in after:
        return "incomplete"
    require(before.get("phase") == "before" and after.get("phase") == "after"
            and before["contract"] == after["contract"], "architecture_qa_mismatch")
    original, candidate = before["evidence"], after["evidence"]
    require(before["verifier_sha256"] == after["verifier_sha256"]
            and before["expectations"] == after["expectations"]
            and original["oracle_sha256"] == candidate["oracle_sha256"], "architecture_oracle_mismatch")
    require(original["receipt_sha256"] != candidate["receipt_sha256"]
            and original["artifact_sha256"] != candidate["artifact_sha256"], "architecture_build_mismatch")
    # A passing original cannot demonstrate a repair. Retain a verified
    # failed candidate as a negative observation, distinct from missing QA.
    require(before["status"] == "failed", "architecture_qa_original_not_failed")
    return "passed" if after["status"] == "passed" else "failed"


def _qa(pending, args, binding, work, report_pins, expected_bounds=None):
    observations = {}
    for phase, file, pin in (("before", args.original_index, args.original_sha256),
                             ("after", args.candidate_index, args.candidate_sha256)):
        if not file and not pin:
            observations[phase] = dict(status="missing")
            continue
        require(file and pin, "architecture_qa_incomplete")
        require(report_pins[phase], "architecture_reaudit_incomplete")
        try:
            index, raw = document(file)
        except OSError:
            require(False, "architecture_qa_incomplete")
        require(type(index) is dict, "architecture_qa_mismatch")
        require(raw == pin and index.get("report_sha256") == report_pins[phase], "architecture_qa_mismatch")
        vector = work / (phase + ".json")
        vector.write_bytes(canonical_bytes(binding[phase]))
        verified, binary, lifetime = _native(args.qa_bin, [
            "architecture", "verify", "--index", str(Path(file).absolute()), "--index-sha256", pin,
            "--frozen-sha256", binding["contract"]["frozen_sha256"], "--snapshot", str(vector),
            "--stage", "pre_merge"], work)
        require(h(verified) == h(index), "architecture_qa_mismatch")
        try:
            row = _qa_row(index, binding, phase,
                          expected_bound=(expected_bounds or {}).get(phase))
        except (KeyError, TypeError, AttributeError):
            require(False, "architecture_qa_incomplete")
        if "evidence" in row:
            row["build_receipt"] = _build_receipt(file, index, binding, phase, row["evidence"])
        observations[phase] = dict(**row, phase=phase, index_sha256=pin, retained_sha256=_retain(pending, index),
                                   verifier_sha256=binary, lifetime=lifetime)
    return dict(status=_qa_transition(observations["before"], observations["after"]), **observations)


def observe(store, args):
    result = read(store, args.key)
    require(result["state"] == "candidate_frozen", "architecture_not_frozen")
    with store.guard(result["run_id"], "verify"):
        view = loads(store.get_blob(result["preview_sha256"]))
        original = loads(store.get_blob(result["retained_report_sha256"]))
    # No Store access during native replay. Values are bounded by document()
    # and the original and candidate phases use a private temporary directory.
    pending = {}
    record = _observe(args, result, view, original, pending)
    identity = h(record)
    name = _name(args.key) + ":observation:" + identity
    with store.guard(result["run_id"], "verify"):
        require(read(store, args.key) == result, "architecture_observation_conflict")
        for digest, value in pending.items():
            require(_blob(store, value) == digest, "architecture_blob_mismatch")
        _save(store, name, record)
    return dict(**record, observation_sha256=identity)


def _observe(args, result, view, original, pending):
    baseline = document(args.baseline)[0]
    require(h(baseline) == args.approved_baseline == view["request"]["baseline_digest"],
            "architecture_baseline_mismatch")
    with tempfile.TemporaryDirectory(prefix="cs-architecture-") as tmp:
        work = Path(tmp)
        review = dict(status="missing")
        if args.review_bin or args.request or args.report or args.report_digest:
            require(all([args.review_bin, args.request, args.report, args.report_digest]),
                    "architecture_reaudit_incomplete")
            review = _review(pending, args, view, result, work, original)
        else:
            require_repair_coverage(view)
        expected_bounds = None
        repair = view.get("retry_repair")
        if repair is not None:
            # A fresh Review must prove this exact transition. Original-only
            # observations still have the frozen bounds before that replay.
            expected_bounds = dict(before=repair["original_bound"], after=repair["expected_bound_after_repair"])
        qa = _qa(pending, args, result["qa"], work, dict(before=result["original_report_sha256"],
                                                     after=review.get("report_sha256")),
                 expected_bounds=expected_bounds)
    selected = view.get("retry_feasibility")
    partial = selected is not None and selected["decision"] == "partial"
    complete = not partial and review["status"] == qa["status"] == "passed"
    result = dict(schema="sensei.code.architecture-observation/1.0", run_id=result["run_id"],
                  evidence_mode=result["evidence_mode"], state="observed" if complete else "incomplete", review=review, qa=qa,
                  approval_sha256=result["approval_sha256"], subject=result["subject"],
                  cross_repository=len(result["review"]["before"]) > 1, delivery_authorized=False,
                  publication=None, independently_accepted=False, resolved=False, new_model_calls=0)
    if selected is not None:
        result["retry_feasibility"] = selected
    return result
