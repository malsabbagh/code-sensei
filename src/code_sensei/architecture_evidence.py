"""Read-only ReviewSensei R1 consumer. Evidence never supplies executable policy."""
from __future__ import annotations

import functools
import hashlib
import re
import unicodedata
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from .candidate_receipt import _source
from .errors import CodeSenseiError
from .local_provider_tasks import _repository
from .paths import safe_relative
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, loads, screen_sensitive
from .workspace import git


def require(condition, code="architecture_invalid"):
    if not condition:
        raise CodeSenseiError(code, "Architecture evidence or authority did not match. "
                              "Preserve history and inspect the exact inputs.", exit_code=3)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def h(value):
    return sha(canonical_bytes(value))


def document(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_DOCUMENT_BYTES + 1)
    value = loads(raw)
    screen_sensitive(value)
    return value, sha(raw)


def closed(value, fields):
    require(type(value) is dict and set(value) == set(fields.split()))


def label(value):
    return type(value) is str and bool(value.strip()) and value.isprintable()


def instant(value):
    try:
        require(type(value) is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value))
        return datetime.fromisoformat(value)
    except ValueError:
        require(False, "architecture_timestamp_invalid")


def unique(rows, key):
    index = {key(row): row for row in rows}
    require(len(rows) == len(index), "architecture_duplicate")
    return index


@functools.cache
def validators():
    base = files("code_sensei.resources").joinpath("schemas/v2.14")
    schemas = {kind: loads(base.joinpath(f"architecture-{kind}-v1.schema.json").read_bytes())
               for kind in ("baseline", "request", "report")}
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values())
    return {k: Draft202012Validator(s, registry=registry) for k, s in schemas.items()}


def manifest(root, pin, base, diff, fixture, environment):
    # Same physical inventory and bounds as the portable candidate path.
    result = dict(schema="sensei.candidate/1.0", repository=str(root), base_commit=base,
                  commit=pin["commit"], tree=pin["tree"], diff_sha256=diff, dirty=False,
                  untracked_sha256=h([]), fixture_sha256=fixture, environment_sha256=environment)
    _source(root, result, include_changes=False)
    return result


def _alias(path):
    return unicodedata.normalize("NFC", path).casefold()


def _matches(path, pattern):
    parts, tokens = path.split("/"), pattern.split("/")
    # Segment globs never cross a slash. A whole ** segment also accepts zero.
    reachable = {0}
    for token in tokens:
        if not reachable:
            return False
        if token == "**":
            reachable = set(range(min(reachable), len(parts) + 1))
        else:
            reachable = {i + 1 for i in reachable if i < len(parts) and fnmatchcase(parts[i], token)}
    return len(parts) in reachable


def sources(snapshot, roots, subject, inventory_digest):
    pins = unique(snapshot, lambda p: p["repo_id"])
    require(list(pins) == sorted(roots) and len(set(roots.values())) == len(roots),
            "architecture_vector_mismatch")
    identities, entries = {}, {}
    for repo, pin in pins.items():
        root = roots[repo]
        observed = _repository(root)
        require(observed["head"] == pin["commit"], "architecture_stale_source")
        identities[repo] = observed["identity"]
        manifest(root, pin, pin["commit"], sha(b""), h([]), h([]))
        raw = git(root, "ls-tree", "-rz", "--full-tree", pin["commit"], binary=True)
        require(raw, "architecture_incomplete")
        paths, inventory = {}, []
        for entry in raw.rstrip(b"\0").split(b"\0"):
            header, path = entry.split(b"\t", 1)
            mode, _, blob = header.decode().split()
            paths[path.decode()] = blob
            inventory.append([path.decode(), mode, blob])
        if repo == subject:
            require(h(sorted(inventory)) == inventory_digest, "architecture_inventory_mismatch")
        require(len(set(map(_alias, paths))) == len(paths), "architecture_path_alias")
        entries[repo] = paths
    require(len(set(identities.values())) == len(roots), "architecture_repository_alias")
    return identities, entries


def _evidence(row, rule, roots, entries, lengths):
    subject, scope = row["repo_id"], safe_relative(row["scope"])
    anchors = row["evidence"]
    require(anchors and (anchors[0]["repo_id"], anchors[0]["path"]) == (subject, scope),
            "architecture_anchor_missing")
    unique(anchors, lambda a: (a["repo_id"], a["path"], a["line"]))
    if rule["kind"] == "contract":
        require([(a["repo_id"], a["path"]) for a in anchors] ==
                [(subject, scope), (rule["peer"], rule["target"])], "architecture_missing_endpoint")
    elif rule["kind"] == "no_cycles" and "finding_id" in row:
        require(len(anchors) >= 2, "architecture_missing_endpoint")
    for anchor in anchors:
        repo, path, oid = anchor["repo_id"], safe_relative(anchor["path"]), anchor["blob"]
        require(entries.get(repo, {}).get(path) == oid and
                (repo == subject or rule["kind"] in ("contract", "retry_amplification")),
                "architecture_blob_mismatch")
        if oid not in lengths:
            lengths[oid] = max(1, len(git(roots[repo], "cat-file", "blob", oid, binary=True).splitlines()))
        require(1 <= anchor["line"] <= anchor["end_line"] <= lengths[oid], "architecture_line_mismatch")


def audit(request, report, baseline, approved, report_pin, roots):
    """Check native bindings and mandatory coverage without interpreting product source."""
    require(isinstance(request, dict) and request.get("baseline") is not None
            and request.get("baseline_digest") is not None and baseline is not None,
            "architecture_not_confirmed")
    for kind, obj in (("baseline", baseline), ("request", request), ("report", report)):
        require(validators()[kind].is_valid(obj), "architecture_schema_invalid")
    require(baseline == request["baseline"] and h(baseline) == approved == request["baseline_digest"]
            and baseline["project_id"] == request["project_id"] and baseline["approved_by"].strip()
            and report["baseline_revision"] == baseline["revision"], "architecture_baseline_mismatch")
    require(report_pin == report["report_digest"] == h({k: v for k, v in report.items() if k != "report_digest"})
            and report["request_digest"] == h(request)
            and all(request[k] == report[k] for k in ("snapshot", "project_id", "repo_id", "evaluated_at",
                                                        "mode", "profile", "baseline_digest")),
            "architecture_report_mismatch")
    require(report["analyzer_version"] == "1.0.0" and request["profile"] == "static-v1"
            and report["execution"] == "completed" and report["conclusion"] in ("aligned", "drift"),
            "architecture_incomplete")
    # Native --verify rebuilds each snapshot without comparison history.
    if any(row.get("comparison") is not None for section in ("retry_assessments", "findings")
           for row in report.get(section) or []):
        raise CodeSenseiError(
            "architecture_standalone_audit_required",
            "Supply a standalone full audit for each snapshot. Run architecture-audit without --compare.",
            exit_code=3,
        )
    now = datetime.now(timezone.utc)
    at = instant(request["evaluated_at"])
    require(at <= now, "architecture_future_audit")
    subject = request["repo_id"]
    repos = unique(baseline["repositories"], lambda r: r["repo_id"])
    require(subject in repos and set(repos) == set(roots), "architecture_vector_mismatch")
    unique(baseline["modules"], lambda m: (m["repo_id"], m["module_id"]))
    require(all(r["default_ref"].strip() for r in repos.values())
            and all(m["repo_id"] in repos for m in baseline["modules"]))
    rules = unique(baseline["rules"], lambda r: r["rule_id"])
    require("_inventory" not in rules)
    exceptions = unique(baseline["exceptions"], lambda e: e["exception_id"])
    unique(baseline["exceptions"], lambda e: (e["rule_id"], e["path"]))
    active = {}
    for ex in exceptions.values():
        expiry = instant(ex["expires_at"])
        require(not at < expiry <= now, "architecture_exception_expired")
        require(ex["rule_id"] in rules and rules[ex["rule_id"]]["repo_id"] == ex["repo_id"]
                and any(_matches(ex["path"], p) for p in rules[ex["rule_id"]]["scope"])
                and ex["owner"].strip() and ex["rationale"].strip())
        if at < expiry:
            key = (ex["rule_id"], safe_relative(ex["path"]))
            require(key not in active, "architecture_duplicate")
            active[key] = ex["exception_id"]

    identities, entries = sources(request["snapshot"], roots, subject, report["inventory_digest"])
    from .architecture_retry import (RETRY_OBLIGATIONS, validate_retry_anchors, validate_retry_assessment,
                                     validate_retry_finding, validate_retry_policy)
    required, documents = set(), {}
    for rid, rule in rules.items():
        doc = rule["document"]
        require(rule["repo_id"] in repos and doc["repo_id"] in repos and rule["expected"].strip())
        require(documents.setdefault((doc["repo_id"], doc["path"]), doc) == doc,
                "architecture_policy_conflict")
        if rule["kind"] not in ("contract", "retry_amplification"):
            require(not rule["peer"])
            if rule["kind"] in ("no_cycles", "semantic"):
                require(not rule["target"])
            else:
                require(re.fullmatch(r"[\w]+(?:[.-][\w]+)*", rule["target"])
                        and (rule["kind"] != "forbidden_import" or "-" not in rule["target"]))
        content = git(roots[doc["repo_id"]], "cat-file", "blob",
                      doc["commit"] + ":" + safe_relative(doc["path"]), binary=True)
        require(sha(content) == doc["sha256"], "architecture_document_mismatch")
        if rule["kind"] == "retry_amplification":
            validate_retry_policy(rule, repos, entries if rule["repo_id"] == subject else None)
        if rule["repo_id"] != subject:
            continue
        require(rule["kind"] != "semantic" and (rule["kind"] != "contract" or
                rule["peer"] in repos and rule["peer"] != subject), "architecture_unsupported_rule")
        for pattern in rule["scope"]:
            matched = {p for p in entries[subject] if _matches(p, pattern)}
            require(matched, "architecture_incomplete")
            required.update((rid, p) for p in matched)
    coverage = unique(report["coverage"], lambda row: (row["rule_id"], row["scope"]))
    require(required and set(coverage) == required, "architecture_coverage_mismatch")
    lengths = {}
    for (rid, _), row in coverage.items():
        kind = "boundary" if rules[rid]["kind"] in ("contract", "no_cycles", "retry_amplification") else "module"
        require(row["repo_id"] == subject and row["status"] == "assessed" and row["kind"] == kind,
                "architecture_incomplete")
        _evidence(row, rules[rid], roots, entries, lengths)
    assessments = unique(report.get("retry_assessments") or [], lambda a: (a["repo_id"], a["rule_id"]))
    required_assessments = {(subject, rid) for rid, rule in rules.items()
                            if rule["repo_id"] == subject and rule["kind"] == "retry_amplification"}
    require(required_assessments <= assessments.keys(), "architecture_incomplete")
    require(assessments.keys() == required_assessments, "architecture_coverage_mismatch")
    for (_, rid), row in assessments.items():
        assessment = validate_retry_assessment(row, rules[rid], require_proven=True)
        # The v1 wire schema also represents unknown paths. The static producer
        # cannot establish a proven invocation for a layer with no named entry.
        if any(not label(step.get("entry")) for step in rules[rid]["retry_policy"]["path"]):
            raise CodeSenseiError(
                "architecture_retry_entry_required",
                "A proven retry path needs a named entry at each layer. "
                "Obtain a complete policy and rerun the standalone architecture audit.",
                exit_code=3,
            )
        require("unknown" not in assessment["obligations"].values(), "architecture_incomplete")
    findings = unique(report["findings"], lambda f: f["finding_id"])
    unique(report["findings"], lambda f: (
        f["rule_id"], f["scope"],
        f.get("obligation") if rules.get(f["rule_id"], {}).get("kind") == "retry_amplification" else None,
    ))
    reported_obligations = {}
    for fid, finding in findings.items():
        rid, scope = key = (finding["rule_id"], finding["scope"])
        require(key in coverage, "architecture_coverage_mismatch")
        if rules[rid]["kind"] == "retry_amplification":
            cov_ev = coverage[key]["evidence"]
            require(cov_ev and finding["evidence"][:len(cov_ev)] == cov_ev
                    and finding["repo_id"] == subject and finding["expected"] == rules[rid]["expected"])
            _evidence(finding, rules[rid], roots, entries, lengths)
            validate_retry_finding(finding, rules[rid], assessments[(subject, rid)])
            reported_obligations.setdefault(rid, set()).add(finding["obligation"])
            require(finding["disposition"] in ("confirmed_drift", "approved_exception"),
                    "architecture_incomplete")
            require(finding["exception_id"] == active.get(key)
                    and finding["disposition"] == ("approved_exception" if key in active else "confirmed_drift"),
                    "architecture_disposition_mismatch")
        else:
            require(finding["evidence"] == coverage[key]["evidence"]
                    and finding["repo_id"] == subject and finding["expected"] == rules[rid]["expected"])
            _evidence(finding, rules[rid], roots, entries, lengths)
            expected = h([request["project_id"], subject, rid, scope,
                          [[a["repo_id"], a["path"], a["line"]] for a in finding["evidence"]]])
            require(finding["disposition"] in ("confirmed_drift", "approved_exception"),
                    "architecture_incomplete")
            require(fid == expected and finding["exception_id"] == active.get(key)
                    and finding["disposition"] == ("approved_exception" if key in active else "confirmed_drift"),
                    "architecture_disposition_mismatch")
    for rid, rule in rules.items():
        if rule["repo_id"] == subject and rule["kind"] == "retry_amplification":
            obligations = assessments[(subject, rid)]["obligations"]
            failing = {k for k in RETRY_OBLIGATIONS if obligations[k] == "fail"}
            require(failing <= reported_obligations.get(rid, set()), "architecture_conclusion_mismatch")
    # Drift findings already prove every factor. Aligned policies have no
    # finding, so their coverage rows must supply the same pinned evidence.
    for (rid, _), row in coverage.items():
        if rules[rid]["kind"] == "retry_amplification" and rid not in reported_obligations:
            validate_retry_anchors(assessments[(subject, rid)], row["evidence"])
    drift = any(f["disposition"] == "confirmed_drift" for f in findings.values())
    require(report["conclusion"] == ("drift" if drift else "aligned"), "architecture_conclusion_mismatch")
    return identities, entries, rules, coverage, findings


def manager_binding(wrapper, request, finding, request_sha, report_sha, *, target_repo, target_path):
    closed(wrapper, "schema proposal proposal_sha256 approval")
    prop = wrapper["proposal"]
    closed(prop, "project_id run_id role repository_id finding_id rule_id paths objective "
                 "request_sha256 report_sha256 baseline_sha256 vector_sha256")
    expected = dict(project_id=request["project_id"], role="code", repository_id=target_repo,
                    finding_id=finding["finding_id"], rule_id=finding["rule_id"], paths=[target_path],
                    request_sha256=request_sha, report_sha256=report_sha,
                    baseline_sha256=request["baseline_digest"], vector_sha256=h(request["snapshot"]))
    require(wrapper["schema"] == "sensei.manager.architecture.followup/1.0"
            and wrapper["proposal_sha256"] == h(prop) and label(prop["objective"]) and label(prop["run_id"])
            and all(prop[k] == v for k, v in expected.items()), "architecture_manager_mismatch")
    approval = wrapper["approval"]
    if approval is not None:
        closed(approval, "owner authority_ref proposal_sha256")
        require(label(approval["owner"]) and label(approval["authority_ref"])
                and approval["proposal_sha256"] == h(prop), "architecture_manager_mismatch")


def preview(args, *, retry_selection=None):
    request, req_sha = document(args.request)
    require(request.get("baseline") is not None and request.get("baseline_digest") is not None,
            "architecture_not_confirmed")
    report, rep_sha = document(args.report)
    baseline, _ = document(args.baseline)
    roots = {}
    for spec in args.repo:
        repo, sep, path = spec.partition("=")
        require(sep and repo not in roots and Path(path).is_absolute() and str(Path(path).resolve()) == path,
                "architecture_repository_invalid")
        roots[repo] = Path(path)
    identities, entries, rules, coverage, findings = audit(
        request, report, baseline, args.approved_baseline, args.report_digest, roots)
    assessments = unique(report.get("retry_assessments") or [], lambda a: (a["repo_id"], a["rule_id"]))
    finding = findings.get(args.finding)
    if retry_selection is not None:
        from .architecture_retry import is_retry_assessment_passing, retry_feasibility, verify_selected_evidence

        mode, evidence, evidence_sha = retry_selection
        rule_id = evidence["rule_id"]
        selected_rule = rules.get(rule_id)
        selected_assessment = assessments.get((request["repo_id"], rule_id))
        require(selected_rule is not None and selected_rule["kind"] == "retry_amplification"
                and selected_assessment is not None, "architecture_retry_evidence_mismatch")
        verify_selected_evidence(evidence, request, report, selected_rule, selected_assessment)
        if not args.finding:
            require(not args.manager and is_retry_assessment_passing(selected_assessment, selected_rule),
                    "architecture_not_confirmed")
            return dict(
                schema="sensei.code.architecture-preview/1.0", state="no_change", proposed_scope=[],
                retry_feasibility=retry_feasibility(
                    mode=mode, request=request, report=report, assessment=selected_assessment,
                    policy=selected_rule["retry_policy"], evidence_sha256=evidence_sha,
                ),
                delivery_authorized=False, independently_accepted=False, publication=None, new_model_calls=0,
            )
        require(finding is not None and finding["rule_id"] == rule_id, "architecture_retry_evidence_mismatch")
    require(finding and finding["disposition"] == "confirmed_drift", "architecture_not_confirmed")
    rule = rules[finding["rule_id"]]
    repo, scope = request["repo_id"], safe_relative(finding["scope"])
    target_repo, target_path = repo, scope
    retry_repair = None
    sibling_findings = None
    if rule["kind"] == "retry_amplification":
        from .architecture_retry import select_retry_repair
        retry_repair = select_retry_repair(finding, rule, assessments[(repo, rule["rule_id"])], entries, repo)
        target_repo, target_path = retry_repair["repo_id"], retry_repair["path"]
        literal = roots[target_repo] / target_path
        require(not re.match(r"^[A-Za-z]:", target_path) and literal.resolve(strict=True) == literal,
                "architecture_protected_scope")
        require(not re.search(r"(^|[/._-])(tests?|specs?|oracle|baseline|policy|rules?|adr|checks?)([/._-]|$)",
                              target_path, re.I), "architecture_protected_scope")
        require(not any(f["rule_id"] != rule["rule_id"] and (f["repo_id"], f["scope"]) == (repo, scope)
                        for f in findings.values()), "architecture_conflicting_scope")
        require(not any(f["rule_id"] != rule["rule_id"] and (f["repo_id"], f["scope"]) == (target_repo, target_path)
                        for f in findings.values()), "architecture_conflicting_scope")
        require(not target_path.startswith(("-", ":")) and not any(
            _alias(target_path) == _alias(r["document"]["path"]) and r["document"]["repo_id"] == target_repo
            for r in rules.values()), "architecture_protected_scope")
        sibling_findings = sorted(
            (f for f in findings.values() if f["rule_id"] == rule["rule_id"] and f["scope"] == scope
             and f["disposition"] == "confirmed_drift"),
            key=lambda f: f["obligation"],
        )
        proposed_scope = [dict(path=target_path, operation="modify", blob=entries[target_repo][target_path])]
    else:
        literal = roots[repo] / scope
        require(not re.match(r"^[A-Za-z]:", scope) and literal.resolve(strict=True) == literal,
                "architecture_protected_scope")
        require(sum((f["repo_id"], f["scope"]) == (repo, scope) for f in findings.values()) == 1,
                "architecture_conflicting_scope")
        require(not scope.startswith(("-", ":")) and not any(
            _alias(scope) == _alias(r["document"]["path"]) and r["document"]["repo_id"] == repo
            for r in rules.values()), "architecture_protected_scope")
        proposed_scope = [dict(path=scope, operation="modify", blob=entries[repo][scope])]
    if args.manager:
        manager_binding(document(args.manager)[0], request, finding, req_sha, rep_sha,
                        target_repo=target_repo, target_path=target_path)
    selected = coverage.get((rule["rule_id"], scope))
    require(selected is not None, "architecture_coverage_mismatch")
    result = dict(schema="sensei.code.architecture-preview/1.0", request=request,
                  report_digest=report["report_digest"], report_sha256=rep_sha, analyzer_version=report["analyzer_version"],
                  repository_identities=identities, repositories={k: str(v) for k, v in roots.items()},
                  finding=finding, rule=rule, coverage=selected,
                  proposed_scope=proposed_scope,
                  delivery_authorized=False, publication=None, independently_accepted=False)
    if retry_repair is not None:
        result["retry_repair"] = retry_repair
        result["sibling_findings"] = sibling_findings
    if retry_selection is not None:
        result["retry_feasibility"] = retry_feasibility(
            mode=mode, request=request, report=report, assessment=selected_assessment,
            policy=selected_rule["retry_policy"], evidence_sha256=evidence_sha, finding=finding, repair=retry_repair,
        )
    return result
