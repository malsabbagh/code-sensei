"""R6 bounded service-only retry-amplification repair pilot (#152-#155).

Uses disposable Git repositories and protocol doubles only (no real inference or network).
"""
from __future__ import annotations

import copy
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from code_sensei.architecture_evidence import audit, h, sha, validators
from code_sensei.architecture_observation import _build_receipt, _qa_row, _qa_transition, _review
from code_sensei.architecture_repair import command, fingerprint
from code_sensei.architecture_retry import RETRY_EVIDENCE_SCHEMA, retry_finding_id
from code_sensei.cli import parser
from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store
from code_sensei.story_routing import read_story_routing

R6_FIX = Path(__file__).parent / "fixtures/architecture/r6"
PAYMENT = {"amount": 100, "currency": "USD"}
LEDGER_RESULT = {"status": "accepted", "receipt": "test-payment-1"}
FAILURE_SCENARIO_SHA256 = h({"request": PAYMENT, "failure": "timeout"})


def service_boundary(repo: str) -> dict:
    return {
        "operation": "POST /v1/payments", "dependency": "ledger-api", "repair_repo_id": repo,
        "repair_path": "service.py" if repo == "app" else "service/billing.py", "entry": "charge_ledger",
    }


def final_error_contract(repo: str) -> dict:
    error, code = ("RuntimeError", "ledger_503") if repo == "app" else ("TimeoutError", "exhausted")
    injected = {"error": error, "error_code": code if repo == "app" else "fixed failure"}
    return {**service_boundary(repo), "error": error, "error_code": code, "propagated_last_failure": True,
            "injected_failure": injected, "outgoing_failure": injected.copy(),
            "scenario_sha256": FAILURE_SCENARIO_SHA256, "attempts": 3}


def success_contract(repo: str) -> dict:
    return {**service_boundary(repo), "calls": 1, "request_sha256": h(PAYMENT), "result_sha256": h(LEDGER_RESULT)}


def count_contract(repo: str, policy_digest: str) -> dict:
    return dict(service_boundary(repo), proven_bound=3, max_total_attempts=3, policy_digest=policy_digest,
                scenario_sha256=FAILURE_SCENARIO_SHA256)


def frozen_qa_digest(repo: str, policy_digest: str, peers=None) -> str:
    checks = {"RetryBound": count_contract(repo, policy_digest), "FinalError": final_error_contract(repo),
              "SuccessfulCall": success_contract(repo)}
    if peers:
        for check in checks.values():
            check["runtime_peers"] = peers
    return h({"fixture": "r6", **checks})


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", *args],
        env={
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            **{
                f"GIT_{role}_{key}": value
                for role in ("AUTHOR", "COMMITTER")
                for key, value in dict(
                    NAME="Fixture",
                    EMAIL="fixture@example.invalid",
                    DATE="2026-12-26T00:00:00Z",
                ).items()
            },
        },
    ).decode().strip()


def write(path: Path, obj) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, sort_keys=True) + "\n")
    return path


def _inventory(repo: Path) -> str:
    entries = []
    for line in git(repo, "ls-tree", "-r", "HEAD").splitlines():
        meta, rel = line.split("\t", 1)
        mode, _, oid = meta.split()
        entries.append([rel, mode, oid])
    return h(sorted(entries))


def _pin(repo: Path, repo_id: str) -> dict:
    return dict(
        repo_id=repo_id,
        commit=git(repo, "rev-parse", "HEAD"),
        tree=git(repo, "rev-parse", "HEAD^{tree}"),
    )


def _line_of(repo: Path, rel: str, marker: str) -> int:
    lines = (repo / rel).read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(lines, 1):
        if marker in line:
            return idx
    return 1


HTTP_CLIENT_PY = '''"""Owner retry layer: preserves retries, backoff, jitter, and final error propagation."""
import random

RETRY_OWNER = True
MAX_RETRIES = 2  # 3 total attempts
BACKOFF_BASE = 0.01
JITTER = True


def send_request(transport, payload, *, sleep=lambda _s: None, rng=None):
    rng = rng or random.Random(0)
    last_error = None
    for attempt in range(MAX_RETRIES + 1):
        try:
            return transport(payload)
        except RuntimeError as exc:
            last_error = exc
            if attempt < MAX_RETRIES:
                delay = BACKOFF_BASE * (2 ** attempt) + (rng.random() * 0.005 if JITTER else 0.0)
                sleep(delay)
    raise last_error
'''

SERVICE_RETRYING_PY = '''"""Redundant service retry loop (3x amplification)."""
from http_client import send_request

MAX_RETRIES = 2  # redundant retry loop


def charge_ledger(transport, payload, *, sleep=lambda _s: None):
    last_error = None
    for _ in range(MAX_RETRIES + 1):
        try:
            return send_request(transport, payload, sleep=sleep)
        except RuntimeError as exc:
            last_error = exc
    raise last_error
'''

SERVICE_FIXED_PY = '''"""Bounded service pass-through: delegates retries exclusively to http_client."""
from http_client import send_request

MAX_RETRIES = 0  # single pass; owner retries in http_client


def charge_ledger(transport, payload, *, sleep=lambda _s: None):
    return send_request(transport, payload, sleep=sleep)
'''

GATEWAY_PASSTHROUGH_PY = '''"""Gateway entry point without retries."""
from service import charge_ledger

MAX_RETRIES = 0


def handle_payment(transport, payload, *, sleep=lambda _s: None):
    return charge_ledger(transport, payload, sleep=sleep)
'''

GATEWAY_RETRYING_PY = '''"""Gateway entry point with redundant retry loop."""
from service import charge_ledger

MAX_RETRIES = 2


def handle_payment(transport, payload, *, sleep=lambda _s: None):
    last_error = None
    for _ in range(MAX_RETRIES + 1):
        try:
            return charge_ledger(transport, payload, sleep=sleep)
        except RuntimeError as exc:
            last_error = exc
    raise last_error
'''

CHECK_PY = '''"""Behavioral check verifying <=3 attempts, owner backoff/jitter, and final error propagation."""
from gateway import handle_payment

# 1. Persistent failure must execute at most 3 attempts and propagate final error.
calls = []
sleeps = []

def always_fail(_payload):
    calls.append(RuntimeError("ledger_503"))
    raise calls[-1]

try:
    handle_payment(always_fail, {"amount": 100}, sleep=sleeps.append)
except RuntimeError as exc:
    assert exc is calls[-1], "service replaced the final downstream error"
    assert str(exc) == "ledger_503", exc
else:
    raise SystemExit("expected final error propagation")

assert len(calls) == 3, f"expected 3 attempts, got {len(calls)}"
assert len(sleeps) == 2 and all(d > 0 for d in sleeps), f"expected backoff+jitter sleeps, got {sleeps}"

# 2. Transient failure on first two attempts succeeds on attempt 3.
state = {"n": 0}
def fail_twice(_payload):
    assert _payload == {"amount": 100}, "service changed the payment"
    state["n"] += 1
    if state["n"] < 3:
        raise RuntimeError("transient_503")
    return {"status": "ok"}

assert handle_payment(fail_twice, {"amount": 100}, sleep=lambda _s: None) == {"status": "ok"}
assert state["n"] == 3
raise SystemExit(0)
'''

POLICY_MD = (
    b"# Resilience Policy RESILIENCE-001\n"
    b"At most 3 total attempts per request across gateway -> service -> http-client.\n"
    b"Only http-client may retry, with backoff and jitter.\n"
)


def build_single_repo_fixture(root: Path, *, gateway_retries: int = 0, service_retries: int = 2,
                              client_retries: int = 2, max_total_attempts: int = 3,
                              non_retryable: bool = False):
    repo = root / "app"
    repo.mkdir(parents=True, exist_ok=True)
    git(repo, "init", "-q", "-b", "main", "--object-format=sha1")
    (repo / "docs").mkdir(parents=True, exist_ok=True)
    (repo / "docs/policy.md").write_bytes(POLICY_MD)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "approve policy")
    policy_commit = git(repo, "rev-parse", "HEAD")

    (repo / "gateway.py").write_text(GATEWAY_RETRYING_PY if gateway_retries else GATEWAY_PASSTHROUGH_PY)
    (repo / "service.py").write_text(SERVICE_RETRYING_PY if service_retries else SERVICE_FIXED_PY)
    (repo / "http_client.py").write_text(HTTP_CLIENT_PY)
    (repo / "check.py").write_text(CHECK_PY)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "fixture state")

    baseline = dict(
        schema="architecture-baseline/v1",
        project_id="payments-single",
        revision="r6-v1",
        approved_by="Architecture Board",
        exceptions=[],
        modules=[],
        repositories=[dict(repo_id="app", default_ref="refs/heads/main")],
        rules=[
            dict(
                rule_id="RESILIENCE-001",
                repo_id="app",
                kind="retry_amplification",
                scope=["gateway.py"],
                target="ledger-api",
                peer="app",
                expected=(
                    f"At most {max_total_attempts} total attempts per request across "
                    "gateway -> service -> http-client for POST /v1/payments -> ledger-api; "
                    "only http-client may retry with backoff and jitter."
                ),
                document=dict(
                    repo_id="app",
                    commit=policy_commit,
                    path="docs/policy.md",
                    sha256=sha(POLICY_MD),
                ),
                retry_policy=dict(
                    id="RESILIENCE-001",
                    operation="POST /v1/payments",
                    dependency="ledger-api",
                    max_total_attempts=max_total_attempts,
                    max_retry_layers=1,
                    retry_owner="http-client",
                    require_backoff=True,
                    require_jitter=True,
                    unit="attempts_per_request",
                    path=[
                        dict(layer="gateway", repo_id="app", module="gateway.py",
                             entry="handle_payment", default_unit="retries"),
                        dict(layer="service", repo_id="app", module="service.py",
                             entry="charge_ledger", default_unit="retries"),
                        dict(layer="http-client", repo_id="app", module="http_client.py",
                             entry="send_request", default_unit="retries"),
                    ],
                ),
            )
        ],
    )
    return repo, baseline


def make_retry_request(repo: Path, baseline: dict, *, repo_id: str | None = None,
                       snapshot: list[dict] | None = None,
                       evaluated_at: str = "2026-12-26T00:00:00Z") -> dict:
    snap = snapshot if snapshot is not None else [_pin(repo, "app")]
    return dict(
        schema="architecture-request/v1",
        project_id=baseline["project_id"],
        repo_id=repo_id or baseline["repositories"][0]["repo_id"],
        baseline=baseline,
        baseline_digest=h(baseline),
        snapshot=snap,
        evaluated_at=evaluated_at,
        profile="static-v1",
        mode="full",
    )


def make_retry_report(repos: dict[str, Path], request: dict, layer_retries: dict[str, int], *,
                      bound_status: str = "proven", predicate: str = "5xx_timeout",
                      owner_flags: dict[str, str] | None = None,
                      previous_bound: int | None = None, comparison_status: str = "introduced") -> dict:
    rule = request["baseline"]["rules"][0]
    policy = rule["retry_policy"]
    subject = request["repo_id"]
    factors = []
    evidence = []
    for step in policy["path"]:
        r_id = step["repo_id"]
        rel = step["module"]
        raw = layer_retries[step["layer"]]
        is_owner = step["layer"] == policy["retry_owner"]
        retrying = raw > 0
        line = _line_of(repos[r_id], rel, "MAX_RETRIES")
        factors.append(
            dict(
                layer=step["layer"],
                repo=r_id,
                file=rel,
                line=line,
                raw_value=None if bound_status == "unknown" and not is_owner else raw,
                raw_unit="unknown" if bound_status == "unknown" and not is_owner else "retries",
                normalized_attempts=None if bound_status == "unknown" and not is_owner else raw + 1,
                is_owner=is_owner,
                backoff="unknown" if bound_status == "unknown" and not is_owner else ("enabled" if retrying else "not_applicable"),
                jitter="unknown" if bound_status == "unknown" and not is_owner else ("enabled" if retrying else "not_applicable"),
                retryable_predicate=predicate,
                budget_scope="unknown" if bound_status == "unknown" and not is_owner else ("local" if retrying else "none"),
            )
        )
        evidence.append(
            dict(
                repo_id=r_id,
                path=rel,
                blob=git(repos[r_id], "rev-parse", f"HEAD:{rel}"),
                line=line,
                end_line=line,
            )
        )

    if bound_status == "unknown":
        proven_bound = None
        active_layers = None
        obligations = {k: "unknown" for k in ("budget", "retry_layers", "owner", "backoff", "jitter")}
        unknown_reasons = ["unknown_sdk_default:service"]
        execution, conclusion, cov_status = "partial", "incomplete", "unknown"
        findings = []
        comparison = None
    else:
        proven_bound = math.prod(f["normalized_attempts"] for f in factors)
        active_layers = sum(1 for f in factors if f["normalized_attempts"] > 1)
        obligations = dict(
            budget="pass" if proven_bound <= policy["max_total_attempts"] else "fail",
            retry_layers="pass" if active_layers <= policy["max_retry_layers"] else "fail",
            owner="pass" if all(f["normalized_attempts"] == 1 for f in factors if not f["is_owner"]) else "fail",
            backoff="not_applicable" if active_layers == 0 else "pass",
            jitter="not_applicable" if active_layers == 0 else "pass",
        )
        if owner_flags:
            owner = next(f for f in factors if f["is_owner"])
            owner.update(owner_flags)
            for flag, value in owner_flags.items():
                obligations[flag] = {"disabled": "fail", "unknown": "unknown"}[value]
        unknown_reasons = []
        execution = "completed"
        cov_status = "assessed"
        comparison = None
        if previous_bound is not None:
            delta = round(((proven_bound - previous_bound) / previous_bound) * 100) if previous_bound else 0
            comparison = dict(
                status=comparison_status,
                previous_bound=previous_bound,
                current_bound=proven_bound,
                delta_percent=delta,
                introducing_layers=[],
            )
        findings = []
        for ob in ("budget", "retry_layers", "owner", "backoff", "jitter"):
            if obligations[ob] == "fail":
                findings.append(
                    dict(
                        finding_id=retry_finding_id(rule["rule_id"], policy["operation"], policy["dependency"], ob),
                        rule_id=rule["rule_id"],
                        repo_id=subject,
                        scope=rule["scope"][0],
                        disposition="confirmed_drift",
                        exception_id=None,
                        expected=rule["expected"],
                        evidence=copy.deepcopy(evidence),
                        operation=policy["operation"],
                        dependency=policy["dependency"],
                        obligation=ob,
                        unit="attempts_per_request",
                        proven_bound=proven_bound,
                        limit=policy["max_total_attempts"],
                        ordered_factors=copy.deepcopy(factors),
                        obligations=copy.deepcopy(obligations),
                        bound_status="proven",
                        unknown_reasons=[],
                        basis="static_worst_case_bound",
                        comparison=comparison,
                    )
                )
        conclusion = "drift" if findings else "aligned"

    assessment = dict(
        rule_id=rule["rule_id"],
        repo_id=subject,
        operation=policy["operation"],
        dependency=policy["dependency"],
        unit="attempts_per_request",
        proven_bound=proven_bound,
        limit=policy["max_total_attempts"],
        max_retry_layers=policy["max_retry_layers"],
        active_retry_layers=active_layers,
        retry_owner=policy["retry_owner"],
        ordered_factors=factors,
        obligations=obligations,
        bound_status=bound_status,
        unknown_reasons=unknown_reasons,
        basis="static_worst_case_bound",
        comparison=comparison,
    )
    report = dict(
        schema="architecture-report/v1",
        analyzer_version="1.0.0",
        project_id=request["project_id"],
        repo_id=subject,
        baseline_digest=request["baseline_digest"],
        baseline_revision=request["baseline"]["revision"],
        snapshot=request["snapshot"],
        evaluated_at=request["evaluated_at"],
        mode=request["mode"],
        profile=request["profile"],
        request_digest=h(request),
        execution=execution,
        conclusion=conclusion,
        coverage=[
            dict(
                rule_id=rule["rule_id"],
                repo_id=subject,
                scope=rule["scope"][0],
                kind="boundary",
                status=cov_status,
                reason="unknown_sdk_default:service" if cov_status == "unknown" else "",
                evidence=[] if cov_status == "unknown" else copy.deepcopy(evidence[:1] if findings else evidence),
            )
        ],
        findings=findings,
        retry_assessments=[assessment],
        inventory_digest=_inventory(repos[subject]),
    )
    report["report_digest"] = h(report)
    return report


def write_r6_provider(root: Path, *, mode: str = "fix_service", fixed_service: str = SERVICE_FIXED_PY) -> Path:
    binary = root / "codex"
    binary.write_text(
        "#!" + sys.executable + "\n"
        + f"MODE = {mode!r}\n"
        + f"FIXED_SERVICE = {fixed_service!r}\n"
        + f"HTTP_CLIENT = {HTTP_CLIENT_PY!r}\n"
        + r'''
import json, sys
from pathlib import Path
root = Path(__file__).parent
payload = json.loads(sys.stdin.read().split("STAGE_INPUT_ENVELOPE_JSON:\n")[1])
stage = payload["stage"]
with (root / "calls").open("a") as f:
    f.write(stage + "\n")
if MODE == "record_inputs":
    with (root / "stage-inputs.jsonl").open("a") as stream:
        stream.write(json.dumps(payload) + "\n")
if MODE == "pause_after_launch":
    import fcntl, time
    with (root / "fixture-active").open("a") as lifetime:
        fcntl.flock(lifetime, fcntl.LOCK_EX)
        (root / "fixture-ready").touch()
        deadline = time.monotonic() + 30
        while not (root / "fixture-release").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
    raise SystemExit(0)
target = "service.py"
if MODE == "fix_sibling":
    target = "service/billing.py"
if stage == "ImplementationPlanner":
    value = dict(
        summary="Remove redundant service retry loop only",
        steps=[dict(step_id="dedupe-retry", order=1, description="Delegate retries to http_client",
                    target_paths=[target], verification_checks=["retry-bound"])],
        scope_summary=[target],
        risks=[],
    )
elif stage == "Coder":
    changes = [dict(path=target, content=FIXED_SERVICE)]
    if MODE == "touch_client":
        changes.append(dict(path="http_client.py", content=HTTP_CLIENT + "\n# tampered\n"))
    value = dict(
        summary="Leave retries to the policy owner",
        changes=changes,
        claimed_steps=["dedupe-retry"],
        claimed_outcomes=["ac-1"],
        claimed_effects=["modify"],
        claimed_checks=[],
        unresolved_work=[],
    )
else:
    value = dict(summary="Bounded service-only repair verified", clean=True, findings=[])
Path(sys.argv[sys.argv.index("--output-last-message") + 1]).write_text(json.dumps(value))
if MODE != "missing_turn_start":
    print('{"type":"turn.started"}')
print('{"type":"turn.completed"}')
'''
    )
    binary.chmod(0o700)
    return binary


def make_plan(root: Path, view: dict, *, key: str = "r6-pilot", repo_name: str = "app") -> dict:
    return dict(
        schema="sensei.code.architecture-plan/1.0",
        key=key,
        expires_at="2099-01-01T00:00:00Z",
        evidence_mode="fixture",
        effect="propose_only",
        scope=view["proposed_scope"],
        route=dict(
            provider="codex",
            model="fixture",
            route_id="r6-pilot",
            profile_id="r6-pilot",
            harness="codex",
            route_mode="live_provider",
            qualified=True,
            health="healthy",
            capabilities=["plan", "edit", "review"],
        ),
        checks=[dict(check_id="retry-bound", path="check.py", sha256=fingerprint(root / repo_name / "check.py"))],
        qa=dict(
            obligation_id="RESILIENCE-001",
            check_ids=["FinalError", "RetryBound", "SuccessfulCall"],
            frozen_sha256=frozen_qa_digest(repo_name, view["retry_repair"]["policy_digest"],
                                           source_peers(view["request"]["snapshot"]) if repo_name == "service" else None),
        ),
    )


def make_qa_index(qa_binding: dict, phase: str, bound: int, limit: int, status: str,
                  receipt_tag: str, artifact_tag: str, finding_ids: list[str], p_digest: str | None = None) -> dict:
    policy_digest = qa_binding["policy_digest"]
    repo = qa_binding["repair_repo_id"]
    if p_digest is None:
        p_digest = policy_digest
    evidence = dict(
        oracle_sha256=h("oracle"),
        plan_sha256=h("plan-" + phase),
        receipt_sha256=h(receipt_tag),
        artifact_sha256=h(artifact_tag),
        export_sha256=h("export-" + phase),
        gate=dict(verdict=status, source_qualified=True, lineage_status="verified", cleanup_status="clean"),
        checks=[dict(
            check_id="RetryBound",
            required=True,
            status=status,
            reason="expected_mismatch" if status == "failed" else None,
            observed=dict(service_boundary(repo), proven_bound=bound, max_total_attempts=limit, policy_digest=p_digest,
                          scenario_sha256=FAILURE_SCENARIO_SHA256),
            expected=count_contract(repo, policy_digest),
        ), {
            "check_id": "FinalError", "required": True,
            "status": "passed" if bound == limit else "failed",
            "reason": None if bound == limit else "expected_mismatch",
            "expected": final_error_contract(repo),
            "observed": {**final_error_contract(repo), "attempts": bound},
        }, {
            "check_id": "SuccessfulCall", "required": True, "status": "passed", "reason": None,
            "expected": success_contract(repo), "observed": success_contract(repo),
        }],
    )
    return dict(
        schema="sensei.qa.architecture-evidence/1.0",
        project_id=qa_binding["project_id"],
        baseline_digest=qa_binding["baseline_digest"],
        baseline_revision=qa_binding["baseline_revision"],
        stage="pre_merge",
        snapshot=qa_binding[phase],
        frozen_sha256=qa_binding["contract"]["frozen_sha256"],
        rules=[dict(
            obligation_id="RESILIENCE-001",
            repo_id=qa_binding["finding"]["repo_id"],
            rule_id="RESILIENCE-001",
            status=status,
            reason="expected_mismatch" if status == "failed" else None,
            finding_ids=finding_ids,
            evidence=evidence,
        )],
    )


def write_observation_verifier(root: Path, role: str) -> Path:
    """Exercise both CLI protocols against pinned local exports without installing sibling projects."""
    binary = root / (role + "-fixture")
    binary.write_text(
        "#!" + sys.executable + " -B\n" + f"ROLE = {role!r}\n" + r'''
import hashlib
import json
import sys
from pathlib import Path

def flag(name):
    return sys.argv[sys.argv.index(name) + 1]

if ROLE == "review":
    assert sys.argv[1] == "architecture-audit" and flag("--format") == "json"
    request = Path(flag("--request")).read_bytes()
    value = json.loads(Path(flag("--verify")).read_bytes())
    assert value["request_digest"] == hashlib.sha256(request).hexdigest()
    assert value["baseline_digest"] == flag("--approved-baseline")
    assert value["report_digest"] == flag("--report-digest")
    assert value["snapshot"] == json.loads(request)["snapshot"]
else:
    assert sys.argv[1:3] == ["architecture", "verify"]
    data = Path(flag("--index")).read_bytes()
    assert hashlib.sha256(data).hexdigest() == flag("--index-sha256")
    value = json.loads(data)
    assert value["frozen_sha256"] == flag("--frozen-sha256")
    assert value["snapshot"] == json.loads(Path(flag("--snapshot")).read_bytes())
    assert value["stage"] == flag("--stage") == "pre_merge"
    context = Path(flag("--index")).with_name("context.json").read_bytes()
    assert value["context_sha256"] == hashlib.sha256(context).hexdigest()
print(json.dumps(value))
'''
    )
    binary.chmod(0o700)
    return binary


def observe_service(repos: dict[str, Path], *, fault: str = "") -> tuple[dict, dict]:
    # Use the actual pinned modules in an isolated interpreter. The gateway raises its
    # own "exhausted" exception, so its class and message alone cannot detect a swap.
    probe = """
import json, sys
from pathlib import Path
sys.path[:0] = sys.argv[1:4]
from gateway import handler
from client import ledger

transport, service = ledger.ledger_transport, handler.charge_ledger
failures, returned = [], []
fault = sys.argv[4]
request, result = json.loads(sys.argv[5]), json.loads(sys.argv[6])

def stable_fields(exc):
    return dict(error=type(exc).__name__, error_code=exc.args[0])

def record_transport(payload):
    try:
        return transport(payload)
    except TimeoutError as exc:
        failures.append((exc, stable_fields(exc)))
        raise

def record_service(payload):
    try:
        value = service(0 if fault == "request" else payload)
        return None if fault == "result" else value
    except TimeoutError as exc:
        outgoing = TimeoutError(*exc.args) if fault == "replace" else exc
        if fault == "mutate":
            outgoing.args = ("changed in place",)
        returned.append((outgoing, stable_fields(outgoing)))
        raise outgoing

ledger.ledger_transport = record_transport
handler.charge_ledger = record_service
module = Path(service.__code__.co_filename).resolve().relative_to(Path(sys.argv[2]).resolve())
boundary = dict(repair_path=module.as_posix(), entry=service.__name__)
try:
    handler.handle_payment(request)
except TimeoutError as exc:
    failure = dict(boundary, **stable_fields(exc), attempts=len(failures),
                   scenario_sha256=json.loads(sys.argv[7]),
                   propagated_last_failure=returned[-1][0] is failures[-1][0],
                   injected_failure=failures[-1][1], outgoing_failure=returned[-1][1])
forwarded = []
def succeed(payload):
    forwarded.append(json.loads(json.dumps(payload)))
    return result
ledger.ledger_transport = succeed
response = handler.handle_payment(json.loads(sys.argv[5]))
loaded = {"gateway": handler.__file__, "service": service.__code__.co_filename, "client": ledger.__file__}
print(json.dumps([failure, dict(boundary, calls=len(forwarded), request=forwarded[0], result=response), loaded]))
"""
    paths = [str(repos[k]) for k in ("gateway", "service", "client")]
    failure, success, loaded = json.loads(subprocess.check_output(
        [sys.executable, "-I", "-B", "-S", "-c", probe, *paths, fault, json.dumps(PAYMENT),
         json.dumps(LEDGER_RESULT), json.dumps(FAILURE_SCENARIO_SHA256)],
        timeout=15,
    ))
    success["request_sha256"] = h(success.pop("request"))
    success["result_sha256"] = h(success.pop("result"))
    # Measure the imported modules independently of the approved snapshot.
    measured = []
    for name, filename in loaded.items():
        path = Path(filename).resolve()
        root = path.parents[1]
        assert not git(root, "status", "--porcelain")
        git(root, "ls-files", "--error-unmatch", "--", str(path.relative_to(root)))
        measured.append(_pin(root, name))
    failure["runtime_peers"] = success["runtime_peers"] = source_peers(measured)
    service_pin = next(p for p in measured if p["repo_id"] == "service")
    failure["runtime_service"] = success["runtime_service"] = {
        "commit": service_pin["commit"], "tree": service_pin["tree"],
    }
    return failure, success


def source_peers(snapshot):
    return {p["repo_id"]: dict(commit=p["commit"], tree=p["tree"]) for p in snapshot if p["repo_id"] != "service"}


def source_identity(pin, repository):
    return dict(schema="sensei.candidate/1.0", repository=repository, base_commit=pin["commit"],
                commit=pin["commit"], tree=pin["tree"], diff_sha256=sha(b""), dirty=False,
                untracked_sha256=h([]), fixture_sha256=h({}), environment_sha256=h({}))


def write_qa_export(root: Path, binding: dict, phase: str, report_sha: str, count: dict,
                    *, receipt_repo: str = "service", final_error: dict, success: dict,
                    repo_root: Path | None = None) -> list[str]:
    before = phase == "before"
    status = "failed" if before else "passed"
    ids = binding["expected_finding_ids"] if before else []
    index = make_qa_index(binding, phase, count["proven_bound"], 3, status, "receipt-" + phase, "wheel-" + phase, ids)
    base = next(p for p in binding["before"] if p["repo_id"] == receipt_repo)
    pin = next(p for p in binding[phase] if p["repo_id"] == receipt_repo)
    evidence = index["rules"][0]["evidence"]
    for check, observation in zip(evidence["checks"], (count, final_error, success), strict=True):
        obs = dict(observation)
        svc = obs.pop("runtime_service", None)
        check["expected"]["runtime_peers"] = source_peers(binding["before"])
        check["observed"].update(obs)
        if svc is not None:
            check["runtime_service"] = {**svc, "artifact_sha256": evidence["artifact_sha256"]}
        else:
            check["runtime_service"] = {
                "commit": pin["commit"], "tree": pin["tree"], "artifact_sha256": evidence["artifact_sha256"],
            }
        if check["observed"] != check["expected"]:
            failure = {"status": "failed", "reason": "expected_mismatch"}
            check.update(failure)
            evidence["gate"]["verdict"] = "failed"
            index["rules"][0].update(failure)
        else:
            check.update({"status": "passed", "reason": None})
    receipt = {
        "repository": receipt_repo, "base_commit": base["commit"], "commit": pin["commit"], "tree": pin["tree"],
        "diff_sha256": sha(b"") if pin == base else binding["diff_sha256"],
        "output_sha256": evidence["artifact_sha256"],
    }
    evidence["receipt_sha256"] = h(receipt)
    repositories = {name: str((repo_root or (root / "multi-9")) / name) for name in ("gateway", "client", "service")}
    context = {"subject": {"builds": {"service": {"receipt": receipt}}, "repositories": repositories,
                           "snapshot": binding[phase]},
               "candidates": {p["repo_id"]: source_identity(p, repositories[p["repo_id"]])
                              for p in binding[phase] if p["repo_id"] != "service"}}
    index["context_sha256"] = fingerprint(write(root / phase / "context.json", context))
    index["report_sha256"] = report_sha
    path = write(root / phase / "index.json", index)
    prefix = "--original" if before else "--candidate"
    return [prefix + "-index", str(path), prefix + "-sha256", fingerprint(path)]


def make_manager(root: Path, req: dict, rep: dict, finding: dict, *, target_repo: str, target_path: str) -> dict:
    proposal = dict(
        project_id=req["project_id"],
        run_id="r6-mgr",
        role="code",
        repository_id=target_repo,
        finding_id=finding["finding_id"],
        rule_id=finding["rule_id"],
        paths=[target_path],
        objective=finding["expected"],
        request_sha256=fingerprint(root / "request.json"),
        report_sha256=fingerprint(root / "report.json"),
        baseline_sha256=req["baseline_digest"],
        vector_sha256=h(req["snapshot"]),
    )
    return dict(
        schema="sensei.manager.architecture.followup/1.0",
        proposal=proposal,
        proposal_sha256=h(proposal),
        approval=dict(owner="ArchitectureBoard", authority_ref="r6-fixture", proposal_sha256=h(proposal)),
    )


def build_multi_repo_fixture(root: Path, *, standalone: dict | None = None):
    """Multi-repo gateway -> service -> client matching ReviewSensei #900 topology."""
    repos = {}
    for name in ("gateway", "service", "client"):
        repo = root / name
        repo.mkdir(parents=True, exist_ok=True)
        git(repo, "init", "-q", "-b", "main", "--object-format=sha1")
        repos[name] = repo
    (repos["gateway"] / "docs").mkdir()
    doc = b"# RESILIENCE-001\nMax 3 total attempts per request across gateway -> service -> client.\n"
    (repos["gateway"] / "docs/resilience.md").write_bytes(doc)
    for layer, module in (("gateway", "handler.py"), ("service", "billing.py"), ("client", "ledger.py")):
        folder = repos[layer] / layer
        folder.mkdir()
        source = standalone["files"][layer] if standalone else "MAX_RETRIES = 2\n"
        (folder / module).write_bytes(source.encode())
    if standalone:
        (repos["service"] / "check.py").write_text(
            "from pathlib import Path\n"
            f"assert Path('service/billing.py').read_bytes() == {standalone['repair'].encode()!r}\n"
        )
    for repo in repos.values():
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "init")
    policy_commit = git(repos["gateway"], "rev-parse", "HEAD")
    baseline = dict(
        schema="architecture-baseline/v1",
        project_id="payments",
        revision="r6-v1",
        approved_by="Architecture Board",
        exceptions=[],
        modules=[],
        repositories=[dict(repo_id=name, default_ref="refs/heads/main") for name in ("client", "gateway", "service")],
        rules=[
            dict(
                rule_id="RESILIENCE-001",
                repo_id="gateway",
                kind="retry_amplification",
                scope=["gateway/handler.py"],
                target="ledger-api",
                peer="service",
                expected="Max 3 total attempts; only gateway retries with backoff and jitter.",
                document=dict(
                    repo_id="gateway",
                    commit=policy_commit,
                    path="docs/resilience.md",
                    sha256=sha(doc),
                ),
                retry_policy=dict(
                    id="RESILIENCE-001",
                    operation="POST /v1/payments",
                    dependency="ledger-api",
                    max_total_attempts=3,
                    max_retry_layers=1,
                    retry_owner="gateway",
                    require_backoff=True,
                    require_jitter=True,
                    unit="attempts_per_request",
                    path=[
                        dict(layer="gateway", repo_id="gateway", module="gateway/handler.py",
                             entry="handle_payment", default_unit="retries"),
                        dict(layer="service", repo_id="service", module="service/billing.py",
                             entry="charge_ledger", default_unit="retries"),
                        dict(layer="client", repo_id="client", module="client/ledger.py",
                             entry="post_ledger", default_unit="retries"),
                    ],
                ),
            )
        ],
    )
    snap = [_pin(repos[name], name) for name in ("client", "gateway", "service")]
    req = make_retry_request(repos["gateway"], baseline, repo_id="gateway", snapshot=snap)
    return repos, baseline, req


class R6SchemaContractTests(unittest.TestCase):
    def test_frozen_golden_fixtures_validate_against_vendored_schemas(self):
        # These historical wire examples have no accompanying Git trees.
        # The pilot below audits current, source-backed producer evidence.
        v = validators()
        baseline = json.loads((R6_FIX / "baseline.json").read_bytes())
        v["baseline"].validate(baseline)
        for name in ("1", "3", "3_resolved", "9", "9_still_violating", "27", "64", "non_retryable", "unknown_bound"):
            with self.subTest(fixture=name):
                report = json.loads((R6_FIX / f"{name}.json").read_bytes())
                v["report"].validate(report)
                self.assertEqual(report["baseline_digest"], h(baseline))
                digest = report["report_digest"]
                self.assertEqual(h({k: val for k, val in report.items() if k != "report_digest"}), digest)


class R6RetryAmplificationPilotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.state = self.root / "state"
        self.calls = self.root / "calls"
        self.env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"])
        write_r6_provider(self.root)

    def cli(self, action: str, *args: str, ok: bool = True, expected_exit: int | None = None):
        exe = os.environ.get("ARCHITECTURE_CODE_BIN")
        cmd = [exe] if exe else [sys.executable, "-B", "-m", "code_sensei"]
        proc = subprocess.run(
            [*cmd, "--state-dir", str(self.state), "architecture-repair", action, "--json", *args],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=90,
        )
        self.assertTrue(proc.stdout, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(proc.returncode == 0, ok, (proc.returncode, proc.stderr, payload.get("errors")))
        if expected_exit is not None:
            self.assertEqual(proc.returncode, expected_exit, payload)
        if action == "observe" and payload["ok"] and payload["data"]["state"] == "incomplete":
            self.assertEqual(proc.returncode, 3)
        return payload["data"] if payload["ok"] else payload["errors"][0]

    def flags(self, req: dict, rep: dict, repos: dict[str, Path], finding_id: str | None = None) -> list[str]:
        fid = finding_id or (rep["findings"][0]["finding_id"] if rep["findings"] else "none")
        args = [
            "--request", str(write(self.root / "request.json", req)),
            "--report", str(write(self.root / "report.json", rep)),
            "--baseline", str(write(self.root / "baseline.json", req["baseline"])),
            "--approved-baseline", req["baseline_digest"],
            "--report-digest", rep["report_digest"],
            "--finding", fid,
        ]
        for repo_id, path in sorted(repos.items()):
            args.extend(["--repo", f"{repo_id}={path}"])
        return args

    def selection(self, request, report, *, mode="full", **changes):
        rule = request["baseline"]["rules"][0]
        record = dict(
            schema=RETRY_EVIDENCE_SCHEMA, rule_id=rule["rule_id"], policy_sha256=h(rule["retry_policy"]),
            report_digest=report["report_digest"], snapshot_sha256=h(request["snapshot"]),
            expires_at="2099-01-01T00:00:00Z",
            ordered_attempts=[dict(layer=f["layer"], normalized_attempts=f["normalized_attempts"])
                              for f in report["retry_assessments"][0]["ordered_factors"]],
        )
        record.update(changes)
        path = write(self.root / "retry-selection.json", record)
        return ["--retry-mode", mode, "--retry-evidence", str(path)]

    def test_selected_full_holds_before_route_reservation_and_partial_has_own_approval(self):
        repo, baseline = build_single_repo_fixture(self.root, gateway_retries=2)
        req = make_retry_request(repo, baseline)
        report = make_retry_report({"app": repo}, req, {"gateway": 2, "service": 2, "http-client": 2})
        args = self.flags(req, report, {"app": repo})
        legacy = self.cli("preview", *args)
        plan = make_plan(self.root, legacy)
        run_flags = [*args, "--plan", str(write(self.root / "plan.json", plan)), "--key", plan["key"]]
        full = self.selection(req, report)
        preview = self.cli("preview", *run_flags, *full, ok=False, expected_exit=3)
        facts = preview["retry_feasibility"]
        self.assertEqual((facts["before_bound"], facts["after_bound"], facts["limit"]), (27, 9, 3))
        self.assertEqual(facts["decision"], "infeasible")
        self.assertEqual([r["layer"] for r in facts["remaining_violations"]], ["gateway"])
        self.assertTrue(facts["separate_authorization_required"])
        self.assertNotIn("approval_sha256", preview)
        self.assertNotIn(str(repo), json.dumps(preview))
        self.assertNotIn("gateway.py", json.dumps(preview))
        held = self.cli("run", *run_flags, *full, ok=False, expected_exit=3)
        self.assertEqual(held["retry_feasibility"], facts)
        self.assertEqual(held["new_model_calls"], 0)
        self.assertFalse(self.calls.exists())
        with Store(self.state, _existing_only=True) as store:
            self.assertFalse(store.has_unexpected_settings(set()))

        blocked_run = parser().parse_args([
            "--state-dir", str(self.state), "architecture-repair", "run", *run_flags, *full,
        ])
        with (patch("code_sensei.architecture_repair.refuse_unintegrated_provider") as provider_guard,
              patch("code_sensei.architecture_repair.refuse_opaque_outbound") as privacy_guard):
            self.assertEqual(command(blocked_run), held)
        provider_guard.assert_not_called()
        privacy_guard.assert_not_called()

        write_r6_provider(self.root, mode="record_inputs")
        partial = self.selection(req, report, mode="partial")
        partial_view = self.cli("preview", *args, *partial)
        plan["retry_criteria"] = dict(
            expected_sha256=partial_view["retry_criteria_expected_sha256"], additional=[],
        )
        write(self.root / "plan.json", plan)
        admitted = self.cli("preview", *run_flags, *partial)
        self.assertEqual(admitted["retry_feasibility"]["decision"], "partial")
        approval = ["--approve", admitted["approval_sha256"]]
        for partial_approval in ([], ["--approve-partial", admitted["approval_sha256"]]):
            refused = self.cli("run", *run_flags, *partial, *approval, *partial_approval, ok=False)
            self.assertEqual(refused["code"], "architecture_partial_approval_required")
        self.assertFalse(self.calls.exists())
        with Store(self.state, _existing_only=True) as store:
            self.assertFalse(store.has_unexpected_settings(set()))

        approvals = [*approval, "--approve-partial", admitted["partial_intent_sha256"]]
        partial_run = [*run_flags, *partial, *approvals]
        rejected = self.cli("run", *partial_run, ok=False)
        self.assertEqual((rejected["state"], rejected["reason"]), ("held", "rejected"))
        self.assertEqual(rejected["retry_feasibility"]["remaining_violations"], facts["remaining_violations"])
        self.assertFalse(rejected["independently_accepted"])
        self.assertFalse(rejected["delivery_authorized"])
        self.assertNotIn("portable", rejected)
        inputs = [json.loads(line) for line in (self.root / "stage-inputs.jsonl").read_text().splitlines()]
        self.assertEqual([item["stage"] for item in inputs], ["ImplementationPlanner", "Coder", "SelfReviewer"])
        actual_diff = inputs[-1]["payload"]["actual_diff"]
        file_headers = [line for line in actual_diff.splitlines() if line.startswith("diff --git ")]
        self.assertEqual(file_headers, ["diff --git a/service.py b/service.py"])
        with Store(self.state, _existing_only=True) as store:
            native = json.loads(store.get_blob(rejected["staged_sha256"]))
        self.assertEqual([r["status"] for r in native["candidate_checks"]], ["failed"])
        self.assertEqual(self.calls.read_text().splitlines(), [item["stage"] for item in inputs])
        for packet in inputs:
            payload = packet["payload"]
            self.assertIn("Partial progress only", payload["goal"])
            self.assertIn("Projected bound 27 to 9", payload["goal"])
            self.assertIn(
                "Deferred to separate authorization: total attempt limit, retry layer limit, retry ownership.",
                payload["goal"],
            )
            self.assertEqual(payload["acceptance_criteria"], [
                "Reduce the target service to one attempt and satisfy the frozen developer checks.",
                "Preserve successful calls.",
                "Preserve final error identity.",
                "Preserve required backoff on layers that still retry.",
                "Preserve required jitter on layers that still retry.",
            ])
            self.assertEqual(payload["permitted_write_scope"], ["service.py"])
            self.assertNotIn("gateway.py", json.dumps(payload))
            self.assertNotIn("http_client.py", json.dumps(payload))
        self.assertEqual(git(repo, "status", "--porcelain"), "")
        read = self.cli("read", "--key", plan["key"])
        self.assertEqual(read["retry_feasibility"], rejected["retry_feasibility"])
        args = parser().parse_args([
            "--state-dir", str(self.state), "architecture-repair", "run", *partial_run,
        ])
        # Advance the admission clock without editing the original evidence bytes.
        with patch("code_sensei.architecture_retry.datetime") as clock:
            clock.now.return_value = datetime(2100, 1, 1, tzinfo=timezone.utc)
            with (patch("code_sensei.architecture_repair.refuse_unintegrated_provider") as provider_guard,
                  patch("code_sensei.architecture_repair.refuse_opaque_outbound") as privacy_guard):
                self.assertEqual(command(args), read)
            provider_guard.assert_not_called()
            privacy_guard.assert_not_called()
            changed_grant = copy.copy(args)
            changed_grant.approve_partial = h("changed-partial-grant")
            with self.assertRaises(CodeSenseiError) as conflict:
                command(changed_grant)
            self.assertEqual(conflict.exception.code, "operation_key_conflict")
            new_attempt = copy.copy(args)
            new_attempt.key = "fresh-expired-case"
            with self.assertRaises(CodeSenseiError) as expired:
                command(new_attempt)
            self.assertEqual(expired.exception.code, "architecture_retry_evidence_expired")
        self.assertEqual(self.calls.read_text().splitlines(), [item["stage"] for item in inputs])

    def test_selected_aligned_unknown_and_missing_peer_are_distinct(self):
        repo, baseline = build_single_repo_fixture(self.root, service_retries=0)
        req = make_retry_request(repo, baseline)
        aligned = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 0, "http-client": 2})
        args = self.flags(req, aligned, {"app": repo})
        del args[args.index("--finding"):args.index("--finding") + 2]
        decision = self.cli("preview", *args, *self.selection(req, aligned))
        facts = decision["retry_feasibility"]
        self.assertEqual(decision["state"], "no_change")
        self.assertEqual((facts["before_bound"], facts["after_bound"]), (3, 3))
        self.assertEqual(decision["proposed_scope"], [])
        unused_plan = write(self.root / "unused-plan.json", {})
        aligned_run = parser().parse_args([
            "--state-dir", str(self.state), "architecture-repair", "run", "--key", "aligned",
            "--plan", str(unused_plan),
            *args, *self.selection(req, aligned),
        ])
        with (patch("code_sensei.architecture_repair.refuse_unintegrated_provider") as provider_guard,
              patch("code_sensei.architecture_repair.refuse_opaque_outbound") as privacy_guard):
            self.assertEqual(command(aligned_run), decision)
        provider_guard.assert_not_called()
        privacy_guard.assert_not_called()

        unknown = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 0, "http-client": 2},
                                    bound_status="unknown")
        held = self.cli("preview", *self.flags(req, unknown, {"app": repo}),
                        *self.selection(req, unknown), ok=False)
        self.assertEqual(held["retry_feasibility"]["decision"], "clarification_required")
        self.assertFalse(held["retry_feasibility"]["evidence_complete"])

        repos, _, request = build_multi_repo_fixture(self.root / "multi")
        report = make_retry_report(repos, request, {"gateway": 2, "service": 2, "client": 2})
        full = self.selection(request, report)
        cross = self.cli("preview", *self.flags(request, report, repos), *full, ok=False)
        self.assertEqual(cross["retry_feasibility"]["decision"], "infeasible")
        self.assertEqual(cross["retry_feasibility"]["provenance"]["snapshot"], request["snapshot"])
        self.assertEqual(cross["proposed_scope"][0]["path"], "service/billing.py")
        self.assertNotIn("client/ledger.py", json.dumps(cross))
        missing = self.cli("preview", *self.flags(request, report, {k: p for k, p in repos.items() if k != "client"}),
                           *full, ok=False)
        self.assertEqual(missing["retry_feasibility"]["decision"], "clarification_required")
        self.assertFalse(self.calls.exists())
        with Store(self.state, _existing_only=True) as store:
            self.assertFalse(store.has_unexpected_settings(set()))

    def test_retry_feasibility_prefers_unresolved_obligations_over_fail(self):
        from code_sensei.architecture_retry import retry_feasibility

        assessment = {
            "rule_id": "r1",
            "operation": "charge",
            "retry_owner": "http-client",
            "ordered_factors": [{"layer": "service", "normalized_attempts": 2}],
            "limit": 3,
            "proven_bound": 4,
            "obligations": {"budget": "fail", "backoff": "unknown"},
        }
        repair = {
            "repo_id": "app",
            "expected_bound_after_repair": 2,
            "projected_obligations": {"budget": "fail", "backoff": "unknown"},
            "remaining_violations": [{"layer": "service", "reason": "remaining_retry_layer", "normalized_attempts": 2}],
        }
        result = retry_feasibility(
            mode="full",
            request={"baseline_digest": "a" * 64, "snapshot": {"app": "b" * 64}},
            report={"report_digest": "c" * 64},
            assessment=assessment,
            policy={"id": "p1"},
            evidence_sha256="d" * 64,
            repair=repair,
        )
        self.assertEqual(result["decision"], "clarification_required")
        self.assertFalse(result["evidence_complete"])

    def test_aligned_retry_coverage_binds_every_factor(self):
        repo, baseline = build_single_repo_fixture(self.root, service_retries=0)
        # The optional policy unit defaults to attempts_per_request.
        del baseline["rules"][0]["retry_policy"]["unit"]
        req = make_retry_request(repo, baseline)
        repos = {"app": repo}
        report = make_retry_report(repos, req, {"gateway": 0, "service": 0, "http-client": 2})
        self.assertEqual(report["findings"], [])

        def check(candidate):
            del candidate["report_digest"]
            candidate["report_digest"] = h(candidate)
            audit(req, candidate, baseline, req["baseline_digest"], candidate["report_digest"], repos)

        for override in ({"rule_id": "UNKNOWN-001"}, {"repo_id": "other"}):
            with self.subTest(extra_assessment=override):
                extra = copy.deepcopy(report)
                rows = extra["retry_assessments"]
                rows.append(dict(rows[0], **override))
                with self.assertRaises(CodeSenseiError) as ctx:
                    check(extra)
                self.assertEqual(ctx.exception.code, "architecture_coverage_mismatch")

        for case, code in (("missing", "architecture_missing_endpoint"), ("line", "architecture_line_mismatch"),
                           ("null", "architecture_line_mismatch"), ("blob", "architecture_blob_mismatch")):
            with self.subTest(case=case):
                bad = copy.deepcopy(report)
                anchors = bad["coverage"][0]["evidence"]
                if case == "missing":
                    del anchors[1]
                elif case == "blob":
                    anchors[1]["blob"] = "0" * 40
                else:
                    bad["retry_assessments"][0]["ordered_factors"][-1]["line"] = None if case == "null" else 1
                with self.assertRaises(CodeSenseiError) as ctx:
                    check(bad)
                self.assertEqual(ctx.exception.code, code)

        # A native layer may have separate call, loop and configuration anchors.
        for service in (0, 2):
            native = make_retry_report(repos, req, {"gateway": 0, "service": service, "http-client": 2})
            anchors = native["findings"][0]["evidence"] if native["findings"] else native["coverage"][0]["evidence"]
            self.assertNotEqual(anchors[-1]["line"], 1)
            expanded = [*anchors[:-1], dict(anchors[-1], line=1, end_line=1), anchors[-1]]
            native["coverage"][0]["evidence"] = expanded
            for finding in native["findings"]:
                finding["evidence"] = copy.deepcopy(expanded)
            check(native)

    def test_preview_holds_other_subjects_rules_that_reference_the_edit(self):
        repos, base, original = build_multi_repo_fixture(self.root)
        for subject, layer, module in (("gateway", "service", "service/billing.py"),
                                       ("service", "service", "service/billing.py")):
            with self.subTest(subject=subject):
                baseline = copy.deepcopy(base)
                primary = baseline["rules"][0]
                if subject == "service":
                    # Keep the subject at the first evidence anchor for this policy.
                    primary["repo_id"], primary["scope"] = subject, [module]
                    path = primary["retry_policy"]["path"]
                    path[0], path[1] = path[1], path[0]
                other = copy.deepcopy(primary)
                other["rule_id"] = other["retry_policy"]["id"] = "CLIENT-002"
                other["repo_id"], other["scope"] = "client", ["client/ledger.py"]
                baseline["rules"].append(other)
                req = make_retry_request(repos[subject], baseline, repo_id=subject, snapshot=original["snapshot"])
                rep = make_retry_report(repos, req, {"gateway": 2, layer: 2, "client": 0})
                err = self.cli("preview", *self.flags(req, rep, repos), ok=False)
                self.assertEqual(err["code"], "architecture_incomplete")
        self.assertFalse(self.calls.exists())

    def test_aligned_sibling_retry_owner_cannot_be_granted_as_service_only(self):
        repo, baseline = build_single_repo_fixture(self.root)
        repos = {"app": repo}
        retries = {"gateway": 0, "service": 2, "http-client": 2}
        sibling = copy.deepcopy(baseline["rules"][0])
        policy = sibling["retry_policy"]
        sibling.update(rule_id="SERVICE-002", scope=["service.py"],
                       expected="Only service may retry this operation.")
        policy.update(id=sibling["rule_id"], retry_owner="service",
                      operation="POST /v1/billing", path=[policy["path"][1]])
        baseline["rules"].append(sibling)
        req = make_retry_request(repo, baseline)
        report = make_retry_report(repos, req, retries)
        aligned = make_retry_report(repos, make_retry_request(repo, dict(baseline, rules=[sibling])), retries)
        self.assertEqual(aligned["conclusion"], "aligned")
        self.assertFalse(aligned["findings"])
        for key in ("coverage", "retry_assessments"):
            report[key].extend(aligned[key])
        del report["report_digest"]
        report["report_digest"] = h(report)
        error = self.cli("preview", *self.flags(req, report, repos), ok=False)
        self.assertEqual(error["code"], "architecture_incomplete")
        self.assertFalse(self.calls.exists())

    def test_preview_projects_owner_obligations_after_service_repair(self):
        repo, baseline = build_single_repo_fixture(self.root)
        repos = {"app": repo}
        retries = {"gateway": 0, "service": 2, "http-client": 2}
        for flag in ("jitter", "backoff", "retry_layers"):
            with self.subTest(flag=flag):
                policy = copy.deepcopy(baseline)
                flags = {}
                if flag == "retry_layers":
                    policy["rules"][0]["retry_policy"]["max_retry_layers"] = 0
                else:
                    flags[flag] = "disabled"
                req = make_retry_request(repo, policy)
                rep = make_retry_report(repos, req, retries, owner_flags=flags)
                repair = self.cli("preview", *self.flags(req, rep, repos))["retry_repair"]
                self.assertEqual(repair["expected_bound_after_repair"], 3)
                self.assertFalse(repair["repair_scope_complete"])
                self.assertTrue(repair["requires_separate_approval"])
                self.assertEqual(repair["projected_obligations"][flag], "fail")
                self.assertEqual(repair["projected_obligations"]["owner"], "pass")
                self.assertEqual([f["layer"] for f in repair["remaining_violations"]], ["http-client"])
        self.assertFalse(self.calls.exists())

    def test_full_audit_holds_unknown_required_flags_on_another_retry_rule(self):
        repo, baseline = build_single_repo_fixture(self.root)
        repos = {"app": repo}
        second = copy.deepcopy(baseline["rules"][0])
        second["rule_id"] = second["retry_policy"]["id"] = "RESILIENCE-002"
        baseline["rules"].append(second)
        req = make_retry_request(repo, baseline)
        for flag in ("backoff", "jitter"):
            with self.subTest(flag=flag):
                report = make_retry_report(repos, req, {"gateway": 0, "service": 2, "http-client": 2})
                other = make_retry_report(repos, req, {"gateway": 0, "service": 0, "http-client": 2},
                                          owner_flags={flag: "unknown"})
                for section in ("coverage", "retry_assessments"):
                    report[section].append(dict(other[section][0], rule_id=second["rule_id"]))
                del report["report_digest"]
                report["report_digest"] = h(report)
                err = self.cli("preview", *self.flags(req, report, repos), ok=False)
                self.assertEqual(err["code"], "architecture_incomplete")
        self.assertFalse(self.calls.exists())

    def test_retry_requires_one_non_owner_service_in_a_separate_file(self):
        from code_sensei.architecture_retry import select_retry_repair
        from code_sensei.errors import CodeSenseiError

        repo, baseline = build_single_repo_fixture(self.root, gateway_retries=2, service_retries=0)
        req = make_retry_request(repo, baseline)
        rep = make_retry_report({"app": repo}, req, {"gateway": 2, "service": 0, "http-client": 2})
        error = self.cli("preview", *self.flags(req, rep, {"app": repo}), ok=False)
        self.assertEqual(error["code"], "architecture_retry_scope_unsupported")

        # An excluded layer sharing the proposed file cannot be isolated by a path allowlist.
        rep = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2})
        for index, excluded_path in ((0, "service.py"), (0, "Service.py"), (2, "SERVICE.py")):
            with self.subTest(index=index, path=excluded_path):
                rule = copy.deepcopy(baseline["rules"][0])
                assessment = copy.deepcopy(rep["retry_assessments"][0])
                rule["retry_policy"]["path"][index]["module"] = excluded_path
                assessment["ordered_factors"][index]["file"] = excluded_path
                with self.assertRaises(CodeSenseiError) as held:
                    select_retry_repair(rep["findings"][0], rule, assessment, {"app": {"service.py": "a" * 40}}, "app")
                self.assertEqual(held.exception.code, "architecture_protected_scope")
        self.assertFalse(self.state.exists())
        self.assertFalse(self.calls.exists())

    def test_manager_approval_must_match_the_service_repository_and_path(self):
        repos, _, req = build_multi_repo_fixture(self.root / "multi")
        rep = make_retry_report(repos, req, {"gateway": 2, "service": 2, "client": 2})
        args = self.flags(req, rep, repos)
        finding = rep["findings"][0]
        manager = self.root / "manager.json"
        for repo, path in (("gateway", finding["scope"]), ("gateway", "service/billing.py"),
                           ("service", finding["scope"])):
            with self.subTest(repo=repo, path=path):
                write(manager, make_manager(self.root, req, rep, finding, target_repo=repo, target_path=path))
                error = self.cli("preview", *args, "--manager", str(manager), ok=False)
                self.assertEqual(error["code"], "architecture_manager_mismatch")
        valid = make_manager(self.root, req, rep, finding, target_repo="service", target_path="service/billing.py")
        write(manager, valid)
        view = self.cli("preview", *args, "--manager", str(manager))
        self.assertEqual(view["retry_repair"]["repo_id"], "service")
        self.assertEqual([item["path"] for item in view["proposed_scope"]], ["service/billing.py"])
        for field in (valid, valid["approval"]):
            with self.subTest(approval=field is valid["approval"]):
                field["proposal_sha256"] = "0" * 64
                write(manager, valid)
                error = self.cli("preview", *args, "--manager", str(manager), ok=False)
                self.assertEqual(error["code"], "architecture_manager_mismatch")
                field["proposal_sha256"] = h(valid["proposal"])
        self.assertFalse(self.state.exists())
        self.assertFalse(self.calls.exists())

    def test_preview_holds_and_zero_effects_152(self):
        repo, baseline = build_single_repo_fixture(self.root)
        req = make_retry_request(repo, baseline)
        rep = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2})
        index_before = fingerprint(repo / ".git/index")
        args = self.flags(req, rep, {"app": repo})

        # Standalone preview proposes ONLY service.py.
        view = self.cli("preview", *args)
        self.assertEqual([item["path"] for item in view["proposed_scope"]], ["service.py"])
        self.assertEqual(view["retry_repair"]["owner_layer"], "http-client")
        self.assertEqual(view["retry_repair"]["original_bound"], 9)
        self.assertEqual(view["retry_repair"]["expected_bound_after_repair"], 3)
        self.assertTrue(view["retry_repair"]["repair_scope_complete"])
        self.assertFalse(view["retry_repair"]["requires_separate_approval"])
        self.assertEqual(
            view["retry_repair"]["excluded_paths"],
            ["app:docs/policy.md", "app:gateway.py", "app:http_client.py"],
        )
        self.assertFalse(view["delivery_authorized"])

        # A gateway approval cannot authorize service.py even within the same repository.
        finding = rep["findings"][0]
        wrong = make_manager(self.root, req, rep, finding, target_repo="app", target_path=finding["scope"])
        manager = write(self.root / "manager.json", wrong)
        error = self.cli("preview", *args, "--manager", str(manager), ok=False)
        self.assertEqual(error["code"], "architecture_manager_mismatch")
        write(manager, make_manager(self.root, req, rep, finding, target_repo="app", target_path="service.py"))
        coordinated = self.cli("preview", *args, "--manager", str(manager))
        self.assertEqual(view, coordinated)

        # Zero effects, writes, state dir, or calls at preview.
        self.assertEqual(index_before, fingerprint(repo / ".git/index"))
        self.assertEqual(git(repo, "status", "--porcelain"), "")
        self.assertFalse(self.state.exists())
        self.assertFalse(self.calls.exists())

        # A pinned comparison needs history unavailable to single-snapshot replay.
        compared = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2},
                                     previous_bound=3, comparison_status="introduced")
        err = self.cli("preview", *self.flags(req, compared, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_standalone_audit_required")
        self.assertIn("standalone full audit", err["message"])
        self.assertFalse(self.calls.exists())
        self.assertFalse(self.state.exists())

        # The schema permits an unknown invocation. A producer cannot prove it
        # or replay a claimed bound without the service entry.
        unnamed = copy.deepcopy(baseline)
        del unnamed["rules"][0]["retry_policy"]["path"][1]["entry"]
        unnamed_req = make_retry_request(repo, unnamed)
        claimed = make_retry_report({"app": repo}, unnamed_req, {"gateway": 0, "service": 2, "http-client": 2})
        err = self.cli("preview", *self.flags(unnamed_req, claimed, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_retry_entry_required")
        self.assertFalse(self.calls.exists())
        self.assertFalse(self.state.exists())

        # Hold: unknown_bound (partial report)
        unk = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2},
                                bound_status="unknown")
        err = self.cli("preview", *self.flags(req, unk, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_incomplete")

        # Hold: bare count without validated ordered_factors call-path evidence
        bare = copy.deepcopy(rep)
        bare["findings"][0]["ordered_factors"] = []
        bare.pop("report_digest")
        bare["report_digest"] = h(bare)
        err = self.cli("preview", *self.flags(req, bare, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_retry_incomplete_path")

        # Hold: missing client evidence in ordered_factors
        no_client = copy.deepcopy(rep)
        no_client["retry_assessments"][0]["ordered_factors"].pop()
        for f in no_client["findings"]:
            f["ordered_factors"].pop()
            f["evidence"].pop()
        no_client.pop("report_digest")
        no_client["report_digest"] = h(no_client)
        err = self.cli("preview", *self.flags(req, no_client, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_retry_incomplete_path")

        # Hold: ambiguous owner (two factors claiming is_owner)
        amb = copy.deepcopy(rep)
        amb["retry_assessments"][0]["ordered_factors"][1]["is_owner"] = True
        for f in amb["findings"]:
            f["ordered_factors"][1]["is_owner"] = True
        amb.pop("report_digest")
        amb["report_digest"] = h(amb)
        err = self.cli("preview", *self.flags(req, amb, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_ambiguous_owner")

        missing_owner = copy.deepcopy(rep)
        del missing_owner["retry_assessments"][0]["retry_owner"]
        del missing_owner["report_digest"]
        missing_owner["report_digest"] = h(missing_owner)
        err = self.cli("preview", *self.flags(req, missing_owner, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_schema_invalid")

        # Hold: missing peer repo in snapshot/policy
        missing_peer_base = copy.deepcopy(baseline)
        missing_peer_base["rules"][0]["peer"] = "missing-peer"
        missing_req = make_retry_request(repo, missing_peer_base)
        missing_rep = make_retry_report({"app": repo}, missing_req, {"gateway": 0, "service": 2, "http-client": 2})
        err = self.cli("preview", *self.flags(missing_req, missing_rep, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_missing_endpoint")

        # Hold: non-retryable 1-attempt aligned path
        aligned = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 0, "http-client": 0},
                                    predicate="non_retryable")
        err = self.cli("preview", *self.flags(req, aligned, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_not_confirmed")

        # The pilot cannot use a non-retryable failure as a positive multiplier.
        contradictory = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2},
                                          predicate="non_retryable")
        err = self.cli("preview", *self.flags(req, contradictory, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_retry_invalid")
        self.assertFalse(self.calls.exists())

        # Hold: forged empty findings list while proven_bound == 9
        forged_empty = copy.deepcopy(rep)
        forged_empty["findings"] = []
        forged_empty["conclusion"] = "aligned"
        forged_empty.pop("report_digest")
        forged_empty["report_digest"] = h(forged_empty)
        err = self.cli("preview", *self.flags(req, forged_empty, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_conclusion_mismatch")

        # Hold: proven assessment carrying non-empty unknown_reasons
        dirty_proven = copy.deepcopy(rep)
        dirty_proven["retry_assessments"][0]["unknown_reasons"] = ["unresolved_sdk_default"]
        for f in dirty_proven["findings"]:
            f["unknown_reasons"] = ["unresolved_sdk_default"]
        dirty_proven.pop("report_digest")
        dirty_proven["report_digest"] = h(dirty_proven)
        err = self.cli("preview", *self.flags(req, dirty_proven, {"app": repo}), ok=False)
        self.assertEqual(err["code"], "architecture_retry_invalid")

        # Hold: shared or unknown retry budgets cannot be multiplied as independent bounds.
        def _with_budgets(specs):
            candidate = copy.deepcopy(rep)
            for idx, (scope, budget_id) in enumerate(specs):
                candidate["retry_assessments"][0]["ordered_factors"][idx]["budget_scope"] = scope
                if budget_id is None:
                    candidate["retry_assessments"][0]["ordered_factors"][idx].pop("budget_id", None)
                else:
                    candidate["retry_assessments"][0]["ordered_factors"][idx]["budget_id"] = budget_id
            for f in candidate["findings"]:
                f["ordered_factors"] = copy.deepcopy(candidate["retry_assessments"][0]["ordered_factors"])
            candidate.pop("report_digest")
            candidate["report_digest"] = h(candidate)
            return candidate

        for label, specs in (
            ("shared_budget_id", [("none", None), ("shared", "pool-1"), ("shared", "pool-1")]),
            ("local_colliding_budget_id", [("none", None), ("local", "pool-1"), ("local", "pool-1")]),
            ("unknown_scope_proven", [("none", None), ("unknown", None), ("local", None)]),
        ):
            with self.subTest(budget_case=label):
                bad_budget = _with_budgets(specs)
                err = self.cli("preview", *self.flags(req, bad_budget, {"app": repo}), ok=False)
                self.assertEqual(err["code"], "architecture_retry_invalid")
        distinct_budget = _with_budgets([("none", None), ("local", "svc-pool"), ("local", "client-pool")])
        self.assertEqual(self.cli("preview", *self.flags(req, distinct_budget, {"app": repo}))["retry_repair"]["original_bound"], 9)
        self.assertFalse(self.calls.exists())

    def test_legacy_retry_path_freezes_candidate_and_replays(self):
        repo, baseline = build_single_repo_fixture(self.root)
        req = make_retry_request(repo, baseline)
        report = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2})
        args = self.flags(req, report, {"app": repo})
        view = self.cli("preview", *args)
        plan = make_plan(self.root, view)
        args += ["--plan", str(write(self.root / "legacy-plan.json", plan)), "--key", plan["key"]]
        approved = self.cli("preview", *args)
        args += ["--approve", approved["approval_sha256"]]
        result = self.cli("run", *args)
        self.assertEqual((result["state"], result["new_model_calls"]), ("candidate_frozen", 3))
        self.assertNotIn("retry_feasibility", result)
        candidate = Path(result["portable"]["repository"])
        self.assertEqual(git(candidate, "diff", "--name-only", "HEAD^", "HEAD"), "service.py")
        self.assertEqual(git(repo, "status", "--porcelain"), "")
        self.assertEqual(self.cli("run", *args), dict(result, replayed=True, new_model_calls=0))
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder", "SelfReviewer"])

    def test_execute_9_to_3_and_scope_enforcement_153_154_155(self):
        repo, baseline = build_single_repo_fixture(self.root)
        local_only = "audit-only incident playbook"
        baseline["rules"][0]["expected"] += f" Consult the {local_only} and retain the error metadata."
        scoped_criterion = "Preserve the metadata returned with the final dependency error."
        req = make_retry_request(repo, baseline)
        rep = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2})
        base_commit = git(repo, "rev-parse", "HEAD")
        protected_before = {
            rel: fingerprint(repo / rel)
            for rel in ("gateway.py", "http_client.py", "docs/policy.md", "check.py")
        }

        args = self.flags(req, rep, {"app": repo})
        view = self.cli("preview", *args)
        plan_obj = make_plan(self.root, view)
        plan_file = write(self.root / "plan.json", plan_obj)

        count_only = copy.deepcopy(plan_obj)
        count_only["qa"]["check_ids"] = ["RetryBound"]
        incomplete = write(self.root / "count-only.json", count_only)
        err = self.cli("preview", *args, "--plan", str(incomplete), "--key", "r6-pilot", ok=False)
        self.assertEqual(err["code"], "architecture_qa_final_error_required")
        count_only["qa"]["check_ids"] = ["FinalError", "RetryBound"]
        write(incomplete, count_only)
        err = self.cli("preview", *args, "--plan", str(incomplete), "--key", "r6-pilot", ok=False)
        self.assertEqual(err["code"], "architecture_qa_success_required")
        count_only["qa"]["check_ids"] = ["FinalError", "SuccessfulCall"]
        write(incomplete, count_only)
        err = self.cli("preview", *args, "--plan", str(incomplete), "--key", "r6-pilot", ok=False)
        self.assertEqual(err["code"], "architecture_qa_retry_bound_required")
        self.assertFalse(self.calls.exists())

        # Reject plan attempting to broaden scope to http_client.py, gateway.py, policy.md, or check.py.
        for bad_path in ("http_client.py", "gateway.py", "docs/policy.md", "check.py"):
            bad_plan = copy.deepcopy(plan_obj)
            bad_plan["scope"] = [dict(path=bad_path, operation="modify", blob=git(repo, "rev-parse", f"HEAD:{bad_path}"))]
            bad_file = write(self.root / "bad_plan.json", bad_plan)
            err = self.cli("preview", *args, "--plan", str(bad_file), "--key", "r6-pilot", ok=False)
            self.assertEqual(err["code"], "architecture_scope_mismatch")

        write_r6_provider(self.root, mode="record_inputs")
        selected = self.selection(req, rep)
        run_flags = [*args, "--plan", str(plan_file), "--key", "r6-pilot", *selected]
        unbound = self.cli("run", *run_flags, ok=False)
        self.assertEqual(unbound["code"], "architecture_retry_criteria_required")
        expected = self.cli("preview", *args, *selected)["retry_criteria_expected_sha256"]
        cases = (
            dict(expected_sha256=h("another criterion"), additional=[scoped_criterion]),
            dict(expected_sha256=expected, additional=[baseline["rules"][0]["expected"]]),
        )
        for invalid in cases:
            write(plan_file, dict(plan_obj, retry_criteria=invalid))
            self.assertEqual(self.cli("run", *run_flags, ok=False)["code"], "architecture_retry_criteria_invalid")
        self.assertFalse(self.calls.exists())
        with Store(self.state, _existing_only=True) as store:
            self.assertFalse(store.has_unexpected_settings(set()))
        scoped_plan = dict(plan_obj, retry_criteria=dict(expected_sha256=expected, additional=[scoped_criterion]))
        write(plan_file, scoped_plan)
        approved = self.cli("preview", *run_flags)
        write(plan_file, dict(scoped_plan, retry_criteria=dict(expected_sha256=expected, additional=[])))
        self.assertEqual(self.cli("run", *run_flags, "--approve", approved["approval_sha256"], ok=False)["code"],
                         "architecture_unapproved")
        write(plan_file, scoped_plan)
        result = self.cli("run", *run_flags, "--approve", approved["approval_sha256"])
        self.assertEqual(result["state"], "candidate_frozen")
        self.assertEqual(result["review"]["policy_digest"], h(baseline["rules"][0]["retry_policy"]))
        self.assertEqual(result["qa"]["policy_digest"], h(baseline["rules"][0]["retry_policy"]))
        self.assertEqual(result["review"]["repair_repo_id"], "app")
        self.assertEqual(result["review"]["repair_path"], "service.py")
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder", "SelfReviewer"])
        replay = self.cli("run", *run_flags, "--approve", approved["approval_sha256"])
        self.assertEqual(replay["new_model_calls"], 0)
        self.assertEqual({key: replay[key] for key in ("subject", "portable", "qa", "review")},
                         {key: result[key] for key in ("subject", "portable", "qa", "review")})
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder", "SelfReviewer"])

        self.assertEqual(result["retry_feasibility"]["decision"], "feasible")
        packets = [json.loads(line) for line in (self.root / "stage-inputs.jsonl").read_text().splitlines()]
        self.assertEqual([p["stage"] for p in packets], ["ImplementationPlanner", "Coder", "SelfReviewer"])
        for packet in packets:
            payload = packet["payload"]
            self.assertIn("Projected bound 9 to 3", payload["goal"])
            self.assertIn("The original audit criterion remains local for independent review.", payload["goal"])
            self.assertNotIn("Deferred to separate authorization", payload["goal"])
            self.assertEqual(payload["acceptance_criteria"], [
                "Reduce the target service to one attempt and satisfy the frozen developer checks.",
                "Preserve successful calls.",
                "Preserve final error identity.",
                "Keep the total bound within 3 attempts per request.",
                "Limit retrying layers to 1.",
                "Only the approved retry owner may retry.",
                "Preserve required backoff on layers that still retry.",
                "Preserve required jitter on layers that still retry.",
                scoped_criterion,
            ])
            self.assertNotIn(local_only, json.dumps(payload))
            self.assertEqual(payload["permitted_write_scope"], ["service.py"])
            self.assertNotIn("gateway.py", json.dumps(payload))
            self.assertNotIn("http_client.py", json.dumps(payload))
        for edits, code in (({"policy_sha256": h("different")}, "architecture_retry_evidence_mismatch"),
                            ({"expires_at": "2000-01-01T00:00:00Z"}, "architecture_retry_evidence_expired")):
            changed_flags = self.selection(req, rep, **edits)
            self.assertEqual(self.cli("preview", *args, *changed_flags, ok=False)["code"], code)
        changed = self.selection(req, rep, expires_at="2098-01-01T00:00:00Z")
        self.assertEqual(self.cli("run", *args, "--plan", str(plan_file), "--key", "r6-pilot",
                                  *changed, "--approve", approved["approval_sha256"], ok=False)["code"],
                         "operation_key_conflict")
        self.selection(req, rep)
        (repo / "service.py").write_text(SERVICE_FIXED_PY)
        dirty_replay = self.cli("run", *run_flags, "--approve", approved["approval_sha256"])
        self.assertEqual(dirty_replay, dict(result, replayed=True, new_model_calls=0))
        self.assertEqual(self.cli("preview", *run_flags, ok=False)["code"], "provider_task_repository_dirty")
        (repo / "service.py").write_bytes(subprocess.check_output(["git", "-C", str(repo), "show", "HEAD:service.py"]))
        self.assertEqual(self.cli("read", "--key", "r6-pilot"), dirty_replay)
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder", "SelfReviewer"])

        # Source repo untouched; candidate repo changed ONLY service.py.
        self.assertEqual(git(repo, "rev-parse", "HEAD"), base_commit)
        self.assertEqual(git(repo, "status", "--porcelain"), "")
        for rel, digest in protected_before.items():
            self.assertEqual(fingerprint(repo / rel), digest)
        candidate = Path(result["portable"]["repository"])
        self.assertEqual(git(candidate, "diff", "--name-only", base_commit, "HEAD"), "service.py")
        for rel, digest in protected_before.items():
            self.assertEqual(fingerprint(candidate / rel), digest)

        # The frozen check measures actual transport invocations, not the report's static bound.
        old_check = subprocess.run([sys.executable, "-B", "check.py"], cwd=repo, text=True,
                                   capture_output=True, timeout=15)
        self.assertEqual(old_check.returncode, 1)
        self.assertIn("expected 3 attempts, got 9", old_check.stderr)
        new_check = subprocess.run([sys.executable, "-B", "check.py"], cwd=candidate, text=True,
                                   capture_output=True, timeout=15)
        self.assertEqual(new_check.returncode, 0, new_check.stderr)

        # #154: Fresh Review complete-path assessment (9 -> 3) passes; negative controls fail!
        after_req = make_retry_request(candidate, baseline, snapshot=result["review"]["after"],
                                       evaluated_at="2026-12-26T01:00:00Z")
        after_rep = make_retry_report({"app": candidate}, after_req,
                                      {"gateway": 0, "service": 0, "http-client": 2})
        obs_args = SimpleNamespace(
            request=write(self.root / "after.request.json", after_req),
            report=write(self.root / "after.report.json", after_rep),
            approved_baseline=req["baseline_digest"],
            report_digest=after_rep["report_digest"],
        )
        with patch("code_sensei.architecture_observation._replay", return_value=(h("review"), {})):
            observed_review = _review({}, obs_args, view, result, self.root, rep)
        self.assertEqual(observed_review["status"], "passed")
        self.assertEqual(observed_review["retry_assessment"]["before_bound"], 9)
        self.assertEqual(observed_review["retry_assessment"]["after_bound"], 3)
        self.assertEqual(observed_review["retry_assessment"]["bound_status"], "proven")
        self.assertEqual(observed_review["retry_assessment"]["policy_digest"], h(baseline["rules"][0]["retry_policy"]))

        for change in ("owner_removed", "owner_predicate", "excluded_layer"):
            with self.subTest(change=change):
                changed = make_retry_report(
                    {"app": candidate}, after_req,
                    {"gateway": 0, "service": 0, "http-client": 0 if change == "owner_removed" else 2},
                )
                if change != "owner_removed":
                    index = -1 if change == "owner_predicate" else 0
                    changed["retry_assessments"][0]["ordered_factors"][index]["retryable_predicate"] = "timeout"
                    del changed["report_digest"]
                    changed["report_digest"] = h(changed)
                args = SimpleNamespace(**dict(vars(obs_args), report=write(self.root / "changed.report.json", changed),
                                              report_digest=changed["report_digest"]))
                with (patch("code_sensei.architecture_observation._replay", return_value=(h("review"), {})),
                      self.assertRaises(CodeSenseiError) as ctx):
                    _review({}, args, view, result, self.root, rep)
                self.assertEqual(ctx.exception.code, "architecture_reaudit_mismatch")

        # Negative control: missing client evidence in after report cannot qualify.
        bad_after = copy.deepcopy(after_rep)
        bad_after["retry_assessments"][0]["ordered_factors"].pop()
        bad_after.pop("report_digest")
        bad_after["report_digest"] = h(bad_after)
        with patch("code_sensei.architecture_observation._replay", return_value=(h("review"), {})), \
             self.assertRaises(CodeSenseiError) as ctx:
            _review({}, SimpleNamespace(**dict(vars(obs_args), report=write(self.root / "bad.report.json", bad_after),
                                               report_digest=bad_after["report_digest"])),
                    view, result, self.root, rep)
        self.assertEqual(ctx.exception.code, "architecture_retry_incomplete_path")

        # Negative control: changed max_total_attempts (3 -> 9) cannot qualify.
        raised_base = copy.deepcopy(baseline)
        raised_base["rules"][0]["retry_policy"]["max_total_attempts"] = 9
        raised_req = make_retry_request(candidate, raised_base, snapshot=result["review"]["after"],
                                        evaluated_at="2026-12-26T01:00:00Z")
        raised_rep = make_retry_report({"app": candidate}, raised_req, {"gateway": 0, "service": 2, "http-client": 2})
        with patch("code_sensei.architecture_observation._replay", return_value=(h("review"), {})), \
             self.assertRaises(CodeSenseiError) as ctx:
            _review({}, SimpleNamespace(**dict(vars(obs_args),
                                               request=write(self.root / "raised.request.json", raised_req),
                                               report=write(self.root / "raised.report.json", raised_rep),
                                               report_digest=raised_rep["report_digest"])),
                    view, result, self.root, rep)
        self.assertEqual(ctx.exception.code, "architecture_reaudit_mismatch")

        # #154 QA handoff validation: fail-before (9) / pass-after (3) + negative controls.
        qa_binding = result["qa"]
        qa_index = partial(make_qa_index, qa_binding)

        before_ids = qa_binding["expected_finding_ids"]
        before_qa = _qa_row(qa_index("before", 9, 3, "failed", "r-before", "a-before", before_ids),
                            qa_binding, "before", expected_bound=9)
        after_qa = _qa_row(qa_index("after", 3, 3, "passed", "r-after", "a-after", []),
                           qa_binding, "after", expected_bound=3)
        before_qa.update(phase="before", verifier_sha256=h("qa"))
        after_qa.update(phase="after", verifier_sha256=h("qa"))
        self.assertEqual(_qa_transition(before_qa, after_qa), "passed")

        # A projected reduction from 27 to 9 still exceeds the policy limit of 3.
        # A matching oracle must not make that candidate's count look successful.
        expensive = qa_index("after", 9, 3, "passed", "r-over", "a-over", [])
        expensive["rules"][0]["evidence"]["checks"][0]["expected"]["proven_bound"] = 9
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(expensive, qa_binding, "after", expected_bound=9)
        self.assertEqual(ctx.exception.code, "architecture_policy_conflict")

        # A stored contract still needs every mandatory check, even if its own IDs match.
        old_binding = copy.deepcopy(qa_binding)
        old_binding["contract"]["check_ids"] = ["FinalError", "SuccessfulCall"]
        old_index = qa_index("after", 3, 3, "passed", "r-legacy", "a-legacy", [])
        old_index["rules"][0]["evidence"]["checks"].pop(0)
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(old_index, old_binding, "after", expected_bound=3)
        self.assertEqual(ctx.exception.code, "architecture_qa_retry_bound_required")
        old_binding["contract"]["check_ids"] = ["FinalError", "RetryBound"]
        old_index = qa_index("after", 3, 3, "passed", "r-legacy", "a-legacy", [])
        old_index["rules"][0]["evidence"]["checks"].pop()
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(old_index, old_binding, "after", expected_bound=3)
        self.assertEqual(ctx.exception.code, "architecture_qa_success_required")
        old_binding["contract"]["check_ids"] = ["RetryBound"]
        old_index["rules"][0]["evidence"]["checks"].pop()
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(old_index, old_binding, "after", expected_bound=3)
        self.assertEqual(ctx.exception.code, "architecture_qa_final_error_required")

        for bad in ({"calls": True}, {"calls": 2}, {"request_sha256": ""}, {"result_sha256": "x"},
                    {"repair_path": "unrelated.py"}, {"entry": "refund_ledger"}):
            with self.subTest(successful_call=bad):
                malformed = qa_index("after", 3, 3, "passed", "r-bad", "a-bad", [])
                check = malformed["rules"][0]["evidence"]["checks"][2]
                for key in ("expected", "observed"):
                    check[key].update(bad)
                with self.assertRaises(CodeSenseiError) as ctx:
                    _qa_row(malformed, qa_binding, "after", expected_bound=3)
                self.assertEqual(ctx.exception.code, "architecture_qa_success_required")

        for bad in ({"error": "RuntimeError"}, {"error_code": ""}, {"operation": "POST /unrelated"},
                    {"dependency": "other-api"}, {"repair_repo_id": "gateway"},
                    {"repair_path": "http_client.py"}, {"entry": "refund_ledger"},
                    {"injected_failure": {"error": "RuntimeError", "error_code": ""}},
                    {"outgoing_failure": {"error": "RuntimeError", "error_code": "changed"}},
                    {"propagated_last_failure": 1}):
            with self.subTest(final_error=bad):
                malformed = qa_index("after", 3, 3, "passed", "r-bad", "a-bad", [])
                check = malformed["rules"][0]["evidence"]["checks"][1]
                for key in ("expected", "observed"):
                    if set(bad) == {"error"}:
                        check[key] = bad.copy()
                    else:
                        check[key].update(bad)
                with self.assertRaises(CodeSenseiError) as ctx:
                    _qa_row(malformed, qa_binding, "after", expected_bound=3)
                self.assertEqual(ctx.exception.code, "architecture_qa_final_error_required")

        # Check saved candidates, including those created before preview required an entry.
        for named in (True, False):
            binding = copy.deepcopy(qa_binding)
            if not named:
                target = next(step for step in binding["retry_policy"]["path"]
                              if step["layer"] == binding["retry_repair"]["layer"])
                del target["entry"]
                binding["policy_digest"] = h(binding["retry_policy"])
            no_entry = make_qa_index(binding, "after", 3, 3, "passed", "r-path", "a-path", [])
            final = no_entry["rules"][0]["evidence"]["checks"][1]
            for key in ("expected", "observed"):
                del final[key]["entry"]
            with self.assertRaises(CodeSenseiError) as ctx:
                _qa_row(no_entry, binding, "after", expected_bound=3)
            self.assertEqual(ctx.exception.code, "architecture_qa_final_error_required")

        # Even matching frozen and measured counts at a different site cannot qualify.
        for phase, attempts, status, ids in (("before", 9, "failed", before_ids), ("after", 3, "passed", [])):
            for field in service_boundary("app"):
                with self.subTest(phase=phase, count_field=field):
                    unrelated = qa_index(phase, attempts, 3, status, "r-path", "a-path", ids)
                    count = unrelated["rules"][0]["evidence"]["checks"][0]
                    for key in ("expected", "observed"):
                        count[key][field] = "unrelated"
                    with self.assertRaises(CodeSenseiError) as ctx:
                        _qa_row(unrelated, qa_binding, phase, expected_bound=attempts)
                    self.assertEqual(ctx.exception.code, "architecture_qa_retry_bound_required")

        # RS-887DC4: FinalError and RetryBound must share the same frozen failure
        # scenario and counted attempt total (no pairing 1-attempt identity probe
        # with a 9->3 retryable failure count).
        for bad_kind in ("scenario_mismatch", "attempts_mismatch"):
            with self.subTest(same_failure=bad_kind):
                split = qa_index("after", 3, 3, "passed", "r-split", "a-split", [])
                final_check = split["rules"][0]["evidence"]["checks"][1]
                if bad_kind == "scenario_mismatch":
                    for side in ("expected", "observed"):
                        final_check[side]["scenario_sha256"] = h("different-scenario")
                else:
                    final_check["observed"]["attempts"] = 1
                    final_check.update(status="failed", reason="expected_mismatch")
                    split["rules"][0].update(status="failed", reason="expected_mismatch")
                    split["rules"][0]["evidence"]["gate"]["verdict"] = "failed"
                with self.assertRaises(CodeSenseiError) as ctx:
                    _qa_row(split, qa_binding, "after", expected_bound=3)
                self.assertEqual(ctx.exception.code, "architecture_qa_final_error_required")

        # RS-EA9DFB: An extra check using total_attempts compares against its own
        # scenario expectation instead of the worst-case RetryBound.
        extra_binding = copy.deepcopy(qa_binding)
        extra_binding["contract"]["check_ids"] = ["FinalError", "ImmediateSuccessCount", "RetryBound", "SuccessfulCall"]
        extra_idx = qa_index("after", 3, 3, "passed", "r-extra", "a-extra", [])
        extra_idx["rules"][0]["evidence"]["checks"].append({
            "check_id": "ImmediateSuccessCount", "required": True, "status": "passed", "reason": None,
            "expected": {"total_attempts": 1}, "observed": {"total_attempts": 1},
        })
        self.assertEqual(_qa_row(extra_idx, extra_binding, "after", expected_bound=3)["status"], "passed")

        # A failing row alone cannot demonstrate recovery with a different
        # oracle, even if both expectations are within the frozen limit.
        moved = qa_index("before", 9, 3, "failed", "r-before", "a-before", before_ids)
        moved["rules"][0]["evidence"]["checks"][0]["expected"]["proven_bound"] = 2
        moved["rules"][0]["evidence"]["checks"][1]["expected"]["attempts"] = 2
        moved_before = _qa_row(moved, qa_binding, "before", expected_bound=9)
        moved_before.update(phase="before", verifier_sha256=h("qa"))
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_transition(moved_before, after_qa)
        self.assertEqual(ctx.exception.code, "architecture_oracle_mismatch")

        # Negative control: swapped/reused pre-fix receipt cannot qualify.
        swapped_after = _qa_row(qa_index("after", 3, 3, "passed", "r-before", "a-after", []),
                                qa_binding, "after", expected_bound=3)
        swapped_after.update(phase="after", verifier_sha256=h("qa"))
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_transition(before_qa, swapped_after)
        self.assertEqual(ctx.exception.code, "architecture_build_mismatch")

        # Negative control: smaller count with mismatched policy/budget cannot qualify.
        # (a) Both phases must describe the frozen policy even when a check failed.
        for phase, bound, ids in (("before", 9, before_ids), ("after", 2, [])):
            for field in ("observed_limit", "observed_digest", "missing_digest"):
                with self.subTest(phase=phase, field=field):
                    bad = qa_index(phase, bound, 3, "failed", "r-bad", "a-bad", ids)
                    check = bad["rules"][0]["evidence"]["checks"][0]
                    if field == "observed_limit":
                        check["observed"]["max_total_attempts"] = 9
                    elif field == "observed_digest":
                        check["observed"]["policy_digest"] = h("other-policy")
                    else:
                        for side in ("observed", "expected"):
                            del check[side]["policy_digest"]
                    with self.assertRaises(CodeSenseiError) as ctx:
                        _qa_row(bad, qa_binding, phase, expected_bound=bound)
                    self.assertEqual(ctx.exception.code, "architecture_policy_conflict")
        mismatched_after = _qa_row(qa_index("after", 2, 3, "failed", "r-after2", "a-after2", []),
                                   qa_binding, "after", expected_bound=2)
        mismatched_after.update(phase="after", verifier_sha256=h("qa"))
        self.assertEqual(_qa_transition(before_qa, mismatched_after), "failed")
        # (b) observed count (2) disagrees with Review proven bound (3) -> raises mismatch
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(qa_index("after", 2, 3, "failed", "r-after3", "a-after3", []),
                    qa_binding, "after", expected_bound=3)
        self.assertEqual(ctx.exception.code, "architecture_qa_mismatch")
        # (c) expected raises max_total_attempts or swaps policy_digest -> raises policy conflict
        bad_limit_idx = qa_index("after", 2, 9, "failed", "r-after4", "a-after4", [])
        bad_limit_idx["rules"][0]["evidence"]["checks"][0]["expected"]["max_total_attempts"] = 9
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(bad_limit_idx, qa_binding, "after", expected_bound=2)
        self.assertEqual(ctx.exception.code, "architecture_policy_conflict")
        bad_digest_idx = qa_index("after", 3, 3, "passed", "r-after5", "a-after5", [], p_digest=h("wrong"))
        bad_digest_idx["rules"][0]["evidence"]["checks"][0]["expected"]["policy_digest"] = h("wrong")
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(bad_digest_idx, qa_binding, "after", expected_bound=3)
        self.assertEqual(ctx.exception.code, "architecture_policy_conflict")
        # (d) missing recognized bound key when expected_bound is required -> raises mismatch
        no_bound_idx = qa_index("after", 3, 3, "passed", "r-after6", "a-after6", [])
        chk = no_bound_idx["rules"][0]["evidence"]["checks"][0]
        del chk["observed"]["proven_bound"]
        del chk["expected"]["proven_bound"]
        # An incidental valid count on another check cannot fill in for RetryBound.
        other = no_bound_idx["rules"][0]["evidence"]["checks"][1]
        for key in ("observed", "expected"):
            other[key].update(count_contract("app", qa_binding["policy_digest"]))
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(no_bound_idx, qa_binding, "after", expected_bound=3)
        self.assertEqual(ctx.exception.code, "architecture_qa_mismatch")
        # (e) ambiguous alias "attempts" rejected when expected_bound is required
        alias_idx = qa_index("after", 3, 3, "passed", "r-after7", "a-after7", [])
        chk = alias_idx["rules"][0]["evidence"]["checks"][0]
        chk["observed"]["attempts"] = chk["observed"].pop("proven_bound")
        chk["expected"]["attempts"] = chk["expected"].pop("proven_bound")
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(alias_idx, qa_binding, "after", expected_bound=3)
        self.assertEqual(ctx.exception.code, "architecture_qa_mismatch")
        # A recognized alias on only one side is still a shape mismatch.
        for first, alternate in (("proven_bound", "total_attempts"), ("max_total_attempts", "limit")):
            with self.subTest(alias=alternate):
                mixed = qa_index("after", 3, 3, "passed", "r-mixed", "a-mixed", [])
                expected = mixed["rules"][0]["evidence"]["checks"][0]["expected"]
                expected[alternate] = expected.pop(first)
                with self.assertRaises(CodeSenseiError) as ctx:
                    _qa_row(mixed, qa_binding, "after", expected_bound=3)
                self.assertEqual(ctx.exception.code, "architecture_qa_incomplete")
        # True compares equal to one in Python. Both sides must be integer evidence.
        for key in ("proven_bound", "total_attempts"):
            for observed, expected in ((True, True), (True, 1), (1, True), (1, 1)):
                with self.subTest(key=key, observed=observed, expected=expected):
                    status = "passed" if type(observed) is type(expected) else "failed"
                    row = qa_index("after", 1, 3, status, "r-one", "a-one", [])
                    check = row["rules"][0]["evidence"]["checks"][0]
                    for field, value in (("observed", observed), ("expected", expected)):
                        del check[field]["proven_bound"]
                        check[field][key] = value
                    if type(observed) is int and type(expected) is int:
                        final = row["rules"][0]["evidence"]["checks"][1]
                        final["expected"]["attempts"] = expected
                        final.update(status="passed", reason=None)
                        self.assertEqual(_qa_row(row, qa_binding, "after", expected_bound=1)["status"], "passed")
                    else:
                        with self.assertRaises(CodeSenseiError) as ctx:
                            _qa_row(row, qa_binding, "after", expected_bound=1)
                        self.assertEqual(ctx.exception.code, "architecture_qa_mismatch")
        # (f) missing explicit limit key ("max_total_attempts" or "limit") in expected rejected
        no_limit_idx = qa_index("after", 3, 3, "passed", "r-after8", "a-after8", [])
        chk = no_limit_idx["rules"][0]["evidence"]["checks"][0]
        del chk["observed"]["max_total_attempts"]
        del chk["expected"]["max_total_attempts"]
        with self.assertRaises(CodeSenseiError) as ctx:
            _qa_row(no_limit_idx, qa_binding, "after", expected_bound=3)
        self.assertEqual(ctx.exception.code, "architecture_policy_conflict")

    def assert_dispatch_held(self, run_flags, approval, *, reason: str, calls: list[str]):
        args = [*run_flags, "--approve", approval]
        err = self.cli("run", *args, ok=False, expected_exit=5)
        self.assertEqual(err["code"], "architecture_dispatch_held")
        key = run_flags[run_flags.index("--key") + 1]
        held = self.cli("read", "--key", key)
        self.assertEqual(held["state"], "held_unknown")
        self.assertEqual(held["attempt_id"], self.cli("run", *args, ok=False)["attempt_id"])
        frozen = self.cli("read", "--key", key)
        self.assertNotIn("portable", frozen)
        with Store(self.state, _existing_only=True) as store:
            route = read_story_routing(store, run_id=held["run_id"])
        self.assertEqual(route["hold"]["reason"], reason)
        self.assertEqual(self.calls.read_text().splitlines(), calls)
        self.assertFalse(list(self.state.glob("candidate-*")))

    def test_codex_completed_without_turn_start_holds_at_lifecycle_validator(self):
        repo, baseline = build_single_repo_fixture(self.root)
        write_r6_provider(self.root, mode="missing_turn_start")
        req = make_retry_request(repo, baseline)
        rep = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2})
        args = self.flags(req, rep, {"app": repo})
        view = self.cli("preview", *args)
        plan_file = write(self.root / "plan.json", make_plan(self.root, view))
        run_flags = [*args, "--plan", str(plan_file), "--key", "r6-pilot"]
        approval = self.cli("preview", *run_flags)["approval_sha256"]
        self.assert_dispatch_held(run_flags, approval, reason="stage_output_incomplete", calls=["ImplementationPlanner"])
        self.assertEqual(git(repo, "status", "--porcelain"), "")

    @unittest.skipUnless(os.name == "posix", "staged process ownership uses POSIX")
    def test_controller_death_after_fixture_dispatch_never_relaunches(self):
        import fcntl

        repo, baseline = build_single_repo_fixture(self.root)
        write_r6_provider(self.root, mode="pause_after_launch")
        req = make_retry_request(repo, baseline)
        rep = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2})
        args = self.flags(req, rep, {"app": repo})
        view = self.cli("preview", *args)
        plan_file = write(self.root / "plan.json", make_plan(self.root, view))
        run_flags = [*args, "--plan", str(plan_file), "--key", "r6-pilot"]
        approval = self.cli("preview", *run_flags)["approval_sha256"]
        run_flags.extend(["--approve", approval])
        # Use the same installed entry point as preview/read/replay. The fake
        # provider pauses after recording a real launch and before a terminal
        # result. Kill only the test's controller, then release the fake worker.
        exe = os.environ.get("ARCHITECTURE_CODE_BIN")
        cmd = [exe] if exe else [sys.executable, "-B", "-m", "code_sensei"]
        with subprocess.Popen(
            [*cmd, "--state-dir", str(self.state), "architecture-repair", "run", "--json", *run_flags],
            env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as controller:
            try:
                deadline = time.monotonic() + 15
                while not (self.root / "fixture-ready").exists() and controller.poll() is None:
                    self.assertLess(time.monotonic(), deadline, "synthetic provider did not launch")
                    time.sleep(0.02)
                self.assertTrue((self.root / "fixture-ready").exists())
                self.assertIsNone(controller.poll())
                controller.kill()
                controller.wait(timeout=10)
                self.assertLess(controller.returncode, 0)
            finally:
                if controller.poll() is None:
                    controller.kill()
                    controller.wait(timeout=10)
                (self.root / "fixture-release").touch()
                # The fixture's own lifetime lock is independent of the
                # controller's output and makes test cleanup observable.
                lifetime = self.root / "fixture-active"
                if lifetime.exists():
                    with lifetime.open("r") as stream:
                        deadline = time.monotonic() + 10
                        while True:
                            try:
                                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                break
                            except BlockingIOError:
                                self.assertLess(time.monotonic(), deadline, "synthetic provider did not stop")
                                time.sleep(0.02)
        held = self.cli("read", "--key", "r6-pilot")
        self.assertEqual(held["state"], "held_unknown")
        replay = self.cli("run", *run_flags, ok=False)
        self.assertEqual(replay["attempt_id"], held["attempt_id"])
        self.assertEqual(replay["new_model_calls"], 0)
        readback = self.cli("read", "--key", "r6-pilot")
        self.assertEqual(readback["state"], "held_unknown")
        self.assertEqual(readback["attempt_id"], held["attempt_id"])
        self.assertNotIn("portable", readback)
        self.assertFalse(list(self.state.glob("candidate-*")))
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner"])

    def test_coder_touching_client_refused(self):
        repo, baseline = build_single_repo_fixture(self.root)
        write_r6_provider(self.root, mode="touch_client")
        req = make_retry_request(repo, baseline)
        rep = make_retry_report({"app": repo}, req, {"gateway": 0, "service": 2, "http-client": 2})
        args = self.flags(req, rep, {"app": repo})
        view = self.cli("preview", *args)
        plan_file = write(self.root / "plan.json", make_plan(self.root, view))
        run_flags = [*args, "--plan", str(plan_file), "--key", "r6-pilot"]
        approved = self.cli("preview", *run_flags)
        self.assert_dispatch_held(
            run_flags, approved["approval_sha256"], reason="stage_scope_violation",
            calls=["ImplementationPlanner", "Coder"],
        )
        self.assertEqual(git(repo, "status", "--porcelain"), "")

    def test_27_call_partial_and_multi_repo_hold_153_154(self):
        # 1. Single-repo 27-call (3x3x3): only service.py proposed; gateway still retrying reported.
        repo, baseline = build_single_repo_fixture(self.root, gateway_retries=2, service_retries=2, client_retries=2)
        req = make_retry_request(repo, baseline)
        rep27 = make_retry_report({"app": repo}, req, {"gateway": 2, "service": 2, "http-client": 2})
        view = self.cli("preview", *self.flags(req, rep27, {"app": repo}))
        self.assertEqual([item["path"] for item in view["proposed_scope"]], ["service.py"])
        rr = view["retry_repair"]
        self.assertEqual(rr["original_bound"], 27)
        self.assertEqual(rr["expected_bound_after_repair"], 9)
        self.assertFalse(rr["repair_scope_complete"])
        self.assertTrue(rr["requires_separate_approval"])
        self.assertEqual(rr["remaining_violations"], [
            dict(layer="gateway", repo_id="app", path="gateway.py",
                 normalized_attempts=3, reason="remaining_retry_layer")
        ])

        # Execute partial repair (27 -> 9): the <=3 behavioral check MUST hold (gateway still retries 9x!).
        plan_file = write(self.root / "plan.json", make_plan(self.root, view, key="r6-27"))
        run_flags = [*self.flags(req, rep27, {"app": repo}), "--plan", str(plan_file), "--key", "r6-27"]
        approved = self.cli("preview", *run_flags)
        held = self.cli("run", *run_flags, "--approve", approved["approval_sha256"], ok=False)
        self.assertEqual(held["state"], "held")
        self.assertEqual(held["reason"], "rejected")
        self.assertNotIn("portable", held)
        # Even if a candidate with gateway(3)->service(1)->http_client(3)=9 is re-audited,
        # Review observation marks it failed and refuses to qualify 27 -> 9!
        cand27 = self.root / "cand27"
        git(repo, "worktree", "add", "--detach", "-q", str(cand27), "HEAD")
        (cand27 / "service.py").write_text(SERVICE_FIXED_PY)
        git(cand27, "add", "service.py")
        git(cand27, "commit", "-qm", "partial service fix leaving gateway retrying")
        cand_pin = _pin(cand27, "app")
        fake_result = dict(
            review=dict(
                after=[cand_pin],
                repair_repo_id="app",
                repair_path="service.py",
                retry_repair=rr,
                policy_digest=h(baseline["rules"][0]["retry_policy"]),
            ),
            portable=dict(repository=str(cand27)),
            subject=dict(repo="app", candidate_commit=cand_pin["commit"], candidate_tree=cand_pin["tree"]),
        )
        after_req = make_retry_request(cand27, baseline, snapshot=[cand_pin],
                                       evaluated_at="2026-12-26T01:00:00Z")
        after_rep9 = make_retry_report({"app": cand27}, after_req,
                                       {"gateway": 2, "service": 0, "http-client": 2})
        obs_args = SimpleNamespace(
            request=write(self.root / "after27.request.json", after_req),
            report=write(self.root / "after27.report.json", after_rep9),
            approved_baseline=req["baseline_digest"],
            report_digest=after_rep9["report_digest"],
        )
        with patch("code_sensei.architecture_observation._replay", return_value=(h("review"), {})):
            observed_review = _review({}, obs_args, view, fake_result, self.root, rep27)
        self.assertEqual(observed_review["status"], "failed")
        self.assertTrue(observed_review["blocking_finding_ids"])
        self.assertEqual(observed_review["retry_assessment"]["before_bound"], 27)
        self.assertEqual(observed_review["retry_assessment"]["after_bound"], 9)

        # 2. Multi-repo 27-call (gateway -> service -> client): out-of-scope repo reported!
        multi_root = self.root / "multi"
        repos, _, m_req = build_multi_repo_fixture(multi_root)
        m_rep = make_retry_report(repos, m_req, {"gateway": 2, "service": 2, "client": 2})
        m_view = self.cli("preview", *self.flags(m_req, m_rep, repos))
        self.assertEqual([item["path"] for item in m_view["proposed_scope"]], ["service/billing.py"])
        m_rr = m_view["retry_repair"]
        self.assertEqual(m_rr["repo_id"], "service")
        self.assertEqual(m_rr["original_bound"], 27)
        self.assertEqual(m_rr["expected_bound_after_repair"], 9)
        self.assertFalse(m_rr["repair_scope_complete"])
        self.assertTrue(m_rr["requires_separate_approval"])
        self.assertEqual(m_rr["remaining_violations"], [
            dict(layer="client", repo_id="client", path="client/ledger.py",
                 normalized_attempts=3, reason="out_of_scope_repo")
        ])

        # 3. Residual budget violation (RS-B86C21): owner itself exceeds limit 3 (1 x 3 x 4 = 12).
        # repair_scope_complete=False must report owner_exceeds_budget rather than empty list.
        res_root = self.root / "residual"
        res_repo, res_base = build_single_repo_fixture(res_root)
        res_req = make_retry_request(res_repo, res_base)
        res_rep = make_retry_report({"app": res_repo}, res_req, {"gateway": 0, "service": 2, "http-client": 3})
        res_view = self.cli("preview", *self.flags(res_req, res_rep, {"app": res_repo}))
        res_rr = res_view["retry_repair"]
        self.assertEqual(res_rr["original_bound"], 12)
        self.assertEqual(res_rr["expected_bound_after_repair"], 4)
        self.assertFalse(res_rr["repair_scope_complete"])
        self.assertTrue(res_rr["requires_separate_approval"])
        self.assertEqual(res_rr["remaining_violations"], [
            dict(layer="http-client", repo_id="app", path="http_client.py",
                 normalized_attempts=4, reason="owner_exceeds_budget")
        ])

        # 4. Multi-anchor coverage prefix mismatch (RS-CB8416 / RS-ABEA46) is rejected.
        bad_cov = copy.deepcopy(res_rep)
        bad_cov["coverage"][0]["evidence"].append(dict(bad_cov["findings"][0]["evidence"][2]))
        bad_cov.pop("report_digest")
        bad_cov["report_digest"] = h(bad_cov)
        err = self.cli("preview", *self.flags(res_req, bad_cov, {"app": res_repo}), ok=False)
        self.assertEqual(err["code"], "architecture_invalid")

    def test_unchanged_snapshot_and_service_receipt_cannot_cover_other_runtime_peers(self):
        pins = {name: dict(repo_id=name, commit=sha(name.encode())[:40], tree=sha((name + "-tree").encode())[:40])
                for name in ("gateway", "service", "client")}
        policy = {"path": [{"repo_id": name} for name in pins]}
        binding = dict(before=list(pins.values()), repair_repo_id="service", retry_policy=policy,
                       policy_digest=h(policy))
        repositories = {name: str(self.root / name) for name in pins}
        candidates = {name: source_identity(pin, repositories[name]) for name, pin in pins.items()}
        builds = {}
        for name in ("service", "gateway"):
            pin = pins[name]
            builds[name] = {"receipt": dict(
                schema="sensei.code.build-receipt/1.0", repository=name, commit=pin["commit"], base_commit=pin["commit"],
                tree=pin["tree"], diff_sha256=sha(b""), output_sha256=h(name), materials_sha256=h(pin),
                stage="pre_merge", output_kind="wheel", digest_scope="wheel_archive", digest_algorithm="sha256",
            )}
        subject = dict(snapshot=binding["before"], builds=builds, repositories=repositories)
        ctx = dict(candidates=candidates, subject=subject)
        runtime = source_peers(binding["before"])
        runtime["gateway"]["artifact_sha256"] = h("gateway")
        runtime_service = dict(commit=pins["service"]["commit"], tree=pins["service"]["tree"],
                               artifact_sha256=h("service"))
        checks = [dict(check_id=name, expected=dict(runtime_peers=runtime), observed=dict(runtime_peers=runtime),
                       runtime_service=dict(runtime_service))
                  for name in ("FinalError", "SuccessfulCall", "RetryBound")]
        evidence = dict(artifact_sha256=h("service"), checks=checks)

        def verify():
            index = {"context_sha256": fingerprint(write(self.root / "context.json", ctx))}
            return _build_receipt(self.root / "index.json", index, binding, "before", evidence)

        self.assertEqual(verify(), builds["service"]["receipt"])
        for field in ("commit", "tree", "artifact_sha256"):
            with self.subTest(loaded_service=field):
                checks[-1]["runtime_service"] = {**runtime_service, field: "f" * len(runtime_service[field])}
                with self.assertRaises(CodeSenseiError) as refused:
                    verify()
                self.assertEqual(refused.exception.code, "architecture_build_mismatch")
                checks[-1]["runtime_service"] = dict(runtime_service)
        checks[0].pop("runtime_service")
        with self.assertRaises(CodeSenseiError) as missing_service:
            verify()
        self.assertEqual(missing_service.exception.code, "architecture_build_mismatch")
        checks[0]["runtime_service"] = dict(runtime_service)
        for peer, field in (("gateway", "artifact_sha256"), ("client", "tree")):
            with self.subTest(loaded=peer):
                changed = copy.deepcopy(runtime)
                changed[peer][field] = "f" * len(changed[peer][field])
                checks[-1]["observed"] = dict(runtime_peers=changed)
                with self.assertRaises(CodeSenseiError) as refused:
                    verify()
                self.assertEqual(refused.exception.code, "architecture_build_mismatch")
                checks[-1]["observed"] = dict(runtime_peers=runtime)
        checks[0]["observed"] = {}
        with self.assertRaises(CodeSenseiError) as missing:
            verify()
        self.assertEqual(missing.exception.code, "architecture_qa_incomplete")
        checks[0]["observed"] = dict(runtime_peers=runtime)
        candidates["client"]["dirty"] = True
        with self.assertRaises(CodeSenseiError):
            verify()
        del candidates["client"]
        with self.assertRaises(CodeSenseiError):
            verify()

    def test_observe_gateway_audit_with_service_build_154(self):
        # Capture from ReviewSensei 9edf136, architecture-audit static-v1 without --compare.
        # Keep the producer's coverage, findings and assessments verbatim. The local
        # commits and frozen candidate get new IDs, so rebind only the snapshot pins.
        native = json.loads((R6_FIX.parent / "retry-standalone.json").read_bytes())

        def standalone_report(phase, request):
            report = native[phase].copy()
            digest = report.pop("report_digest")
            self.assertEqual(digest, h(report))
            report.update(snapshot=request["snapshot"], baseline_digest=request["baseline_digest"],
                          request_digest=h(request))
            return dict(report, report_digest=h(report))

        multi_root = self.root / "multi-9"
        repos, m_base, m_req = build_multi_repo_fixture(multi_root, standalone=native)
        write_r6_provider(self.root, mode="fix_sibling", fixed_service=native["repair"])
        m_rep9 = standalone_report("before", m_req)
        flags = self.flags(m_req, m_rep9, repos)
        m_view9 = self.cli("preview", *flags)
        plan = make_plan(multi_root, m_view9, key="sibling", repo_name="service")
        flags.extend(["--plan", str(write(self.root / "sibling.plan.json", plan)), "--key", "sibling"])
        approved = self.cli("preview", *flags)
        frozen = self.cli("run", *flags, "--approve", approved["approval_sha256"])
        self.assertEqual(frozen["state"], "candidate_frozen")
        self.assertEqual(frozen["subject"]["repo"], "service")
        self.assertEqual(frozen["subject"]["base_commit"], git(repos["service"], "rev-parse", "HEAD"))
        svc_cand = Path(frozen["portable"]["repository"])
        self.assertEqual(git(svc_cand, "diff", "--name-only", frozen["subject"]["base_commit"], "HEAD"),
                         "service/billing.py")
        svc_pin = _pin(svc_cand, "service")
        m_after_snap = [svc_pin if p["repo_id"] == "service" else p for p in m_req["snapshot"]]
        self.assertNotEqual(m_after_snap, m_req["snapshot"])
        for key in ("review", "qa"):
            self.assertEqual(frozen[key]["before"], m_req["snapshot"])
            self.assertEqual(frozen[key]["after"], m_after_snap)
            self.assertEqual(frozen[key]["repair_repo_id"], "service")
        for pin in m_req["snapshot"]:
            self.assertEqual(_pin(repos[pin["repo_id"]], pin["repo_id"]), pin)
        m_after_req = make_retry_request(repos["gateway"], m_base, repo_id="gateway",
                                         snapshot=m_after_snap, evaluated_at="2026-12-26T01:00:00Z")
        m_after_repos = dict(repos, service=svc_cand)
        # Native --verify replays a standalone full audit for each snapshot.
        m_after_rep = standalone_report("after", m_after_req)
        self.assertIsNone(m_after_rep["retry_assessments"][0]["comparison"])
        after_report_path = write(self.root / "m_after.report.json", m_after_rep)
        qa_args = [
            "--key", "sibling", "--baseline", str(self.root / "baseline.json"),
            "--approved-baseline", m_req["baseline_digest"],
            "--qa-bin", str(write_observation_verifier(self.root, "qa")),
        ]
        observe_args = [
            *qa_args,
            "--request", str(write(self.root / "m_after.request.json", m_after_req)),
            "--report", str(after_report_path), "--report-digest", m_after_rep["report_digest"],
            "--review-bin", str(write_observation_verifier(self.root, "review")),
        ]
        before_sha = fingerprint(self.root / "report.json")
        after_sha = fingerprint(after_report_path)

        # Recreate the historical standalone 1.json coverage shape with real Git
        # pins. Matching factor names do not supply the missing module witnesses.
        historical = json.loads((R6_FIX / "1.json").read_bytes())
        self.assertIsNone(historical["retry_assessments"][0]["comparison"])
        narrow = copy.deepcopy(m_after_rep)
        row = narrow["coverage"][0]
        row["evidence"] = row["evidence"][:1]
        self.assertEqual([(a["repo_id"], a["path"]) for a in row["evidence"]],
                         [(a["repo_id"], a["path"]) for a in historical["coverage"][0]["evidence"]])
        del narrow["report_digest"]
        narrow["report_digest"] = h(narrow)
        narrow_args = observe_args.copy()
        narrow_args[narrow_args.index("--report") + 1] = str(write(self.root / "narrow.json", narrow))
        narrow_args[narrow_args.index("--report-digest") + 1] = narrow["report_digest"]
        error = self.cli("observe", *narrow_args, ok=False)
        self.assertEqual(error["code"], "architecture_missing_endpoint")
        self.assertIn("full-path producer", error["message"])

        def measured_count(failure):
            return dict(proven_bound=failure["attempts"], repair_path=failure["repair_path"],
                        entry=failure["entry"], runtime_peers=failure["runtime_peers"],
                        runtime_service=failure["runtime_service"],
                        scenario_sha256=failure["scenario_sha256"])

        before, before_success = observe_service(repos)
        before_count = measured_count(before)
        self.assertEqual(before_count["proven_bound"], 9)

        # The captured pre-fix service raises its own TimeoutError("exhausted")
        # instead of re-raising the downstream exception. Because the gateway
        # masks both versions as TimeoutError("exhausted"), before QA must fail.
        self.assertIs(before["propagated_last_failure"], False)
        self.assertEqual(before["injected_failure"], {"error": "TimeoutError", "error_code": "fixed failure"})
        self.assertEqual(before["outgoing_failure"], {"error": "TimeoutError", "error_code": "exhausted"})
        unverified_before = write_qa_export(self.root, frozen["qa"], "before", before_sha, before_count,
                                            final_error=before, success=before_success)
        self.assertEqual(self.cli("observe", *qa_args, *unverified_before, ok=False)["code"],
                         "architecture_qa_final_error_required")

        # RS-024C6A: Build and freeze a separate positive fixture whose pinned
        # original service already propagates the downstream failure, keeping
        # lines 5, 8 and 10 intact and updating only the service blob pin in
        # the in-memory report copy (retry-standalone.json stays verbatim).
        pos_service_src = (
            "from client.ledger import post_ledger\n"
            "import time\n"
            "import random\n\n"
            'RETRY_POLICY = {"retries": 2}\n\n'
            "def charge_ledger(payload):\n"
            "    for _ in range(RETRY_POLICY[\"retries\"] + 1):\n"
            "        try:\n"
            "            return post_ledger(payload)\n"
            "        except TimeoutError as exc:\n"
            "            time.sleep(random.uniform(0.000001, 0.000002))\n"
            "            last_error = exc\n"
            "    raise last_error\n"
        )
        pos_native = copy.deepcopy(native)
        pos_native["files"]["service"] = pos_service_src
        pos_root = self.root / "multi-9-propagating"
        pos_repos, pos_base, pos_req = build_multi_repo_fixture(pos_root, standalone=pos_native)
        pos_svc_blob = git(pos_repos["service"], "rev-parse", "HEAD:service/billing.py")

        def pos_standalone_report(phase, request):
            report = copy.deepcopy(pos_native[phase])
            if phase == "before":
                for row in report["coverage"] + report["findings"]:
                    for anchor in row["evidence"]:
                        if anchor["repo_id"] == "service" and anchor["path"] == "service/billing.py":
                            anchor["blob"] = pos_svc_blob
            report.pop("report_digest")
            report.update(snapshot=request["snapshot"], baseline_digest=request["baseline_digest"],
                          request_digest=h(request))
            return dict(report, report_digest=h(report))

        pos_rep9 = pos_standalone_report("before", pos_req)
        pos_flags = self.flags(pos_req, pos_rep9, pos_repos)
        pos_view9 = self.cli("preview", *pos_flags)
        pos_plan = make_plan(pos_root, pos_view9, key="sibling-positive", repo_name="service")
        pos_flags.extend(["--plan", str(write(self.root / "sibling-positive.plan.json", pos_plan)),
                          "--key", "sibling-positive"])
        pos_approved = self.cli("preview", *pos_flags)
        pos_frozen = self.cli("run", *pos_flags, "--approve", pos_approved["approval_sha256"])
        self.assertEqual(pos_frozen["state"], "candidate_frozen")
        pos_svc_cand = Path(pos_frozen["portable"]["repository"])
        pos_svc_pin = _pin(pos_svc_cand, "service")
        pos_after_snap = [pos_svc_pin if p["repo_id"] == "service" else p for p in pos_req["snapshot"]]
        pos_after_req = make_retry_request(pos_repos["gateway"], pos_base, repo_id="gateway",
                                           snapshot=pos_after_snap, evaluated_at="2026-12-26T01:00:00Z")
        pos_after_repos = dict(pos_repos, service=pos_svc_cand)
        pos_after_rep = pos_standalone_report("after", pos_after_req)
        pos_after_report_path = write(self.root / "pos_after.report.json", pos_after_rep)
        pos_before_sha = fingerprint(self.root / "report.json")
        pos_after_sha = fingerprint(pos_after_report_path)
        pos_qa_args = [
            "--key", "sibling-positive", "--baseline", str(self.root / "baseline.json"),
            "--approved-baseline", pos_req["baseline_digest"],
            "--qa-bin", str(write_observation_verifier(self.root, "qa")),
        ]
        pos_observe_args = [
            *pos_qa_args,
            "--request", str(write(self.root / "pos_after.request.json", pos_after_req)),
            "--report", str(pos_after_report_path), "--report-digest", pos_after_rep["report_digest"],
            "--review-bin", str(write_observation_verifier(self.root, "review")),
        ]

        # Measure before_ok directly from the pinned original commit in pos_repos.
        before_ok, before_ok_success = observe_service(pos_repos)
        after, success = observe_service(pos_after_repos)
        replaced, same_success = observe_service(pos_after_repos, fault="replace")
        mutated, mutated_success = observe_service(pos_after_repos, fault="mutate")
        pos_before_svc = {k: pos_req["snapshot"][2][k] for k in ("commit", "tree")}
        pos_after_svc = {k: pos_svc_pin[k] for k in ("commit", "tree")}
        self.assertEqual(before_ok_success, dict(success, runtime_service=pos_before_svc))
        self.assertEqual(same_success, success)
        self.assertEqual(mutated_success, success)
        self.assertEqual(success, {
            "repair_path": "service/billing.py", "entry": "charge_ledger", "calls": 1,
            "runtime_peers": source_peers(pos_req["snapshot"]),
            "runtime_service": pos_after_svc,
            "request_sha256": h(PAYMENT), "result_sha256": h(LEDGER_RESULT),
        })
        before_ok_count, after_count = measured_count(before_ok), measured_count(after)
        self.assertEqual(before_ok_count["proven_bound"], 9)
        self.assertEqual(after_count["proven_bound"], 3)
        self.assertEqual(replaced["attempts"], 3)
        self.assertEqual(mutated["attempts"], 3)
        self.assertEqual(after, {
            "error": "TimeoutError", "error_code": "exhausted", "propagated_last_failure": True,
            "runtime_peers": source_peers(pos_req["snapshot"]),
            "runtime_service": pos_after_svc,
            "repair_path": "service/billing.py", "entry": "charge_ledger",
            "scenario_sha256": FAILURE_SCENARIO_SHA256, "attempts": 3,
            "injected_failure": {"error": "TimeoutError", "error_code": "fixed failure"},
            "outgoing_failure": {"error": "TimeoutError", "error_code": "fixed failure"},
        })
        self.assertEqual(before_ok, dict(after, attempts=9, runtime_service=pos_before_svc))
        self.assertEqual(replaced, dict(after, propagated_last_failure=False))
        self.assertEqual(mutated, dict(after, outgoing_failure={"error": "TimeoutError", "error_code": "changed in place"}))

        # Only original QA can be inspected without a new candidate Review.
        # Use an exact index pin for each case and keep the saved nine-attempt path.
        original = write_qa_export(self.root, pos_frozen["qa"], "before", pos_before_sha, before_ok_count,
                                   final_error=before_ok, success=before_ok_success, repo_root=pos_root)
        partial_result = self.cli("observe", *pos_qa_args, *original, ok=False)
        self.assertEqual(partial_result["state"], "incomplete")
        self.assertEqual(partial_result["qa"]["status"], "incomplete")
        self.assertEqual(partial_result["qa"]["before"]["status"], "failed")
        original_index = json.loads(Path(original[1]).read_bytes())
        candidate = write_qa_export(self.root, pos_frozen["qa"], "after", pos_after_sha,
                                    dict(after_count, proven_bound=9),
                                    final_error=dict(after, attempts=9), success=success, repo_root=pos_root)
        candidate_receipt = json.loads(Path(candidate[1]).read_bytes())["rules"][0]["evidence"]["receipt_sha256"]
        self.assertEqual(self.cli("observe", *pos_qa_args, *original, *candidate, ok=False)["code"],
                         "architecture_reaudit_incomplete")
        unrelated = write_qa_export(self.root, pos_frozen["qa"], "before", pos_before_sha,
                                    dict(before_ok_count, proven_bound=27),
                                    final_error=dict(before_ok, attempts=27), success=before_ok_success,
                                    repo_root=pos_root)
        self.assertEqual(self.cli("observe", *pos_qa_args, *unrelated, ok=False)["code"], "architecture_qa_mismatch")

        # Keep the service build receipt byte-for-byte identical. The Code
        # consumer must still reject a different gateway or client revision.
        service_receipt = original_index["rules"][0]["evidence"]["receipt_sha256"]
        for peer in ("gateway", "client"):
            with self.subTest(substituted_peer=peer):
                changed = copy.deepcopy(original_index)
                next(pin for pin in changed["snapshot"] if pin["repo_id"] == peer)["commit"] = "a" * 40
                self.assertEqual(changed["rules"][0]["evidence"]["receipt_sha256"], service_receipt)
                with self.assertRaises(CodeSenseiError) as ctx:
                    _qa_row(changed, pos_frozen["qa"], "before", expected_bound=9)
                self.assertEqual(ctx.exception.code, "architecture_qa_mismatch")

        def observe(*, original_count=before_ok_count, count=after_count, receipt_repo="service",
                    original_final_error=before_ok, final_error=after, outcome=success, ok=True):
            original = write_qa_export(self.root, pos_frozen["qa"], "before", pos_before_sha, original_count,
                                       final_error=original_final_error, success=before_ok_success, repo_root=pos_root)
            candidate = write_qa_export(self.root, pos_frozen["qa"], "after", pos_after_sha, count,
                                        receipt_repo=receipt_repo, final_error=final_error, success=outcome,
                                        repo_root=pos_root)
            return self.cli("observe", *pos_observe_args, *original, *candidate, ok=ok)

        # If the original service translated or replaced the downstream failure
        # while the gateway masked both versions as the same public error, the
        # before phase cannot establish a retry-only repair.
        translated_before = dict(
            before_ok,
            propagated_last_failure=False,
            outgoing_failure={"error": "RuntimeError", "error_code": "service_translated"},
        )
        for bad_before in (
            dict(before_ok, propagated_last_failure=False),
            dict(before_ok, outgoing_failure={"error": "TimeoutError", "error_code": "changed in place"}),
            translated_before,
        ):
            with self.subTest(masked_before_failure=bad_before):
                self.assertEqual(observe(original_final_error=bad_before, ok=False)["code"],
                                 "architecture_qa_final_error_required")

        # Each control has a freshly pinned context and index, so failures must
        # come from the service lineage or Review bound, not a stale file hash.
        self.assertEqual(observe(receipt_repo="gateway", ok=False)["code"], "architecture_build_mismatch")
        # Exercise a real, different checkout without changing the frozen
        # snapshot, service receipt, return value, error or retry count.
        for peer, module in (
            ("gateway", "gateway/handler.py"),
            ("service", "service/billing.py"),
            ("client", "client/ledger.py"),
        ):
            with self.subTest(loaded_from_other_checkout=peer):
                other = self.root / ("other-" + peer)
                if peer == "service":
                    git(self.root, "clone", "--quiet", str(pos_after_repos[peer]), str(other))
                else:
                    shutil.copytree(pos_after_repos[peer], other)
                with (other / module).open("a") as stream:
                    stream.write("\n# Different loaded revision\n")
                git(other, "commit", "-qam", "Substituted checkout")
                failure, returned = observe_service({**pos_after_repos, peer: other})
                measured = measured_count(failure)
                self.assertEqual(measured["proven_bound"], after_count["proven_bound"])
                if peer == "service":
                    self.assertNotEqual(measured["runtime_service"], after_count["runtime_service"])
                else:
                    self.assertNotEqual(measured["runtime_peers"][peer], after_count["runtime_peers"][peer])
                refused = observe(count=measured, final_error=failure, outcome=returned, ok=False)
                self.assertEqual(refused["code"], "architecture_build_mismatch")
                replay = json.loads((self.root / "after/index.json").read_bytes())
                self.assertEqual(replay["snapshot"], pos_after_snap)
                self.assertEqual(replay["rules"][0]["evidence"]["receipt_sha256"], candidate_receipt)
        self.assertEqual(observe(original_count=dict(before_ok_count, proven_bound=8), ok=False)["code"],
                         "architecture_qa_mismatch")
        self.assertEqual(observe(count=dict(after_count, repair_path="service/other.py"), ok=False)["code"],
                         "architecture_qa_retry_bound_required")
        for wrong_call in (dict(after, repair_path="service/other.py"), dict(after, entry="refund_ledger"),
                           dict(after, attempts=1)):
            with self.subTest(wrong_call=wrong_call):
                self.assertEqual(observe(final_error=wrong_call, ok=False)["code"],
                                 "architecture_qa_final_error_required")
        for failure in (dict(after, error="ValueError"), replaced, mutated):
            with self.subTest(failure=failure):
                changed = observe(final_error=failure, ok=False)
                self.assertEqual(changed["review"]["retry_assessment"]["after_bound"], 3)
                self.assertEqual(changed["review"]["status"], "passed")
                self.assertEqual(changed["qa"]["status"], "failed")
                self.assertEqual(changed["state"], "incomplete")
        # Hold the count and error behavior fixed. Change only the forwarded
        # request or the successful return at the service boundary.
        for fault, value in (("request", 0), ("result", None)):
            with self.subTest(success_fault=fault):
                same_error, changed_success = observe_service(pos_after_repos, fault=fault)
                self.assertEqual(same_error, after)
                self.assertEqual(changed_success, {**success, f"{fault}_sha256": h(value)})
                changed = observe(outcome=changed_success, ok=False)
                self.assertEqual(changed["review"]["status"], "passed")
                self.assertEqual(changed["qa"]["status"], "failed")
                self.assertEqual(changed["state"], "incomplete")
        observed = observe()
        self.assertEqual(observed["state"], "observed")
        self.assertTrue(observed["cross_repository"])
        self.assertEqual(observed["new_model_calls"], 0)
        self.assertEqual(observed["qa"]["status"], "passed")
        for phase in ("before", "after"):
            receipt = observed["qa"][phase]["build_receipt"]
            self.assertEqual(receipt["repository"], "service")
            self.assertEqual(receipt["commit"], next(p["commit"] for p in pos_frozen["qa"][phase]
                                                     if p["repo_id"] == "service"))
        m_observed = observed["review"]
        self.assertEqual(m_observed["status"], "passed")
        self.assertEqual(m_observed["retry_assessment"]["before_bound"], 9)
        self.assertEqual(m_observed["retry_assessment"]["after_bound"], 3)

        # A gateway report alone cannot cover a rule owned by the edited service.
        sibling = copy.deepcopy(m_base)
        sibling["rules"].append({
            "rule_id": "SERVICE-001", "repo_id": "service", "kind": "forbidden_import",
            "scope": ["service/billing.py"], "target": "obsolete", "peer": "",
            "document": sibling["rules"][0]["document"], "expected": "No obsolete imports.",
        })
        before = make_retry_request(repos["gateway"], sibling, repo_id="gateway", snapshot=m_req["snapshot"])
        before_report = make_retry_report(repos, before, {"gateway": 2, "service": 2, "client": 0})
        err = self.cli("preview", *self.flags(before, before_report, repos), ok=False)
        self.assertEqual(err["code"], "architecture_incomplete")
        # A previously saved view must also stop during observation.
        sibling_view = dict(m_view9, request=before, report_digest=before_report["report_digest"],
                            finding=before_report["findings"][0])
        after = make_retry_request(repos["gateway"], sibling, repo_id="gateway", snapshot=m_after_snap,
                                   evaluated_at="2026-12-26T01:00:00Z")
        after_report = make_retry_report(m_after_repos, after, {"gateway": 2, "service": 0, "client": 0})
        args = SimpleNamespace(
            request=write(self.root / "sibling.request.json", after),
            report=write(self.root / "sibling.report.json", after_report),
            approved_baseline=before["baseline_digest"], report_digest=after_report["report_digest"],
        )
        with (patch("code_sensei.architecture_observation._replay", return_value=(h("review"), {})) as replay,
              self.assertRaises(CodeSenseiError) as ctx):
            _review({}, args, sibling_view, frozen, self.root, before_report)
        self.assertEqual(ctx.exception.code, "architecture_incomplete")
        replay.assert_not_called()


if __name__ == "__main__":
    unittest.main()
