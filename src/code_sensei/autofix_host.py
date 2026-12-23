"""Fixture-only controller facade for independent, untrusted job deliveries.

Clients have no control over the runtime, source, oracle, owner or destination.
Enrollment and authorization are private operator/review-service operations.
"""
from __future__ import annotations

import sqlite3
import subprocess
import sys

from . import autofix, autofix_verify
from .artifact_io import read_regular
from .autofix_contract import load_request, request_digest
from .autofix_host_control import absolute, external, opened, owner_environment, refuse, register
from .errors import CodeSenseiError
from .store import Store
from .validation import canonical_bytes, loads

EXTENSION = "code-sensei:autofix-host-v1"


def _generate(host, request):
    """Use the actual installed native owner with no inherited secrets or home.

    A lost exit/result is immaterial. Only the original operation is observed
    afterwards. The durable intent already excludes another launch.
    """
    command = [sys.executable, "-I", "-B", "-m", "code_sensei", "--state-dir", str(host.store.root),
               "autofix", "propose", "--request", str(host.root / "request.json"),
               "--repository", host.repository, "--json"]
    # Enrollment was checked on open. Recheck after observing predecessors
    # and sealing the launch intent, immediately before starting the child.
    host.check_runtime(launching=True)
    host.check_authorized(request)
    try:
        subprocess.run(command, cwd=host.root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, close_fds=True, env=owner_environment(),
                       check=False, timeout=host.registration["runtime"]["attempt_seconds"] + 120)
    except (OSError, subprocess.TimeoutExpired):
        # The attempted submission remains charged and only a read is allowed.
        pass


def _operation(host, request, phase, *, read_only, predecessor):
    """An authenticated intent is an indefinite fence, never a time-based retry lease."""
    expected = {"schema": "code-sensei.autofix-host-intent/1", "phase": phase,
                "controller_id": host.registration["controller_id"], "operation_key": request["operation_key"],
                "request_sha256": request_digest(request),
                "predecessor_sha256": request_digest(predecessor) if predecessor else None}
    intent = host.observe(phase + "-intent")
    receipt = host.observe(phase + "-receipt")
    first = intent is None
    if first:
        if read_only or receipt is not None:
            refuse("autofix_host_intent_missing")
        key = request["operation_key"]
        native = {"baseline": "autofix-verification:" + key + ":baseline",
                  "propose": "configured-provider-operation:" + key,
                  "verify": "autofix-verification:" + key + ":candidate"}[phase]
        if host.store.setting(native) is not None:
            refuse("autofix_host_existing_operation")
        host.record(phase + "-intent", expected, request=request)
    elif intent != expected:
        refuse("autofix_host_intent_mismatch")

    if phase == "propose":
        if first:
            _generate(host, request)
        host.check_authorized(request)
        data = autofix.read(host.store, request, repository=host.repository)
    else:
        check = autofix_verify.baseline if phase == "baseline" else autofix_verify.verify
        host.check_authorized(request)
        data = check(host.store, request, repository=host.repository, oracle=host.oracle, read_only=not first)
    expected_receipt = {"intent_sha256": request_digest(expected), "data_sha256": request_digest(data)}
    if receipt is not None and receipt != expected_receipt:
        refuse("autofix_host_result_mismatch")
    # A pending proposal can settle after the first job disappears. Never freeze
    # a temporary hold as the final result or infer that no submission occurred.
    if receipt is None and not read_only and data.get("state") != "held":
        host.record(phase + "-receipt", expected_receipt, request=request)
    host.check_authorized(request)
    return data


def _baseline(host, request):
    data = _operation(host, request, "baseline", read_only=True, predecessor=None)
    if data["status"] != "reproduced" or data["evidence"] != "matched":
        refuse("autofix_host_baseline_unproven", uncertain=False)
    return data


def _proposal(host, request, previous):
    data = _operation(host, request, "propose", read_only=True, predecessor=previous)
    if data["state"] != "proposal_ready":
        refuse("autofix_host_proposal_unproven")
    return data


def verified_evidence(store, request, *, controller, repository=None):
    """Trusted controller's historical reader. Never grants acceptance or publication."""
    with opened(store, controller) as host:
        host.check_authorized(request)
        if repository is not None and str(repository) != host.repository:
            refuse("autofix_host_repository_mismatch")
        before = _baseline(host, request)
        result = _proposal(host, request, before)
        verified = _operation(host, request, "verify", read_only=True, predecessor=result)
        if verified["status"] != "verified" or verified["evidence"] != "matched":
            refuse("autofix_host_verification_unproven")
        host.check_authorized(request)
        return {"baseline": before, "result": result, "verification": verified}


def _execute(host, args, request):
    action = args.action
    if action == "revoke":
        if host.observe("revoked") is None:
            host.record("revoked", {"controller_id": host.registration["controller_id"], "revoked": True},
                        request=None)
        return {"state": "revoked"}
    if action == "capabilities":
        capabilities = autofix.capabilities(host.store)
        capabilities["profiles"] = [p for p in capabilities["profiles"]
                                    if p["configuration_sha256"] == host.registration["case"]["configuration_sha256"]]
        return capabilities
    if action == "authorize":
        return host.authorize(request, args.review_service, args.admission_output)
    host.authenticate(request, args.admission)
    if action == "baseline":
        return _operation(host, request, "baseline", read_only=args.read_only, predecessor=None)
    previous = _baseline(host, request)
    if action == "verify":
        proposal = _proposal(host, request, previous)
        return _operation(host, request, "verify", read_only=args.read_only, predecessor=proposal)
    if action == "read" and (args.patch_output is not None or args.review_service is not None):
        if not args.review_service or not args.patch_output:
            refuse("autofix_host_service_required", uncertain=False)
        host.check_service(args.review_service)
        output = external(args.patch_output, host.root, host.store.root, host.repository, args.review_service)
        original = _proposal(host, request, previous)
        host.check_service(args.review_service)
        host.check_authorized(request)
        result = autofix.read(host.store, request, repository=host.repository, patch_output=output)
        if result != original:
            refuse("autofix_host_export_unproven")
        return result
    return _operation(host, request, "propose", read_only=action == "read", predecessor=previous)


def command(args):
    """Use only existing local State. An unavailable owner cannot bootstrap a job."""
    if not args.state_dir or not args.json:
        refuse("autofix_host_explicit_state_json_required", uncertain=False)
    if args.action == "register" and not args.fixture:
        refuse("autofix_host_live_unqualified", uncertain=False)
    lookup = args.action in {"read", "capabilities"} or getattr(args, "read_only", False)
    request = load_request(args.request) if hasattr(args, "request") else None
    try:
        store = Store(absolute(args.state_dir), _lookup_only=lookup, _existing_only=True)
        try:
            if args.action == "register":
                case = absolute(args.case)
                template = loads(read_regular(case.parent, case.name, max_bytes=1048576))
                host = register(store, controller=args.controller, service=args.review_service, case=template,
                                repository=args.repository, oracle=args.oracle, fixture=args.fixture)
                data = {"state": "registered", "controller_id": host.registration["controller_id"],
                        "runtime": host.registration["runtime"]}
                return data, host.response(args.action, request, data)
            with opened(store, args.controller, revoking=args.action == "revoke") as host:
                data = _execute(host, args, request)
                if request:
                    host.check_authorized(request)
                return data, host.response(args.action, request, data)
        finally:
            store.close()
    except CodeSenseiError:
        raise
    except (OSError, sqlite3.Error, KeyError, ValueError, TypeError, AttributeError, RuntimeError, ImportError):
        refuse("autofix_host_original_unavailable")
