"""Thin versioned local CLI; application behavior lives in RunService."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import sqlite3
import time

from . import __version__
from .errors import CodeSenseiError
from .validation import canonical_bytes, load_json, load_json_container, load_json_list


_CONTEXT_PREVIEW_ACTIONS = ("plan", "explain", "validate")


def _invalid_cli_syntax():
    return CodeSenseiError("invalid_cli", "The command syntax is invalid; use --help.")


class _ContextActionParser(argparse.ArgumentParser):
    redact_errors = False

    def error(self, message):
        if self.redact_errors:
            raise _invalid_cli_syntax()
        super().error(message)


def _available_routes(path):
    if path is None:
        return None
    document = load_json_container(path)
    routes = document.get("routes") if isinstance(document, dict) else document
    if not isinstance(routes, list):
        raise CodeSenseiError("invalid_cli", "--available-routes requires a list or an object with a 'routes' list.")
    return routes


def _host_commands(parser):
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("register", "authorize", "capabilities", "baseline", "propose", "read", "verify", "revoke"):
        p = sub.add_parser(action, allow_abbrev=False)
        p.add_argument("--controller", required=True)
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        if action in {"register", "authorize", "read"}:
            p.add_argument("--review-service", required=action != "read")
        if action == "register":
            p.add_argument("--case", required=True)
            p.add_argument("--repository", required=True)
            p.add_argument("--oracle", required=True)
            p.add_argument("--fixture", action="store_true")
        if action in {"authorize", "baseline", "propose", "read", "verify"}:
            p.add_argument("--request", required=True)
            if action == "authorize":
                p.add_argument("--admission-output", required=True)
            else:
                p.add_argument("--admission", required=True)
        if action in {"baseline", "verify"}:
            p.add_argument("--read-only", action="store_true")
        if action == "read":
            p.add_argument("--patch-output")


def _architecture_commands(parser):
    arch = parser.add_subparsers(dest="action", required=True)
    for action in ("preview", "run", "read", "reconcile", "observe"):
        p = arch.add_parser(action, allow_abbrev=False)
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        p.add_argument("--key", required=action != "preview")
        if action in ("preview", "run"):
            for field in ("request", "report", "baseline", "approved-baseline", "report-digest"):
                p.add_argument("--" + field, required=True)
            p.add_argument("--finding")
            p.add_argument("--retry-mode", choices=("full", "partial"))
            p.add_argument("--retry-evidence", metavar="JSON")
            p.add_argument("--repo", action="append", required=True, metavar="ID=DIR")
            p.add_argument("--manager")
            p.add_argument("--plan", required=action == "run")
            if action == "run":
                p.add_argument("--approve", metavar="PREVIEW_SHA256")
                p.add_argument("--approve-partial", metavar="PARTIAL_INTENT_SHA256")
        if action == "read":
            p.add_argument("--observation")
        if action == "reconcile":
            p.add_argument("--cessation", required=True)
            p.add_argument("--confirm", required=True, metavar="CESSATION_SHA256")
        if action == "observe":
            for field in ("review-bin", "request", "report", "report-digest", "qa-bin", "original-index",
                          "original-sha256", "candidate-index", "candidate-sha256"):
                p.add_argument("--" + field)
            p.add_argument("--baseline", required=True)
            p.add_argument("--approved-baseline", required=True)


def _redact_context_error(_message):
    raise _invalid_cli_syntax()


def _context_commands(parser):
    parser.error = _redact_context_error
    context = parser.add_subparsers(dest="action", required=True, parser_class=_ContextActionParser)
    for action in _CONTEXT_PREVIEW_ACTIONS:
        command = context.add_parser(action, allow_abbrev=False)
        command.redact_errors = True
        command.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        if action != "plan":
            command.add_argument("--manifest", required=True)
        if action != "explain":
            command.add_argument("--task", required=True, help="Local context task JSON.")
            command.add_argument("--repo", required=True)
            command.add_argument("--base", required=True)
            command.add_argument("--no-cache", action="store_true")
            command.add_argument("--snapshot")
            command.add_argument("--grant")
        if action == "plan":
            command.add_argument("--stage", choices=("ImplementationPlanner", "Coder", "SelfReviewer"), required=True)
            command.add_argument("--output", help="Fresh private manifest file outside the repository.")
            command.add_argument("--ranking", help="Request-bound local K4 ranking response JSON.")
    index = context.add_parser("index", allow_abbrev=False)
    actions = index.add_subparsers(dest="index_action", required=True)
    for action in ("status", "build", "refresh", "prune"):
        command = actions.add_parser(action, allow_abbrev=False)
        command.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        command.add_argument("--grant")
        command.add_argument("--roots")
        command.add_argument("--cache-parent")
        command.add_argument("--trust-domain")
        command.add_argument("--no-cache", action="store_true")
        if action == "status":
            command.add_argument("--snapshot")
        else:
            command.add_argument("--dry-run", action="store_true")


def _merge_workspace_cli_flags(args) -> tuple[list[str], str | None]:
    roots = list(getattr(args, "sensei_dir", None) or ()) + list(getattr(args, "sub_sensei_dir", None) or ())
    root_cfg = getattr(args, "workspace_config", None)
    sub_cfg = getattr(args, "sub_workspace_config", None)
    if root_cfg and sub_cfg:
        p1 = os.path.normpath(os.path.abspath(os.path.expanduser(root_cfg)))
        p2 = os.path.normpath(os.path.abspath(os.path.expanduser(sub_cfg)))
        if p1 != p2:
            raise CodeSenseiError("conflicting_workspace_root", "Conflicting --workspace-config paths were provided.", exit_code=2)
    return roots, sub_cfg or root_cfg


def parser():
    root = argparse.ArgumentParser(prog="code-sensei", description="Local development tasks with configured experimental providers and manual patch review.")
    root.add_argument("--version", action="version", version=f"code-sensei {__version__} (API/schema 1.0)")
    root.add_argument("--state-dir")
    root.add_argument("--sensei-dir", action="append", default=None)
    root.add_argument("--workspace-config")
    root.add_argument("--json", action="store_true")
    ws_parent = argparse.ArgumentParser(add_help=False)
    ws_parent.add_argument("--sensei-dir", dest="sub_sensei_dir", action="append", default=None)
    ws_parent.add_argument("--workspace-config", dest="sub_workspace_config")
    sub = root.add_subparsers(dest="command", required=True)
    def command(name):
        p = sub.add_parser(name, parents=[ws_parent])
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        return p
    p = command("guide"); p.add_argument("name", nargs="?", default="fixture", choices=("fixture", "operations", "contracts", "qualification", "ordered"))
    _host_commands(command("autofix-host"))
    _architecture_commands(command("architecture-repair"))
    _context_commands(command("context"))
    p = command("configure-provider"); p.add_argument("provider"); p.add_argument("--config", required=True)
    inspect_help = "Open the explicitly selected existing State read-only, without initialization."
    command("providers").add_argument("--existing-state", action="store_true", help=inspect_help)
    p = command("provider-context"); p.add_argument("provider", nargs="?"); p.add_argument("--output", required=True)
    p = command("provider-budget"); p.add_argument("provider", nargs="?"); p.add_argument("--request", required=True)
    p = command("prepare-provider-task"); p.add_argument("provider"); p.add_argument("--request", required=True)
    p.add_argument("--existing-state", action="store_true", help=inspect_help)
    autofix = command("autofix").add_subparsers(dest="action", required=True)
    for action in ("capabilities", "route", "propose", "read", "baseline", "verify"):
        p = autofix.add_parser(action)
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        if action != "capabilities":
            p.add_argument("--repository", required=True)
        if action not in {"capabilities", "route"}:
            p.add_argument("--request", required=True)
        if action == "route":
            p.add_argument("--provider")
            p.add_argument("--model")
            p.add_argument("--reasoning")
            p.add_argument("--provider-options", metavar="JSON_FILE")
        if action in {"baseline", "verify"}:
            p.add_argument("--oracle", required=True)
            p.add_argument("--read-only", action="store_true", help="Verify stored observations without running a check")
        if action == "read":
            p.add_argument("--patch-output", help="Fresh file in an existing private directory outside State and source")
    publish = command("autofix-publish").add_subparsers(dest="action", required=True)
    for action in ("apply", "read"):
        p = publish.add_parser(action, allow_abbrev=False)
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        p.add_argument("--authorization", required=True)
        p.add_argument("--proposal", required=True)
        if action == "apply":
            p.add_argument("--push", action="store_true")
    p = command("provider-successor-plan"); p.add_argument("provider", nargs="?"); p.add_argument("--predecessor", required=True)
    p.add_argument("--reason", choices=("timeout","capture","interrupted","interrupted-high","malformed-response","proposal-limit"), default="timeout")
    p = command("provider-successor"); p.add_argument("provider", nargs="?"); p.add_argument("--predecessor", required=True); p.add_argument("--key", required=True); p.add_argument("--plan-digest", required=True); p.add_argument("--output", required=True)
    p.add_argument("--reason", choices=("timeout","capture","interrupted","interrupted-high","malformed-response","proposal-limit"), default="timeout")
    p = command("provider-result-recovery-plan"); p.add_argument("provider", nargs="?"); p.add_argument("--run-id", required=True)
    p = command("provider-result-recover"); p.add_argument("provider", nargs="?"); p.add_argument("--run-id", required=True); p.add_argument("--key", required=True); p.add_argument("--plan-digest", required=True); p.add_argument("--output", required=True)
    def approval_flags(parser):
        parser.add_argument("--handoff-digest", help="Pre-dispatch Manager subject SHA-256. Requires both approvals.")
        parser.add_argument("--expected-plan-digest", help="Prepared plan SHA-256. Requires a key and expected configuration.")
        parser.add_argument("--expected-configuration-digest", help="Approved configuration SHA-256. Requires both digests.")
    p = command("provider-operation")
    approval_flags(p)
    p.add_argument("--include-reservation", action="store_true",
                   help="Include the verified Manager reservation. Requires --json and all three digests.")
    p.add_argument("--provider", required=True)
    p.add_argument("--request", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--output", help="Original output selection, for identity only")
    p = command("run"); p.add_argument("--provider"); p.add_argument("--model"); p.add_argument("--reasoning"); p.add_argument("--output")
    p.add_argument("--provider-options", metavar="JSON_FILE")
    approval_flags(p)
    p.add_argument("--key", help="Reserve a stable handle for a configured Codex, Claude Code or Antigravity request")
    task = p.add_mutually_exclusive_group(required=True); task.add_argument("--bundle"); task.add_argument("--request")
    p = command("register-repository"); p.add_argument("path"); p.add_argument("--workspace-root")
    p = command("register-profile"); p.add_argument("--profile", required=True)
    p = command("configure-muse-driver"); p.add_argument("--config", required=True)
    p = command("configure-muse"); p.add_argument("--config", required=True)
    p = command("muse-readiness"); p.add_argument("--profile-id", required=True); p.add_argument("--configuration-digest", required=True)
    p = command("prepare-muse"); p.add_argument("--spec", required=True); p.add_argument("--inputs", required=True)
    command("muse-exposure")
    p = command("muse-mac-probe"); p.add_argument("--executable", required=True); p.add_argument("--evidence-dir", required=True)
    p = command("muse-preparation"); p.add_argument("preparation_digest")
    p = command("supervised-pilot-prepare"); p.add_argument("--request", required=True); p.add_argument("--output", required=True)
    p = command("supervised-pilot-stage"); p.add_argument("--bundle", required=True); p.add_argument("--response", required=True); p.add_argument("--output", required=True)
    p = command("supervised-pilot-run"); p.add_argument("--bundle", required=True); p.add_argument("--output")
    p = command("supervised-muse-exec-plan"); p.add_argument("--bundle", required=True); p.add_argument("--executable", required=True); p.add_argument("--model-id", required=True); p.add_argument("--output", required=True)
    p = command("supervised-muse-plan"); p.add_argument("--bundle", required=True); p.add_argument("--executable", required=True); p.add_argument("--output", required=True)
    p = command("supervised-muse-replay"); p.add_argument("--bundle", required=True); p.add_argument("--plan", required=True); p.add_argument("--transcript", required=True); p.add_argument("--output", required=True)
    p = command("configure-review"); p.add_argument("--config", required=True); p.add_argument("--fixture-response"); p.add_argument("--executable"); p.add_argument("--python-executable")
    p = command("configure-sandbox"); p.add_argument("--executable", required=True)
    p = command("configure-publication"); p.add_argument("--gh", required=True); p.add_argument("--git-remote", required=True)
    p = command("authorize"); p.add_argument("run_id"); p.add_argument("--decision-digest", required=True); p.add_argument("--scope", nargs="+", required=True)
    p = command("submit"); p.add_argument("--spec", required=True); p.add_argument("--key", required=True)
    p = command("validate"); p.add_argument("--spec", required=True)
    for name in ("advance", "retry"):
        p = command(name); p.add_argument("run_id"); p.add_argument("--step-id", required=True)
        p.add_argument("--key", required=True); p.add_argument("--expected-revision", type=int, required=True)
        if name == "advance": p.add_argument("--predecessor-digest", required=True)
    for name in ("start", "cancel", "retire-workspace", "resume", "reconcile", "verify", "publish"):
        p = command(name); p.add_argument("run_id"); p.add_argument("--key", required=True); p.add_argument("--expected-revision", type=int, required=True)
        if name == "resume": p.add_argument("--mode", choices=("native", "restart"), required=True)
        if name in {"start", "resume"}: p.add_argument("--authority-id")
        if name == "reconcile": p.add_argument("--evidence")
        if name == "publish": p.add_argument("--intent-digest", required=True)
        if name == "cancel": p.add_argument("--wait", type=int, default=0)
    for name in ("status", "result", "publish-intent"):
        p = command(name); p.add_argument("run_id")
    p = command("handoff-proof"); p.add_argument("run_id")
    p.add_argument("--spec-digest", required=True)
    p.add_argument("--artifact-sha256")
    p = command("manager-handoff-policy")
    p.add_argument("--require-live", action="store_true", help="Refuse unless this reader supports live settlement.")
    p.add_argument("--live-profile", help="Optional explicit qualified live handoff profile JSON.")
    p = command("manager-handoff")
    p.add_argument("phase", choices=("freeze", "settle", "read"))
    p.add_argument("--run-id", required=True)
    p.add_argument("--journal")
    p.add_argument("--operation-id")
    p = command("manager-handoff-live")
    p.add_argument("phase", choices=("freeze", "settle", "read"))
    p.add_argument("--run-id", required=True)
    p.add_argument("--live-profile")
    p.add_argument("--packet", help="JSON packet for freeze or settle.")
    p.add_argument("--diff", help="Path to raw UTF-8 diff bytes.")
    p.add_argument("--result-bytes", help="Path to raw Review result.json bytes.")
    p.add_argument("--outcome-bytes", help="Path to raw Review outcome.json bytes.")
    p = command("protocol-projection")
    approval_flags(p)
    p.add_argument("--provider", required=True)
    p.add_argument("--request", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--spec", required=True, help="JSON file with subject, criteria_ids, policy_sha256, context_sha256, producer_revision.")
    p.add_argument("--route-mode", choices=("fixture", "live"), default="fixture")
    p.add_argument("--exclude-provider", dest="excluded_providers", action="append", default=[])
    p.add_argument("--output", help="Original output selection, for identity only")
    p.add_argument("--candidate-receipt", help="Optional frozen candidate-receipt JSON.")
    p.add_argument("--settled-receipt", help="Optional settled handoff JSON.")
    p = command("review-envelope-import")
    p.add_argument("--request", required=True)
    p.add_argument("--result", required=True)
    p.add_argument("--diff", required=True)
    p.add_argument("--result-bytes", required=True)
    p.add_argument("--outcome-bytes", required=True)
    p.add_argument("--wheel-sha256", required=True)
    p.add_argument("--capabilities")
    p.add_argument("--expected-candidate")
    p.add_argument("--expected-policy-sha256")
    p.add_argument("--expected-route")
    p.add_argument("--allow-legacy-fixture", action="store_true")
    p.add_argument("--observation-only", action="store_true")
    p.add_argument("--import-key")
    command("requirement-handoff-policy")
    p = command("requirement-handoff")
    p.add_argument("phase", choices=("admit", "freeze", "settle", "read"))
    p.add_argument("--request")
    p.add_argument("--run-id")
    command("story-routing-policy")
    command("execution-modes")
    p = command("sanitize-context")
    p.add_argument("--input", required=True, help="JSON context file to sanitize locally offline.")
    p.add_argument("--task-scope", help="Optional task scope identifier for placeholder scoping.")
    p.add_argument("--path-label", default="cli-context", help="Path label recorded in covered_paths.")
    p = command("story-routing")
    p.add_argument("phase", choices=("select", "begin-attempt", "record-outcome", "reconcile", "freeze", "read"))
    p.add_argument("--request")
    p.add_argument("--run-id")
    p = command("staged-workflow")
    p.add_argument(
        "action",
        choices=("prepare-task", "resolve-route", "project", "record-plan", "record-proposal", "record-self-review", "invalidate", "status", "explain", "run", "replay", "reconcile"),
    )
    p.add_argument("--request")
    p.add_argument("--config")
    p.add_argument("--overlay")
    p.add_argument("--stage")
    p.add_argument("--available-routes")
    p.add_argument("--require-capability", dest="required_capabilities", action="append", default=[])
    p.add_argument("--key")
    p.add_argument("--run-id")
    p.add_argument("--base-run-id")
    p.add_argument("--revised-stage")
    p.add_argument("--reason")
    p.add_argument("--repository")
    p.add_argument("--base-commit")
    p.add_argument("--task")
    p.add_argument("--max-repairs", type=int, default=1)
    p.add_argument("--workflow-version", type=int, choices=(1, 2, 3),
                   help="Explain schema: baseline (1), stage budgets (2), or budgets and native preview admission (3).")
    p.add_argument("--input-version", type=int, choices=(1, 2),
                   help="Project whole files by default (1), or paged source with coverage (2).")
    p.add_argument("--worktree-output")
    p.add_argument("--build-receipt")
    p.add_argument("--sanitization-mode", default="sanitize-and-continue", choices=("sanitize-and-continue", "reject"))
    from .llm_routing import OPERATION_FIELDS
    for field in OPERATION_FIELDS:
        p.add_argument("--" + field.replace("_", "-"), type=int)
    p.add_argument("--workspace-namespace")
    p.add_argument("--authority-digest")
    ws = command("workspace")
    ws.add_argument(
        "action",
        choices=(
            "resolve-root",
            "capabilities",
            "init",
            "adopt",
            "rollback-adoption",
            "inspect",
            "export",
            "reconcile",
            "rebuild-status",
            "backup",
            "import-readonly",
            "verify-fixtures",
        ),
    )
    ws.add_argument("--repository-id")
    ws.add_argument("--run-id")
    ws.add_argument("--subject-ref")
    ws.add_argument("--revision", type=int, default=1)
    ws.add_argument("--expected-revision", type=int)
    ws.add_argument("--key")
    ws.add_argument("--evidence")
    ws.add_argument("--story-id")
    ws.add_argument("--initiative-id")
    ws.add_argument("--workspace-id")
    ws.add_argument("--run-namespace")
    ws.add_argument("--adopt-state-dir")
    ws.add_argument("--correlation-id")
    ws.add_argument("--destination")
    ws.add_argument("--backup-dir")
    ws.add_argument("--expected-backup-digest")
    ws.add_argument("--fixtures-dir")
    p = command("candidate-receipt")
    p.add_argument("--repository", required=True)
    p.add_argument("--candidate", required=True)
    p.add_argument("--run-id")
    p.add_argument("--local-review-digest")
    p = command("build-receipt")
    p.add_argument("--action", choices=("record", "read", "verify"), required=True)
    p.add_argument("--request")
    p.add_argument("--operation-id")
    p.add_argument("--receipt-id")
    p.add_argument("--receipt")
    p.add_argument("--observation")
    p.add_argument("--expected")
    p.add_argument("--attestation")
    p = command("delivery-integrity")
    p.add_argument("action", choices=("reconcile", "inspect", "verify", "handoff", "inspect-handoff"))
    p.add_argument("--operation-key")
    p.add_argument("--repository")
    p.add_argument("--contract")
    p.add_argument("--candidate")
    p.add_argument("--observed-operations")
    p.add_argument("--observed-checks")
    p.add_argument("--claims")
    p.add_argument("--build-receipt")
    p.add_argument("--candidate-receipt")
    p.add_argument("--receipt")
    p.add_argument("--expected-contract")
    p.add_argument("--task-revision")
    p.add_argument("--plan-revision")
    p.add_argument("--digest")
    p.add_argument("--gap", dest="gaps", action="append", default=[])
    p = command("handoff-run")
    p.add_argument("--phase", choices=("producer", "consumer"), required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--artifact-sha256")
    p.add_argument("--manifest", required=True)
    p.add_argument("--campaign-sha256", required=True)
    p.add_argument("--trust-policy", required=True)
    p.add_argument("--evidence-root")
    p.add_argument("--allow-destination", dest="destinations", action="append", required=True)
    for role in ("producer", "consumer"):
        p.add_argument("--" + role, required=True)
        p.add_argument("--" + role + "-context", required=True)
    p.add_argument("--source", required=True, help="Reviewed Code Sensei build source checkout")
    p.add_argument("--dist", required=True, help="Directory with the exact wheel and sdist")
    p = command("handoff-status")
    p.add_argument("--campaign-id", required=True)
    p = command("handoff-rehearse"); p.add_argument("run_id")
    p.add_argument("--phase", choices=("producer", "consumer"), required=True)
    p.add_argument("--spec-digest", required=True)
    p.add_argument("--artifact-sha256")
    p.add_argument("--authority-id", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--expected-revision", type=int, required=True)
    p = command("capabilities"); p.add_argument("run_id")
    p.add_argument("--mode", default="start",
                   help="Operation to assess: start, restart, native_resume, observe, cancel, or result.")
    p = command("events"); p.add_argument("run_id"); p.add_argument("--after-seq", type=int, default=0); p.add_argument("--jsonl", action="store_true")
    p = command("export"); p.add_argument("run_id"); p.add_argument("--output", required=True)
    p = command("doctor"); p.add_argument("--profile-id"); p.add_argument("--workspace"); p.add_argument("--git-common-dir")
    return root


def envelope(command, *, data=None, operation_key=None, error=None):
    data = data or {}
    return {"kind": "command_result", "schema_version": "1.0", "command": command, "operation_key": operation_key,
            "ok": error is None, "disposition": "rejected" if error else "observed", "run_id": data.get("run_id"),
            "run_revision": data.get("revision"), "state": data.get("state"), "data": data,
            "errors": [error.to_dict()] if error else [], "warnings": [], "next_actions": error.recovery if error else [], "extensions": {}}


def _load_review_envelope_args(args):
    from .validation import MAX_DOCUMENT_BYTES, loads

    def original(path, limit=MAX_DOCUMENT_BYTES):
        try:
            with open(path, "rb") as source:
                raw = source.read(limit + 1)
        except OSError as exc:
            raise CodeSenseiError("document_unreadable", "The requested Review original cannot be read.") from exc
        if len(raw) > limit:
            raise CodeSenseiError("document_too_large", "The Review original exceeds its byte limit.")
        return raw

    request, result = original(args.request), original(args.result)
    return {
        **({"request_envelope_bytes": request, "result_envelope_bytes": result} if args.import_key else {}),
        "request_envelope": loads(request),
        "result_envelope": loads(result),
        "raw_diff": original(args.diff, 8 * MAX_DOCUMENT_BYTES),
        "result_bytes": original(args.result_bytes),
        "outcome_bytes": original(args.outcome_bytes),
        "wheel_sha256": args.wheel_sha256,
        "capabilities": load_json(args.capabilities) if args.capabilities else None,
        "expected_candidate": load_json(args.expected_candidate) if args.expected_candidate else None,
        "expected_policy_sha256": args.expected_policy_sha256,
        "expected_route": load_json(args.expected_route) if args.expected_route else None,
        "allow_legacy_fixture": args.allow_legacy_fixture,
        "require_accepted": not args.observation_only,
    }


def _stage_invocation(args):
    from .llm_routing import OPERATION_FIELDS

    return {key: getattr(args, key) for key in OPERATION_FIELDS if getattr(args, key) is not None}


def _run_context_preview(args):
    from .api import ContextPlanManifest, ContextTask, context_explain, context_plan, context_validate
    from .context_index import read_index_input
    from .context_operations import context_result_error, read_context_document
    from .context_profiles import RANKING_CAPABILITY

    if args.action == "explain":
        saved = ContextPlanManifest(read_context_document(args.manifest, manifest=True))
        return context_explain(saved), None
    task = ContextTask(read_context_document(args.task))
    if bool(args.snapshot) != bool(args.grant):
        raise CodeSenseiError("invalid_cli", "Supply --snapshot and --grant together.")
    options = {"repo": args.repo, "base": args.base, "no_cache": args.no_cache}
    if args.snapshot:
        options["artifact"] = read_index_input(args.snapshot).raw
        options["grant"] = read_context_document(args.grant, manifest=True)
    if args.action == "validate":
        saved = ContextPlanManifest(read_context_document(args.manifest, manifest=True))
        return context_validate(saved, task, **options), None
    if args.ranking:
        document = read_context_document(args.ranking, manifest=True)

        class SavedRanking:
            capability = RANKING_CAPABILITY

            def rank(self, request):
                if (set(document) != {"request_digest", "ranking"}
                        or document["request_digest"] != request.request_digest
                        or type(document["ranking"]) is not dict):
                    raise CodeSenseiError("context_ranking_invalid",
                                          "The saved ranking does not belong to the exact context request.")
                return document["ranking"]

        options["ranker"] = SavedRanking()
    planned = context_plan(task, stage=args.stage, **options)
    if args.output:
        planned.manifest.save(args.output, repo=Path(args.repo).resolve())
    result = planned.redacted()
    return result, context_result_error(result)


def _context_preview_text(result):
    coverage = result["coverage"]
    sizing = result["sizing"]
    print(f'{result["stage"]} {result["mode"]} context {result["status"]}')
    print(f'Base {result["base_commit"]}')
    print(f'Manifest {result["manifest_digest"]}')
    print(f'Route projection {result["route"]["provider"]}')
    print(f'{coverage["selected"]} selected, {coverage["excluded"]} excluded, {coverage["missing"]} missing')
    print(f'Stage input {sizing["input_bytes"] if sizing["input_bytes"] is not None else "unavailable"} '
          f'of {sizing["max_input_bytes"]} bytes')
    if result["reasons"]:
        print("Reasons " + ", ".join(result["reasons"]))
    print(f'Next action {result["next_action"]}')


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    json_output = "--json" in arguments or "--jsonl" in arguments
    args = None
    try:
        try:
            cli = parser()
            parsed, unknown = cli.parse_known_args(arguments)
            # Argparse reports leftover tokens at the root after selecting the action.
            if unknown:
                if parsed.command == "context" and parsed.action in _CONTEXT_PREVIEW_ACTIONS:
                    raise _invalid_cli_syntax()
                cli.error("unrecognized arguments: " + " ".join(unknown))
            args = parsed
        except SystemExit as exc:
            if exc.code and json_output:
                print(json.dumps(envelope("unknown", error=_invalid_cli_syntax()), ensure_ascii=False))
            return exc.code
        if args.command == "provider-operation" and args.include_reservation and not json_output:
            raise CodeSenseiError("invalid_cli", "Use --json with --include-reservation.")
        if args.command == "context" and args.action in _CONTEXT_PREVIEW_ACTIONS:
            result, error = _run_context_preview(args)
            if error is not None and not json_output:
                print(f"{error.code}: {error.message}", file=sys.stderr)
            if json_output:
                print(canonical_bytes(envelope("context", data=result, error=error)).decode())
            else:
                _context_preview_text(result)
            return error.exit_code if error is not None else 0
        if args.command == "context" and args.action == "index":
            from .context_index import cli_index
            from .workspace_checkpoint import resolve_sensei_root
            roots, config = _merge_workspace_cli_flags(args)
            workspace = resolve_sensei_root(
                cli_state_dir=args.state_dir, explicit_roots=roots or None, config_path=config,
            )
            protected = tuple(path for path in (args.state_dir, workspace["root"]) if path is not None)
            result = cli_index(args, protected_roots=protected)
            print(canonical_bytes(envelope("context", data=result)).decode()
                  if json_output else json.dumps(result, indent=2))
            return 3 if result["status"] == "incomplete" else 0
        if args.command == "architecture-repair":
            from .architecture_repair import command
            result = command(args)
            print(canonical_bytes(envelope(args.command, data=result, operation_key=args.key)).decode()
                  if json_output else json.dumps(result, indent=2))
            if args.action == "read":
                return 0
            return 3 if result.get("state") in ("held", "held_unknown", "incomplete") else 0
        if args.command == "autofix-host":
            from .autofix_host import EXTENSION, command
            result, receipt = command(args)
            output = envelope(args.command, data=result, operation_key=receipt["operation_key"])
            output["extensions"][EXTENSION] = receipt
            print(canonical_bytes(output).decode())
            return 0
        if args.command == "manager-handoff-policy":
            from .manager_handoff import reader_policy
            live_profile = load_json(args.live_profile) if args.live_profile else None
            result = reader_policy(require_live=args.require_live, live_profile=live_profile)
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command == "review-envelope-import" and not args.import_key:
            from .integrations.review_envelope_import import import_review_envelope as _import_envelope
            result = _import_envelope(**_load_review_envelope_args(args))
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command == "manager-handoff-live":
            if args.phase in {"freeze", "settle"} and not args.live_profile:
                raise CodeSenseiError("invalid_cli", "manager-handoff-live freeze/settle requires --live-profile.")
            if args.phase == "read" and (args.diff or args.result_bytes or args.outcome_bytes):
                raise CodeSenseiError("invalid_cli", "manager-handoff-live read does not accept --diff, --result-bytes, or --outcome-bytes.")
        if args.command == "requirement-handoff-policy":
            from .requirement_handoff import requirement_policy
            result = requirement_policy()
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command == "story-routing-policy":
            from .story_routing import story_routing_policy
            result = story_routing_policy()
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command == "execution-modes":
            from .execution_modes import capability_matrix
            result = capability_matrix()
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command == "staged-workflow" and args.workflow_version is not None and args.action != "explain":
            raise CodeSenseiError("invalid_cli", "--workflow-version is only supported for staged-workflow explain.", exit_code=2)
        if args.command == "staged-workflow" and args.input_version is not None and args.action != "project":
            raise CodeSenseiError("invalid_cli", "--input-version is only supported for staged-workflow project.", exit_code=2)
        if args.command == "staged-workflow" and args.action in {"resolve-route", "project", "explain"}:
            from .llm_routing import CodeRouteOverrides
            from .staged_workflow import STAGE_CONFIG_SCHEMA
            from .staged_workflow import project_stage_input as _project_stage_input, resolve_stage_route as _resolve_stage_route
            repo = args.repository or Path.cwd()
            if args.action == "explain":
                avail = _available_routes(args.available_routes)
                from .persona_workflow import explain_staged_workflow as _explain_staged_workflow
                result = _explain_staged_workflow(
                    load_json(args.config) if args.config else {"schema": STAGE_CONFIG_SCHEMA},
                    overlay=args.overlay,
                    available_routes=avail,
                    repository=repo,
                    invocation=_stage_invocation(args), max_repairs=args.max_repairs,
                    workflow_version=args.workflow_version or 1,
                )
            elif args.action == "resolve-route":
                if not args.stage:
                    raise CodeSenseiError("invalid_cli", "staged-workflow resolve-route requires --stage.", exit_code=2)
                avail = _available_routes(args.available_routes)
                result = _resolve_stage_route(
                    load_json(args.config) if args.config else {"schema": STAGE_CONFIG_SCHEMA},
                    args.stage,
                    available_routes=avail,
                    required_capabilities=tuple(args.required_capabilities),
                    routing=CodeRouteOverrides.load(repo).with_limits(_stage_invocation(args)),
                    max_repairs=args.max_repairs,
                )
            else:
                if not args.stage or not args.request:
                    raise CodeSenseiError("invalid_cli", "staged-workflow project requires --stage and --request.", exit_code=2)
                if args.input_version == 2:
                    from .validation import load_stage_wire, stage_wire_bytes

                    result = _project_stage_input(args.stage, load_stage_wire(args.request), input_version=2)
                    output = envelope(args.command, data=result) if json_output else result
                    print(stage_wire_bytes(output).decode("utf-8"))
                    return 0
                result = _project_stage_input(args.stage, load_json(args.request))
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command == "sanitize-context":
            from .sanitization import sanitize_context_payload
            result = sanitize_context_payload(
                load_json(args.input),
                task_scope=args.task_scope,
                path_label=args.path_label,
            )
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command == "build-receipt" and args.action == "verify":
            from .build_receipt import verify_build_receipt as _verify_build_receipt
            if not args.receipt or not args.observation:
                raise CodeSenseiError("invalid_cli", "build-receipt --action verify requires --receipt and --observation.")
            result = _verify_build_receipt(
                load_json(args.receipt),
                load_json(args.observation),
                expected=load_json(args.expected) if args.expected else None,
                attestation=load_json(args.attestation) if args.attestation else None,
            )
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0 if result["source_qualified"] else 3
        if args.command == "delivery-integrity" and args.action == "verify":
            from .delivery_integrity import verify_delivery_integrity_receipt as _verify_integrity
            if not args.receipt:
                raise CodeSenseiError("invalid_cli", "delivery-integrity verify requires --receipt.")
            result = _verify_integrity(
                load_json(args.receipt),
                expected_contract=load_json(args.expected_contract) if args.expected_contract else None,
            )
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            ok = result["status"] == "verified_pass" and (args.expected_contract is None or result["contract_matched"] is True)
            return 0 if ok else 3
        if args.command == "guide":
            from importlib import resources
            guides = json.loads(resources.files("code_sensei.resources").joinpath("docs/guides.json").read_text(encoding="utf-8"))
            markdown = guides[args.name]
            if json_output:
                print(canonical_bytes(envelope("guide", data={"name": args.name, "markdown": markdown})).decode())
            else:
                print(markdown, end="" if markdown.endswith("\n") else "\n")
            return 0
        if args.command == "muse-mac-probe":
            from .muse_mac_probe import probe
            result = probe(executable=args.executable, evidence_dir=args.evidence_dir)
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result,indent=2))
            return 0
        if args.command.startswith("supervised-muse-"):
            from . import supervised_muse_runner
            from .supervised_pilot import read_document
            if args.command == "supervised-muse-exec-plan":
                result = supervised_muse_runner.prepare_exec(bundle=args.bundle, executable=args.executable, model_id=args.model_id, output=args.output)
            elif args.command == "supervised-muse-plan":
                result = supervised_muse_runner.prepare(bundle=args.bundle, executable=args.executable, output=args.output)
            else:
                result = supervised_muse_runner.replay(plan_path=args.plan, bundle=args.bundle, transcript=read_document(args.transcript), output=args.output)
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command in {"supervised-pilot-prepare", "supervised-pilot-stage"}:
            from . import supervised_pilot
            if args.command == "supervised-pilot-prepare":
                result = supervised_pilot.prepare(supervised_pilot.read_document(args.request), output=args.output)
            elif args.command == "supervised-pilot-stage":
                result = supervised_pilot.stage(bundle=args.bundle, response=supervised_pilot.read_document(args.response), output=args.output)
            print(canonical_bytes(envelope(args.command, data=result)).decode() if json_output else json.dumps(result, indent=2))
            return 0
        if args.command == "autofix-publish":
            from . import autofix_publish
            result = autofix_publish.command(args)
            print(canonical_bytes(envelope(args.command, data=result, operation_key=result["operation_key"])).decode())
            return 0
        if args.command == "workspace":
            from . import workspace_checkpoint as wsc
            combined_cli_roots, cfg_path = _merge_workspace_cli_flags(args)
            resolved = wsc.resolve_sensei_root(
                cli_state_dir=args.state_dir,
                explicit_roots=combined_cli_roots or None,
                config_path=cfg_path,
            )
            action = args.action
            if action == "resolve-root":
                result = resolved
            elif action == "capabilities":
                result = wsc.code_capability_matrix()
            elif action == "verify-fixtures":
                if not args.fixtures_dir:
                    raise CodeSenseiError("invalid_cli", "workspace verify-fixtures requires --fixtures-dir.", exit_code=2)
                result = wsc.verify_manager_124_fixtures(args.fixtures_dir)
            else:
                if not resolved["configured"] or not resolved["root"]:
                    raise CodeSenseiError("invalid_workspace_root", "Supply --sensei-dir, SENSEI_DIR, or workspace.root.", exit_code=2)
                ws_root = resolved["root"]
                if action in {"init", "adopt"}:
                    if not args.repository_id or not args.run_id or not args.subject_ref:
                        raise CodeSenseiError("invalid_cli", f"workspace {action} requires --repository-id, --run-id, and --subject-ref.", exit_code=2)
                    adopt_dir = args.adopt_state_dir if action == "adopt" else None
                    if action == "adopt" and not adopt_dir:
                        raise CodeSenseiError("invalid_cli", "workspace adopt requires --adopt-state-dir.", exit_code=2)
                    result = wsc.init_code_run_workspace(
                        ws_root,
                        repository_id=args.repository_id,
                        native_run_id=args.run_id,
                        subject_ref=args.subject_ref,
                        admitted_revision=args.revision,
                        story_id=args.story_id,
                        initiative_id=args.initiative_id,
                        workspace_id=args.workspace_id,
                        adopt_state_dir=adopt_dir,
                        explicit_namespace=args.run_namespace,
                    )
                elif action == "rollback-adoption":
                    if not args.run_namespace:
                        raise CodeSenseiError("invalid_cli", "workspace rollback-adoption requires --run-namespace.", exit_code=2)
                    result = wsc.rollback_code_adoption(ws_root, run_namespace=args.run_namespace)
                elif action == "inspect":
                    if not args.run_namespace:
                        raise CodeSenseiError("invalid_cli", "workspace inspect requires --run-namespace.", exit_code=2)
                    result = wsc.inspect_code_workspace_run(ws_root, run_namespace=args.run_namespace)
                elif action == "export":
                    if not args.run_namespace:
                        raise CodeSenseiError("invalid_cli", "workspace export requires --run-namespace.", exit_code=2)
                    result = wsc.export_code_run_to_workspace(
                        ws_root,
                        run_namespace=args.run_namespace,
                        correlation_id=args.correlation_id,
                        rebuild_status=True,
                    )
                elif action == "reconcile":
                    if not args.run_namespace or not args.key or not args.evidence or args.expected_revision is None:
                        raise CodeSenseiError(
                            "invalid_cli",
                            "workspace reconcile requires --run-namespace, --key, --evidence, and --expected-revision.",
                            exit_code=2,
                        )
                    result = wsc.reconcile_held_workspace_run(
                        ws_root,
                        run_namespace=args.run_namespace,
                        operation_key=args.key,
                        evidence=load_json(args.evidence),
                        expected_revision=args.expected_revision,
                        correlation_id=args.correlation_id,
                    )
                elif action == "rebuild-status":
                    write_dir = wsc.run_directory(ws_root, wsc.PRODUCT, args.run_namespace) if args.run_namespace else None
                    result = wsc.rebuild_code_derived_status(ws_root, write_to_run_dir=write_dir)
                elif action == "backup":
                    if not args.run_namespace or not args.destination:
                        raise CodeSenseiError("invalid_cli", "workspace backup requires --run-namespace and --destination.", exit_code=2)
                    result = wsc.backup_code_workspace_run(ws_root, run_namespace=args.run_namespace, destination=args.destination)
                elif action == "import-readonly":
                    if not args.backup_dir:
                        raise CodeSenseiError("invalid_cli", "workspace import-readonly requires --backup-dir.", exit_code=2)
                    result = wsc.import_readonly_code_replica(
                        args.backup_dir,
                        ws_root,
                        expected_backup_digest=args.expected_backup_digest,
                    )
                else:
                    raise CodeSenseiError("invalid_cli", f"Unsupported workspace action: {action!r}.", exit_code=2)
            out = envelope(f"workspace.{action}", data=result)
            if json_output:
                print(canonical_bytes(out).decode())
            else:
                print(f"workspace {action}: ok")
            return 0
        # Validate optional --sensei-dir / SENSEI_DIR / --workspace-config before opening Store.
        effective_sensei_root = None
        combined_cli_roots, cfg_path = _merge_workspace_cli_flags(args)
        if combined_cli_roots or cfg_path is not None or "SENSEI_DIR" in os.environ:
            from . import workspace_checkpoint as wsc
            ws_resolved = wsc.resolve_sensei_root(
                cli_state_dir=args.state_dir,
                explicit_roots=combined_cli_roots or None,
                config_path=cfg_path,
            )
            if ws_resolved["configured"]:
                effective_sensei_root = ws_resolved["root"]
        from .api import RunService
        inspect = getattr(args, "existing_state", False)
        direct = args.command == "autofix"
        if (inspect or direct) and not (args.state_dir or "").strip():
            raise CodeSenseiError("state_dir_required", "Supply --state-dir for existing State inspection.", exit_code=2)
        if direct and not json_output:
            raise CodeSenseiError("invalid_cli", "Use --json with autofix.")
        lookup = args.command in {"provider-operation", "protocol-projection"} or (direct and (args.action == "read" or getattr(args, "read_only", False)))
        chosen_state_dir = args.state_dir
        if chosen_state_dir is None and effective_sensei_root is not None:
            ws_ns = getattr(args, "workspace_namespace", None)
            if ws_ns:
                from . import workspace_checkpoint as wsc
                ws_run_dir = wsc.run_directory(effective_sensei_root, wsc.PRODUCT, ws_ns)
                try:
                    ws_manifest = wsc.validate_run_manifest(wsc._load_json_no_symlink(ws_run_dir / wsc.RUN_MANIFEST_FILENAME))
                except OSError as exc:
                    raise CodeSenseiError(
                        "invalid_workspace_root",
                        f"Cannot read workspace run manifest for {ws_ns!r}: {exc}",
                        exit_code=3,
                    ) from exc
                if not lookup and not inspect:
                    wsc.require_writer_eligible(effective_sensei_root, run_namespace=ws_ns)
                chosen_state_dir = wsc._resolve_run_state_dir(ws_run_dir, ws_manifest)
            else:
                chosen_state_dir = str(Path(effective_sensei_root) / "code-sensei" / "v1" / "native-state")
        with RunService(chosen_state_dir, _lookup_only=lookup, _existing_only=direct,
                        _inspect_only=inspect or (direct and args.action in {"capabilities", "route"})) as service:
            cmd = args.command
            mutation = {"operation_key": getattr(args, "key", None), "expected_revision": getattr(args, "expected_revision", None)}
            if cmd == "configure-provider": result = service.configure_provider(args.provider, load_json(args.config))
            elif cmd == "autofix":
                if args.action == "capabilities":
                    result = service.autofix_capabilities()
                elif args.action == "route":
                    result = service.resolve_autofix_route(
                        repository=args.repository, provider=args.provider, model=args.model, reasoning=args.reasoning,
                        provider_options=load_json(args.provider_options) if args.provider_options else None,
                    )
                else:
                    from .autofix_contract import load_request
                    request = load_request(args.request)
                    args.key = request["operation_key"]
                    if args.action in {"baseline", "verify"}:
                        check = service.autofix_baseline if args.action == "baseline" else service.autofix_verify
                        result = check(request=request, repository=args.repository, oracle=args.oracle,
                                       read_only=args.read_only)
                    elif args.action == "read":
                        result = service.autofix_read(request=request, repository=args.repository,
                                                      patch_output=args.patch_output)
                    else:
                        result = service.autofix_propose(request=request, repository=args.repository)
            elif cmd == "providers": result = service.providers()
            elif cmd == "provider-context": result = service.provider_context(args.provider, output=args.output)
            elif cmd == "provider-budget": result = service.provider_budget(args.provider, request=load_json(args.request))
            elif cmd == "prepare-provider-task": result = service.prepare_provider_task(args.provider, request=load_json(args.request))
            elif cmd == "provider-successor-plan": result = service.provider_successor_plan(args.provider, predecessor=args.predecessor, reason=args.reason)
            elif cmd == "provider-successor": result = service.provider_successor(args.provider, predecessor=args.predecessor, key=args.key, plan_digest=args.plan_digest, output=args.output, reason=args.reason)
            elif cmd == "provider-result-recovery-plan": result = service.provider_result_recovery_plan(args.provider, run_id=args.run_id)
            elif cmd == "provider-result-recover": result = service.recover_provider_result(args.provider, run_id=args.run_id, key=args.key, plan_digest=args.plan_digest, output=args.output)
            elif cmd == "provider-operation":
                result = service.provider_operation(args.provider, request=load_json(args.request),
                                                    operation_key=args.key, output=args.output,
                                                    expected_plan_digest=args.expected_plan_digest,
                                                    expected_configuration_digest=args.expected_configuration_digest,
                                                    handoff_digest=args.handoff_digest,
                                                    include_reservation=args.include_reservation)
                if args.include_reservation:
                    result, reservation = result
            elif cmd in {"run", "supervised-pilot-run"}:
                result = service.run_provider(getattr(args, "provider", None), model=getattr(args, "model", None),
                    reasoning=getattr(args, "reasoning", None),
                    provider_options=load_json(args.provider_options) if getattr(args, "provider_options", None) else None,
                    bundle=getattr(args, "bundle", None),
                    request=load_json(args.request) if getattr(args, "request", None) else None, output=args.output,
                    operation_key=getattr(args, "key", None),
                    expected_plan_digest=getattr(args, "expected_plan_digest", None),
                    expected_configuration_digest=getattr(args, "expected_configuration_digest", None),
                    handoff_digest=getattr(args, "handoff_digest", None))
            elif cmd == "register-repository": result = service.register_repository(args.path, args.workspace_root)
            elif cmd == "register-profile": result = service.register_profile(load_json(args.profile))
            elif cmd == "configure-muse-driver": result = service.configure_muse_driver(load_json(args.config))
            elif cmd == "configure-muse": result = service.configure_muse(load_json(args.config))
            elif cmd == "muse-readiness": result = service.muse_readiness(args.profile_id, args.configuration_digest)
            elif cmd == "prepare-muse": result = service.prepare_muse(load_json(args.spec), inputs=load_json(args.inputs))
            elif cmd == "muse-exposure": result = service.muse_exposure()
            elif cmd == "muse-preparation": result = service.muse_preparation(args.preparation_digest)
            elif cmd == "configure-review": result = service.configure_review(args.config, fixture_response=args.fixture_response, executable=args.executable, python_executable=args.python_executable)
            elif cmd == "configure-sandbox": result = service.configure_command_sandbox(args.executable)
            elif cmd == "configure-publication": result = service.configure_publication(args.gh, args.git_remote)
            elif cmd == "authorize": result = service.authorize(args.run_id, decision_digest=args.decision_digest, scope=args.scope)
            elif cmd == "submit": result = service.submit(load_json(args.spec), operation_key=args.key)
            elif cmd == "validate": result = service.validate_task(load_json(args.spec))
            elif cmd == "advance": result = service.advance(args.run_id, expected_step_id=args.step_id, predecessor_digest=args.predecessor_digest, **mutation)
            elif cmd == "retry": result = service.retry(args.run_id, expected_step_id=args.step_id, **mutation)
            elif cmd == "start": result = service.start(args.run_id, authority_id=args.authority_id, **mutation)
            elif cmd == "resume": result = service.resume(args.run_id, mode=args.mode, authority_id=args.authority_id, **mutation)
            elif cmd == "cancel":
                if not 0 <= args.wait <= 60: raise CodeSenseiError("invalid_wait", "Cancellation wait must be 0–60 seconds.")
                result = service.cancel(args.run_id, **mutation)
                until = time.monotonic() + args.wait
                configured_cancel = result.get("status") == "requested"
                while (result.get("state") == "cancel_pending" or configured_cancel and (
                    result.get("status") == "requested" or result.get("state") in {"starting", "running"}
                )) and time.monotonic() < until:
                    time.sleep(0.1); result = service.inspect(args.run_id)
            elif cmd == "retire-workspace": result = service.retire_workspace(args.run_id, **mutation)
            elif cmd == "reconcile":
                result = service.reconcile(
                    args.run_id,
                    evidence=load_json(args.evidence) if getattr(args, "evidence", None) else None,
                    **mutation,
                )
            elif cmd == "verify": result = service.verify(args.run_id, **mutation)
            elif cmd == "status": result = service.inspect(args.run_id)
            elif cmd == "handoff-proof":
                result = service.handoff_proof(args.run_id, spec_digest=args.spec_digest,
                                               artifact_sha256=args.artifact_sha256)
            elif cmd == "handoff-rehearse":
                result = service.handoff_rehearse(args.run_id, phase=args.phase, spec_digest=args.spec_digest,
                                                  authority_id=args.authority_id, artifact_sha256=args.artifact_sha256,
                                                  **mutation)
            elif cmd == "result": result = service.result(args.run_id)
            elif cmd == "manager-handoff":
                result = service.manager_handoff(args.phase, run_id=args.run_id, journal=args.journal,
                                                 operation_id=args.operation_id)
            elif cmd == "manager-handoff-live":
                live_profile = load_json(args.live_profile) if args.live_profile else None
                freeze_packet = settle_packet = None
                if args.phase in {"freeze", "settle"}:
                    if not args.packet:
                        raise CodeSenseiError("invalid_cli", "manager-handoff-live freeze/settle requires --packet.")
                    raw_packet = load_json(args.packet)
                    for forbidden in ("diff_bytes", "result_bytes", "outcome_bytes"):
                        if forbidden in raw_packet:
                            raise CodeSenseiError("invalid_cli", f"manager-handoff-live packet must not embed {forbidden}; pass file flags instead.")
                    if args.diff:
                        raw_packet["diff_bytes"] = Path(args.diff).read_bytes()
                    if args.phase == "freeze":
                        freeze_packet = raw_packet
                    else:
                        if args.result_bytes:
                            raw_packet["result_bytes"] = Path(args.result_bytes).read_bytes()
                        if args.outcome_bytes:
                            raw_packet["outcome_bytes"] = Path(args.outcome_bytes).read_bytes()
                        settle_packet = raw_packet
                result = service.manager_handoff_live(
                    args.phase,
                    run_id=args.run_id,
                    live_profile=live_profile,
                    freeze_packet=freeze_packet,
                    settle_packet=settle_packet,
                )
            elif cmd == "protocol-projection":
                meta = load_json(args.spec)
                result = service.protocol_projection(
                    args.provider,
                    request=load_json(args.request),
                    operation_key=args.key,
                    subject=meta["subject"],
                    criteria_ids=meta["criteria_ids"],
                    policy_sha256=meta["policy_sha256"],
                    context_sha256=meta["context_sha256"],
                    producer_revision=meta["producer_revision"],
                    route_mode=args.route_mode,
                    excluded_providers=args.excluded_providers,
                    output=args.output,
                    expected_plan_digest=args.expected_plan_digest,
                    expected_configuration_digest=args.expected_configuration_digest,
                    handoff_digest=args.handoff_digest,
                    candidate_receipt=load_json(args.candidate_receipt) if args.candidate_receipt else None,
                    settled_receipt=load_json(args.settled_receipt) if args.settled_receipt else None,
                )
            elif cmd == "review-envelope-import":
                result = service.import_review_envelope(**_load_review_envelope_args(args), import_key=args.import_key)
            elif cmd == "requirement-handoff":
                result = service.requirement_handoff(
                    args.phase,
                    request=load_json(args.request) if args.request else None,
                    run_id=args.run_id,
                )
            elif cmd == "story-routing":
                result = service.story_routing(
                    args.phase,
                    request=load_json(args.request) if args.request else None,
                    run_id=args.run_id,
                )
            elif cmd == "staged-workflow":
                if args.action == "prepare-task":
                    if not args.request or not args.key:
                        raise CodeSenseiError("invalid_cli", "staged-workflow prepare-task requires --request and --key.", exit_code=2)
                    result = service.prepare_code_task(task_input=load_json(args.request), operation_key=args.key)
                elif args.action in {"record-plan", "record-proposal", "record-self-review"}:
                    if not args.request:
                        raise CodeSenseiError("invalid_cli", f"staged-workflow {args.action} requires --request.", exit_code=2)
                    req = load_json(args.request)
                    if type(req) is not dict:
                        raise CodeSenseiError("stage_artifact_invalid", f"{args.action} request must be a JSON object.", exit_code=2)
                    schemas = {
                        "record-plan": (
                            frozenset({"run_id", "prepared_task", "plan", "attempt_id", "requested_route"}),
                            frozenset({"operation_key", "observed_route", "method_version", "prompt_version", "qualified_skills", "sanitizer", "calls", "usage_cost", "limitations"}),
                        ),
                        "record-proposal": (
                            frozenset({"run_id", "prepared_task", "implementation_plan", "proposal", "attempt_id", "requested_route"}),
                            frozenset({"operation_key", "observed_route", "method_version", "prompt_version", "qualified_skills", "predecessor_digests", "sanitizer", "calls", "usage_cost", "limitations"}),
                        ),
                        "record-self-review": (
                            frozenset({"run_id", "prepared_task", "findings", "attempt_id", "requested_route"}),
                            frozenset({"operation_key", "observed_route", "method_version", "prompt_version", "qualified_skills", "predecessor_digests", "sanitizer", "calls", "usage_cost", "limitations"}),
                        ),
                    }
                    required_keys, optional_keys = schemas[args.action]
                    missing = sorted(required_keys - set(req))
                    unexpected = sorted(set(req) - (required_keys | optional_keys))
                    if missing or unexpected:
                        raise CodeSenseiError(
                            "stage_artifact_invalid",
                            f"Invalid {args.action} request keys (missing={missing}, unexpected={unexpected}).",
                            exit_code=2,
                        )
                    has_req_key = "operation_key" in req
                    if args.key is not None and has_req_key and args.key != req["operation_key"]:
                        raise CodeSenseiError(
                            "operation_key_conflict",
                            f"--key ({args.key!r}) conflicts with request operation_key ({req['operation_key']!r}).",
                            exit_code=3,
                        )
                    op_key = req["operation_key"] if has_req_key else args.key
                    if not op_key:
                        raise CodeSenseiError("stage_artifact_invalid", f"{args.action} requires operation_key in request or --key.", exit_code=2)
                    common = {
                        "run_id": req["run_id"],
                        "operation_key": op_key,
                        "prepared_task": req["prepared_task"],
                        "attempt_id": req["attempt_id"],
                        "requested_route": req["requested_route"],
                        "observed_route": req.get("observed_route", "unknown"),
                        "method_version": req.get("method_version", "1.0"),
                        "prompt_version": req.get("prompt_version", "1.0"),
                        "qualified_skills": req.get("qualified_skills", ()),
                        "sanitizer": req.get("sanitizer"),
                        "calls": req.get("calls", 1),
                        "usage_cost": req.get("usage_cost", "unknown"),
                        "limitations": req.get("limitations", ()),
                    }
                    if args.action == "record-plan":
                        result = service.record_implementation_plan(plan=req["plan"], **common)
                    elif args.action == "record-proposal":
                        result = service.record_coder_proposal(
                            implementation_plan=req["implementation_plan"],
                            proposal=req["proposal"],
                            predecessor_digests=req.get("predecessor_digests"),
                            **common,
                        )
                    else:
                        result = service.record_self_review_findings(
                            findings=req["findings"],
                            predecessor_digests=req.get("predecessor_digests"),
                            **common,
                        )
                elif args.action == "invalidate":
                    if not args.run_id or not args.revised_stage or not args.reason:
                        raise CodeSenseiError("invalid_cli", "staged-workflow invalidate requires --run-id, --revised-stage, and --reason.", exit_code=2)
                    result = service.invalidate_staged_dependents(run_id=args.run_id, revised_stage=args.revised_stage, reason=args.reason)
                elif args.action == "status":
                    if not args.run_id:
                        raise CodeSenseiError("invalid_cli", "staged-workflow status requires --run-id.", exit_code=2)
                    result = service.staged_workflow_status(run_id=args.run_id)
                elif args.action == "run":
                    from .staged_workflow import STAGE_CONFIG_SCHEMA
                    if not all((args.repository, args.base_commit, args.task, args.run_id, args.key)):
                        raise CodeSenseiError(
                            "invalid_cli",
                            "staged-workflow run requires --repository, --base-commit, --task, --run-id, and --key.",
                            exit_code=2,
                        )
                    avail = _available_routes(args.available_routes)
                    result = service.run_staged_workflow(
                        repository=args.repository,
                        base_commit=args.base_commit,
                        config=load_json(args.config) if args.config else {"schema": STAGE_CONFIG_SCHEMA},
                        task=load_json(args.task),
                        run_id=args.run_id,
                        operation_key=args.key,
                        max_repairs=args.max_repairs,
                        worktree_output=args.worktree_output,
                        available_routes=avail,
                        sanitization_mode=args.sanitization_mode,
                        invocation=_stage_invocation(args),
                        overlay=args.overlay,
                        base_run_id=args.base_run_id,
                        build_receipt=load_json(args.build_receipt) if args.build_receipt else None,
                        authority_digest=args.authority_digest,
                        sensei_dir=effective_sensei_root,
                        workspace_run_namespace=args.workspace_namespace,
                    )
                elif args.action == "reconcile":
                    from .staged_workflow import STAGE_CONFIG_SCHEMA
                    required = ("task", "repository", "base_commit", "run_id", "key")
                    missing = [name for name in required if not getattr(args, name)]
                    if missing:
                        raise CodeSenseiError("invalid_cli", f"staged-workflow reconcile missing required argument(s): {', '.join(missing)}.", exit_code=2)
                    avail = _available_routes(args.available_routes)
                    result = service.reconcile_staged_workflow(
                        run_id=args.run_id,
                        repository=args.repository,
                        base_commit=args.base_commit,
                        config=load_json(args.config) if args.config else {"schema": STAGE_CONFIG_SCHEMA},
                        task=load_json(args.task),
                        operation_key=args.key,
                        max_repairs=args.max_repairs,
                        worktree_output=args.worktree_output,
                        available_routes=avail,
                        sanitization_mode=args.sanitization_mode,
                        invocation=_stage_invocation(args),
                        overlay=args.overlay,
                        build_receipt=load_json(args.build_receipt) if args.build_receipt else None,
                        authority_digest=args.authority_digest,
                        sensei_dir=effective_sensei_root,
                        workspace_run_namespace=args.workspace_namespace,
                    )
                elif args.action == "replay":
                    if not args.run_id:
                        raise CodeSenseiError("invalid_cli", "staged-workflow replay requires --run-id.", exit_code=2)
                    if args.build_receipt:
                        raise CodeSenseiError("invalid_cli", "--build-receipt is not supported for staged-workflow replay.", exit_code=2)
                    result = service.replay_staged_workflow(run_id=args.run_id)
                else:
                    raise CodeSenseiError("invalid_cli", f"Unsupported staged-workflow action: {args.action!r}.", exit_code=2)
            elif cmd == "candidate-receipt":
                result = service.candidate_receipt(repository=args.repository, candidate=load_json(args.candidate),
                                                   run_id=args.run_id, local_review_digest=args.local_review_digest)
            elif cmd == "build-receipt":
                if args.action == "record":
                    if not args.request:
                        raise CodeSenseiError("invalid_cli", "build-receipt --action record requires --request.")
                    result = service.record_build_receipt(load_json(args.request))
                elif args.action == "read":
                    result = service.read_build_receipt(operation_id=args.operation_id, receipt_id=args.receipt_id)
                else:
                    raise CodeSenseiError("invalid_cli", "Unsupported build-receipt action.")
            elif cmd == "delivery-integrity":
                if args.action == "reconcile":
                    required = ("operation_key", "repository", "contract", "candidate", "observed_operations", "observed_checks", "claims")
                    missing = [name for name in required if not getattr(args, name)]
                    if missing:
                        raise CodeSenseiError("invalid_cli", f"delivery-integrity reconcile missing required argument(s): {', '.join(missing)}.")
                    result = service.reconcile_delivery_integrity(
                        contract=load_json(args.contract),
                        candidate=load_json(args.candidate),
                        observed_operations=load_json_list(args.observed_operations),
                        observed_checks=load_json_list(args.observed_checks),
                        claims=load_json(args.claims),
                        operation_key=args.operation_key,
                        repository=args.repository,
                        build_receipt=load_json(args.build_receipt) if args.build_receipt else None,
                        candidate_receipt=load_json(args.candidate_receipt) if args.candidate_receipt else None,
                    )
                elif args.action == "inspect":
                    if not args.operation_key:
                        raise CodeSenseiError("invalid_cli", "delivery-integrity inspect requires --operation-key.")
                    result = service.inspect_delivery_integrity(operation_key=args.operation_key)
                elif args.action == "handoff":
                    if not args.receipt or not args.task_revision:
                        raise CodeSenseiError("invalid_cli", "delivery-integrity handoff requires --receipt and --task-revision.")
                    result = service.build_candidate_handoff(
                        integrity_receipt=load_json(args.receipt),
                        task_revision=args.task_revision,
                        plan_revision=args.plan_revision,
                        build_receipt=load_json(args.build_receipt) if args.build_receipt else None,
                        outstanding_gaps=tuple(args.gaps or ()),
                    )
                elif args.action == "inspect-handoff":
                    if not args.digest:
                        raise CodeSenseiError("invalid_cli", "delivery-integrity inspect-handoff requires --digest.")
                    result = service.inspect_candidate_handoff(handoff_digest=args.digest)
                else:
                    raise CodeSenseiError("invalid_cli", "Unsupported delivery-integrity action.")
            elif cmd == "handoff-run":
                result = service.configured_handoff(
                    phase=args.phase, key=args.key, artifact_sha256=args.artifact_sha256,
                    manifest=args.manifest, campaign_sha256=args.campaign_sha256, trust_policy=args.trust_policy,
                    evidence_root=args.evidence_root, destinations=args.destinations, producer=args.producer,
                    consumer=args.consumer, producer_context=args.producer_context, consumer_context=args.consumer_context,
                    source=args.source, dist=args.dist)
            elif cmd == "handoff-status":
                result = service.configured_handoff_status(args.campaign_id)
            elif cmd == "capabilities": result = service.capabilities(args.run_id, mode=args.mode)
            elif cmd == "publish-intent": result = service.publish_intent(args.run_id)
            elif cmd == "publish": result = service.publish(args.run_id, intent_digest=args.intent_digest, **mutation)
            elif cmd == "export": result = service.export(args.run_id, output=args.output)
            elif cmd == "doctor": result = service.doctor(profile_id=args.profile_id, workspace=args.workspace, git_common_dir=args.git_common_dir)
            elif cmd == "events":
                result = service.events(args.run_id, after_seq=args.after_seq)
                if args.jsonl:
                    for event in result: print(canonical_bytes(event).decode())
                    return 0
                result = {"run_id": args.run_id, "events": result}
            else: raise CodeSenseiError("invalid_command", "Unsupported command.")
        output = envelope(cmd, data=result, operation_key=getattr(args, "key", None))
        if cmd == "provider-operation" and args.include_reservation:
            output["extensions"]["code-sensei:reservation-v1"] = reservation
        if cmd == "doctor":
            output["next_actions"] = result.get("next_actions", [])
        if json_output: print(canonical_bytes(output).decode())
        elif cmd == "providers":
            if not result["providers"]:
                print("No configured providers.")
            for provider in result["providers"]:
                print(f"{provider['provider']}  {provider['model']}")
        elif cmd == "provider-budget" and "capacity" in result:
            from .local_provider_runtime import capacity_shortfalls

            cap, source = result["capacity"], result["source"]
            print(f"{result['provider']}  {result['profile']}  {result['effective_timeout_ceiling_seconds']}s maximum")
            print(f"{source['read_paths']} references, {source['writable_paths']} writable paths, "
                  f"{result['prompt_bytes']} prompt bytes")
            for phase in ("original", "projected"):
                sizes = source[phase]
                print(f"{sizes['snapshot_bytes']} {phase} source bytes, "
                      f"{sizes['largest_snapshot_bytes']} bytes in the largest {phase} file")
            print(f"The selected response requires {cap['required_proposal_bytes']} canonical proposal bytes. "
                  f"The local ceiling is {cap['proposal_ceiling_bytes']} bytes.")
            for key, actual, required in capacity_shortfalls(result["limits"], cap):
                print(f"Blocked by {key}={actual}. Requires at least {required}.")
            print("No submission made. Actual response size and provider context fit remain unknown.")
        elif cmd == "doctor":
            print("doctor: production dispatch blocked")
            for requirement in result.get("blocker_details", []):
                print(requirement["code"] + ": " + requirement.get("requirement", requirement.get("limitation", "")))
        else: print(f"{cmd}: {result.get('state', 'completed')}" + (f" ({result['run_id']})" if "run_id" in result else ""))
        if cmd == "provider-budget" and result.get("capacity", {}).get("blocking_limits"):
            return 3
        if cmd == "staged-workflow" and args.action in {"run", "reconcile"} and not result.get("verified_pass"):
            return 3
        if cmd in {"run", "provider-operation", "supervised-pilot-run", "start", "advance", "retry", "resume", "cancel", "reconcile",
                   "verify", "publish", "handoff-rehearse", "candidate-receipt", "handoff-run"}:
            if result.get("state") == "cancel_pending": return 6
            if result.get("state") == "blocked":
                return 5 if any(b.get("effect_outcome") == "uncertain" for b in result.get("blockers", [])) else 3
            if result.get("state") == "failed": return 1
        return 0
    except CodeSenseiError as exc:
        if json_output: print(canonical_bytes(envelope(args.command if args else "unknown", operation_key=getattr(args, "key", None), error=exc)).decode())
        else: print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, sqlite3.Error):
        exc = CodeSenseiError("local_operation_failed", "The local operation could not complete; preserve state and inspect prerequisites.", exit_code=70)
        if json_output: print(canonical_bytes(envelope(args.command if args else "unknown", error=exc)).decode())
        else: print(exc.message, file=sys.stderr)
        return 70
