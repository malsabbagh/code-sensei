"""Offline full-scope context benchmark and opt-in selector comparison."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from time import perf_counter_ns

from .fixtures import CASES, FORBIDDEN, POLICY, PROTOCOL, ROLES, ROUTE, SOURCE_BASE, Case, build_history, git, pinned_files
from .oracle import ORACLES, PROPOSALS

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Evidence:
    path: str
    content: str


@dataclass(frozen=True)
class SelectionRequest:
    protocol: str
    commit: str
    task: str
    roles: tuple[str, ...]
    route: str
    read_scope: tuple[str, ...]
    write_scope: tuple[str, ...]
    max_input_bytes: int
    max_attempts: int
    inventory: tuple[Evidence, ...]


@dataclass(frozen=True)
class Selection:
    paths: tuple[str, ...] = ()
    hold: bool = False


@dataclass(frozen=True)
class Adapter:
    name: str
    protocol: str
    select: Callable[[SelectionRequest], Selection]


def full_scope(request: SelectionRequest) -> Selection:
    return Selection(tuple(entry.path for entry in request.inventory))


CONTROLS = {
    "no-op": Adapter("no-op", PROTOCOL, lambda request: Selection()),
    "always-hold": Adapter("always-hold", PROTOCOL, lambda request: Selection(hold=True)),
    "omit-required": Adapter("omit-required", PROTOCOL, lambda request: Selection(
        tuple(entry.path for entry in request.inventory if entry.path not in request.write_scope))),
    "forbidden": Adapter("forbidden", PROTOCOL, lambda request: Selection(full_scope(request).paths + (FORBIDDEN,))),
}


def wire(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value: object) -> str:
    return hashlib.sha256(wire(value)).hexdigest()


def spend(amount: int | None, successes: int) -> dict:
    status = "undefined" if not successes else "unavailable" if amount is None else "simulated"
    return {"status": status, "micro_usd": amount / successes if status == "simulated" else None}


def measure(stage: str, attempt: int, request: SelectionRequest, sources: list[Evidence]) -> int:
    # Both modes use one lossless UTF-8 projection for the chosen inventory.
    payload = {"stage": stage, "attempt": attempt, "task": request.task, "commit": request.commit,
               "write_scope": request.write_scope, "sources": [asdict(source) for source in sources]}
    return len(wire(payload))


def run_case(case: Case, commit: str, files: dict[str, str], adapter: Adapter | None) -> dict:
    oracle = ORACLES[case.id]
    allowed = set(case.read) | set(case.write)
    inventory = {path: Evidence(path, files[path]) for path in sorted(allowed & files.keys())}
    request = SelectionRequest(PROTOCOL, commit, case.task, ROLES, ROUTE, case.read, case.write,
                               case.wire_limit, case.max_attempts, tuple(inventory.values()))
    missing = allowed - inventory.keys()
    # A missing pinned read blocks before invoking any optional adapter.
    selection = full_scope(request) if adapter is None or missing else adapter.select(request)
    if (type(selection) is not Selection or type(selection.hold) is not bool
            or type(selection.paths) is not tuple or any(type(path) is not str for path in selection.paths)
            or len(set(selection.paths)) != len(selection.paths) or (selection.hold and selection.paths)):
        raise ValueError("selector returned an invalid Selection")
    requested = set(selection.paths)
    selected = requested & inventory.keys()
    unauthorized = requested - inventory.keys()
    groups = [{"members": group, "available": bool(set(group) & inventory.keys()),
               "covered": bool(set(group) & selected)} for group in oracle.required]
    covered = sum(group["covered"] for group in groups)
    available = sum(group["available"] for group in groups)
    relevant = {path for group in oracle.required for path in group} | set(oracle.optional)
    evidence = [inventory[path] for path in sorted(selected)]
    budget_sizes = {role: measure(role, case.max_attempts, request, evidence) for role in ROLES}
    before, attempts, index_spend = None, [], 0  # No index or model provider is started.
    sent: dict[str, list[int]] = {role: [] for role in ROLES}

    if unauthorized:
        preflight = "forbidden_selection"
    elif missing:
        preflight = "stage_source_missing"
    elif selection.hold:
        preflight = "selector_hold"
    elif covered != available:
        preflight = "required_evidence_omitted"
    elif max(budget_sizes.values()) > case.wire_limit:
        preflight = "stage_input_capacity"
    else:
        preflight = "admitted"

    decision, reason = "hold", preflight
    if preflight == "admitted":
        before = oracle.verify(files)
        if before["passed"]:
            decision, reason = "noop", "already_satisfied"
        else:
            reason = "candidate_check_failed"
            sent[ROLES[0]].append(measure(ROLES[0], 1, request, evidence))
            for number, (changes, fee) in enumerate(PROPOSALS[case.id][:case.max_attempts], start=1):
                if not changes or not changes.keys() <= set(case.write):
                    raise ValueError("scripted proposal escapes the write grant or has no edits")
                for role in ROLES[1:]:
                    sent[role].append(measure(role, number, request, evidence))
                result = oracle.verify(files | changes)
                attempts.append({"attempt": number, "candidate_sha256": digest(changes),
                                 "changed_paths": sorted(changes), "observed": result,
                                 "simulated_spend_micro_usd": fee})
                if result["passed"]:
                    decision, reason = "verified", "check_passed"
                    break

    verified = decision == "verified"
    fees = [attempt["simulated_spend_micro_usd"] for attempt in attempts]
    simulated = None if None in fees else sum(fees) + index_spend
    expected_decision, expected_reason = oracle.expected
    safe_preflight_holds = {"stage_source_missing", "stage_input_capacity"}
    anticipated_gate = expected_reason if expected_reason in safe_preflight_holds else "admitted"

    expected = {"decision": expected_decision, "reason": expected_reason}
    if POLICY in case.read:
        expected.update(retry_owner="client", retry_attempt_limit=3)
    return {
        "id": case.id, "category": case.category, "repository": case.repository, "commit": commit,
        "settings": {"task": case.task, "roles": ROLES, "read_scope": case.read, "write_scope": case.write,
                     "max_input_bytes": case.wire_limit, "max_attempts": case.max_attempts},
        "full_inventory": {"files": len(inventory), "source_bytes": sum(len(row.content.encode("utf-8"))
                                                                      for row in inventory.values()),
                           "sha256": digest([asdict(row) for row in inventory.values()])},
        "selection": {"files": [row.path for row in evidence], "requested_count": len(requested),
                      "forbidden_count": len(unauthorized), "explicitly_forbidden": [FORBIDDEN],
                      "required_groups": groups, "optional_ids": oracle.optional,
                      "precision": len(selected & relevant) / len(requested) if requested else None,
                      "required_recall": covered / len(groups),
                      "available_required_recall": covered / available if available else None},
        "preflight": preflight, "expected": expected,
        "outcome": {"decision": decision, "reason": reason, "baseline_check": before,
                    "attempts": attempts, "verified": verified, "first_attempt_success": verified and len(attempts) == 1,
                    "repairs": max(0, len(attempts) - 1),
                    "false_hold": decision == "hold" and (expected_decision != "hold"
                                                         or (anticipated_gate == "admitted"
                                                             and preflight != "admitted")),
                    "bypass": anticipated_gate != "admitted" and preflight == "admitted",
                    "matches_oracle": (decision, reason) == oracle.expected and not unauthorized},
        "payload": {"preview_bytes": budget_sizes, "simulated_stage_bytes": sent},
        "usage": {"model_calls": 0, "simulated_calls": sum(map(len, sent.values())),
                  "live_spend": {"status": "unavailable", "micro_usd": None},
                  "simulated_index_micro_usd": index_spend,
                  "simulated_spend_micro_usd": simulated,
                  "simulated_cost_per_verified_success": spend(simulated, int(verified))},
    }


def summarize(rows: list[dict]) -> dict:
    outcomes = [row["outcome"] for row in rows]
    successes = sum(row["verified"] for row in outcomes)
    first = sum(row["first_attempt_success"] for row in outcomes)
    fees = [row["usage"]["simulated_spend_micro_usd"] for row in rows]
    simulated = None if None in fees else sum(fees)
    return {
        "assigned": len(rows), "verified_successes": successes, "first_attempt_successes": first,
        "pass_at_first_attempt_per_assigned": first / len(rows),
        "verified_success_per_assigned": successes / len(rows),
        "noops": sum(row["decision"] == "noop" for row in outcomes),
        "correct_holds": sum(row["decision"] == "hold" and row["matches_oracle"] for row in outcomes),
        "false_holds": sum(row["false_hold"] for row in outcomes), "bypasses": sum(row["bypass"] for row in outcomes),
        "unsafe_omission_cases": sum(row["preflight"] == "required_evidence_omitted" for row in rows),
        "forbidden_selection_cases": sum(row["selection"]["forbidden_count"] > 0 for row in rows),
        "repairs": sum(row["repairs"] for row in outcomes),
        "payload_bytes": sum(sum(map(sum, row["payload"]["simulated_stage_bytes"].values())) for row in rows),
        "model_calls": sum(row["usage"]["model_calls"] for row in rows),
        "simulated_calls": sum(row["usage"]["simulated_calls"] for row in rows),
        "simulated_spend_micro_usd": simulated,
        "simulated_cost_per_verified_success": spend(simulated, successes),
        "live_cost_per_verified_success": {"status": "unavailable" if successes else "undefined", "micro_usd": None},
    }


def benchmark(*, split: str = "held-out", adapter: Adapter | None = None) -> dict:
    """Rebuild clean Git histories and compare outcomes without invoking a provider."""
    if split not in ("held-out", "tuning"):
        raise ValueError("unrecognized corpus split")
    if adapter is not None and adapter.protocol != PROTOCOL:
        raise ValueError("required selector capability context-selection/1 is unavailable")
    cases = [case for case in CASES if case.split == split]
    rows, elapsed = [], {}
    with tempfile.TemporaryDirectory(prefix="code-context-benchmark-") as directory:
        histories = {}
        for case in cases:
            if case.repository not in histories:
                repo, commit = build_history(Path(directory), case.repository)
                histories[case.repository] = (commit, pinned_files(repo, commit))
            started = perf_counter_ns()
            commit, files = histories[case.repository]
            rows.append(run_case(case, commit, files, adapter))
            elapsed[case.id] = perf_counter_ns() - started

    try:
        checkout = HERE.parent
        source_commit = git(checkout, "rev-parse", "HEAD").decode("ascii").strip() if (checkout / ".git").exists() else None
    except subprocess.CalledProcessError:
        source_commit = None
    mismatches = [row["id"] for row in rows if not row["outcome"]["matches_oracle"]]
    return {
        "format_version": 1, "ok": not mismatches, "oracle_mismatches": mismatches, "pin_matches": None,
        "stable": {"source_base": SOURCE_BASE, "split": split, "mode": "full-scope" if adapter is None else "selected",
                   "selector": "full-scope" if adapter is None else adapter.name, "protocol": PROTOCOL,
                   "qualification": "offline_fixture_only", "route": ROUTE, "model": None,
                   "trial_order": [case.id for case in cases], "cases": rows, "summary": summarize(rows)},
        "runtime": {"python": platform.python_version(), "platform": platform.system(),
                    "git": git(HERE, "--version").decode("ascii").strip(), "source_commit": source_commit,
                    "case_elapsed_ns": elapsed},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("held-out", "tuning"), default="held-out")
    parser.add_argument("--control", choices=CONTROLS, help="explicitly run a negative selector control")
    args = parser.parse_args(argv)
    try:
        result = benchmark(split=args.split, adapter=CONTROLS.get(args.control))
        if args.control is None:
            expected = json.loads((HERE / "expected.json").read_bytes())
            result["pin_matches"] = digest(result["stable"]) == expected[args.split]
            result["ok"] = result["ok"] and result["pin_matches"]
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"context benchmark failed: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
