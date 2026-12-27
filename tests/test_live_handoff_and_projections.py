"""Offline qualification tests for #74, #75, and #83.

Covers:
- #74: 0.9.5 wheel/SHA-256 + diff_inventory_v1 capability pre-check; canonical
  diff inventory comparison on real Git diffs (add, modify, whole-file text
  deletion, U+2028, spaces, Unicode filenames); #772 sensei.review.request/1.0
  and sensei.review/1.0 import, replay, and strict refusal on mismatch,
  partial coverage, empty-but-unverified/held/resumable/paused, swapped
  receipt, and same-version wrong wheel with zero review calls.
- #75: Closed Draft 2020-12 projections for sensei.task/1.0 and
  sensei.result/1.0; explicit awaiting_candidate_freeze vs execution_unknown;
  publication: null; explicit qualified live route selection alongside
  fixture mode while refusing unavailable/excluded/unqualified routes without
  substitution.
- #83: Explicit qualified live-profile freeze & settlement in
  manager_handoff.py (preserving default synthetic-fixture mode); lost acks
  before/after import; identical replay; rejected/partial/held review;
  swapped receipt; stale checkout; conflicting settlement; and Manager
  consumer contract showing checkpoint unblocks inspection, failed review
  blocks acceptance, and pass still requires QA for delivery readiness.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from code_sensei.api import RunService
from code_sensei.errors import CodeSenseiError
from code_sensei.integrations.review_envelope_import import (
    INVENTORY_CAPABILITY,
    REQUEST_ENVELOPE_SCHEMA,
    RESULT_ENVELOPE_SCHEMA,
    import_review_envelope,
    load_review_envelope_schemas,
    read_review_import,
    read_review_originals,
    validate_canonical_diff_inventory,
    verify_review_artifact_and_capability,
)
from code_sensei.integrations.review_install import PAYLOAD_SHA256, RELEASE, WHEEL_SHA256
from code_sensei.integrations.reviewsensei import validate_review_documents
from code_sensei.manager_handoff import live_handoff, reader_policy, validate_live_profile
from code_sensei.protocol_projections import (
    CHECKPOINT_SCHEMA,
    RESULT_SCHEMA,
    TASK_SCHEMA,
    project_provider_checkpoint,
    select_qualified_route,
)
from code_sensei.validation import canonical_bytes, digest, loads
from test_local_provider_adapters import configuration

BEFORE = "def add(a, b):\n    return a - b\n"
AFTER = "def add(a, b):\n    return a + b\n"
POLICY_SHA = "2" * 64
CONTEXT_SHA = "3" * 64
PRODUCER_REV = "4" * 40

PROVIDER = r"""
import json
from pathlib import Path
import sys

packet = json.loads(sys.stdin.buffer.read().splitlines()[-1])
with Path(sys.argv[1]).open("a") as marker:
    marker.write(packet["bundle_digest"] + "\n")
result = Path(sys.argv[sys.argv.index("--output-last-message") + 1])
result.write_text(json.dumps({"bundle_digest": packet["bundle_digest"],
                              "changes": {"arithmetic.py": "def add(a, b):\n    return a + b\n"}}))
result.chmod(0o600)
print('{"type":"thread.started","thread_id":"live-handoff-test"}')
print('{"type":"turn.completed","usage":{"input_tokens":3}}')
"""


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical_sha(value: object) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    return _sha(raw)


def _capabilities(*, version=RELEASE, wheel=WHEEL_SHA256, payload=PAYLOAD_SHA256, caps=None):
    return {
        "version": version,
        "wheel_sha256": wheel,
        "payload_sha256": payload,
        "capabilities": [INVENTORY_CAPABILITY] if caps is None else list(caps),
    }


def _live_profile(*, code_provider="codex", code_model="synthetic-model", review_provider="openrouter",
                  review_model="test-review-model", wheel=WHEEL_SHA256, excluded=None):
    profile = {
        "schema": "code-sensei.live-handoff-profile/1",
        "qualification": "live_configured",
        "code_provider": code_provider,
        "code_model": code_model,
        "review_provider": review_provider,
        "review_model": review_model,
        "review_wheel_sha256": wheel,
        "review_policy_sha256": POLICY_SHA,
        "controller_submissions": 1,
    }
    if excluded is not None:
        profile["excluded_providers"] = list(excluded)
    return profile


def _make_envelope_bundle(
    *,
    base_sha,
    head_sha,
    raw_diff,
    inventory,
    provider="openrouter",
    model="test-review-model",
    mode="live",
    policy_sha256=POLICY_SHA,
    coverage_complete=True,
    covered_paths=None,
    covered_hunks=None,
    findings=None,
    exit_code=0,
    ver_status="verified",
    verdict="approved",
    obligations=None,
    publication_status="not_requested",
    effect_certainty="none",
    recovery_state="none",
    review_status="complete",
    outcome_status="reviewed",
    stage_summary=None,
    unselected_blocking=False,
    unselected_human=False,
):
    paths = list(inventory["paths"])
    hunks = list(inventory["hunks"])
    req_env = {
        "schema": REQUEST_ENVELOPE_SCHEMA,
        "request_id": "req-1",
        "candidate": {
            "base_sha": base_sha,
            "merge_base_sha": base_sha,
            "head_sha": head_sha,
            "diff_sha256": _sha(raw_diff),
        },
        "generation_profile": "git-diff-binary-v1",
        "inventory": deepcopy(inventory),
        "requested_categories": ["correctness"],
        "qualified_route": {
            "provider": provider,
            "model": model,
            "stage": "typed-correctness-v1",
            "mode": mode,
        },
        "policy_sha256": policy_sha256,
        "budget": {"max_calls": 1, "max_retries": 0, "timeout_seconds": 120},
        "task_context_sha256": CONTEXT_SHA,
    }
    cov_paths = paths if covered_paths is None else list(covered_paths)
    cov_hunks = len(hunks) if covered_hunks is None else covered_hunks
    findings_list = [] if findings is None else deepcopy(findings)
    unresolved = sum(
        1 for item in findings_list
        if item["blocking"] is True and item["status"] not in {"resolved", "overridden", "disproven"}
    )
    native_coverage = {
        "schema_version": "1.0",
        "enumeration_complete": coverage_complete,
        "fully_reviewed": coverage_complete,
        "enumerated_paths": cov_paths,
        "files": [{"path": p, "outcome": "reviewed"} for p in cov_paths],
        "hunks": [{"index": h["index"], "path": h["path"], "outcome": "reviewed"} for h in hunks[:cov_hunks]],
    }
    result_doc = {
        "summary": "Checked.",
        "comments": [],
        "provider": provider,
        "model": model,
        "review_status": review_status,
        "evidence_policy": "confirmed",
        "coverage": native_coverage,
        "review_verdict": {
            "schema_version": "1.0",
            "policy_digest": policy_sha256,
            "selected_admission": "",
            "selected_comments_sha256": _sha(b"[]"),
            "unselected_blocking_defect": unselected_blocking,
            "unselected_human_decision": unselected_human,
        },
    }
    outcome_doc = {
        "schema_version": "1.0",
        "status": outcome_status,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "stage_summary": {"typed-correctness-v1": "complete"} if stage_summary is None else stage_summary,
        "diagnostic": None,
        "provider_calls": 1,
        "retry_attempts": 0,
        "structural_retries": 0,
        "prompt_bytes": 128,
        "response_bytes": 64,
        "elapsed_ms": 10,
    }
    result_bytes = canonical_bytes(result_doc)
    outcome_bytes = canonical_bytes(outcome_doc)
    res_env = {
        "schema": RESULT_ENVELOPE_SCHEMA,
        "request_sha256": _canonical_sha(req_env),
        "candidate": deepcopy(req_env["candidate"]),
        "policy_sha256": policy_sha256,
        "inventory_sha256": _canonical_sha(inventory),
        "result_sha256": _sha(result_bytes),
        "outcome_sha256": _sha(outcome_bytes),
        "exit_code": exit_code,
        "coverage_complete": coverage_complete,
        "covered_paths": cov_paths,
        "covered_hunks": cov_hunks,
        "findings": findings_list,
        "verification": {
            "status": ver_status,
            "decisions_sha256": _canonical_sha([]),
            "unresolved_blocking": unresolved,
        },
        "verdict": verdict,
        "obligations": [] if obligations is None else list(obligations),
        "publication_status": publication_status,
        "effect_certainty": effect_certainty,
        "recovery_state": recovery_state,
    }
    return {
        "request_envelope": req_env,
        "result_envelope": res_env,
        "raw_diff": raw_diff,
        "result_bytes": result_bytes,
        "outcome_bytes": outcome_bytes,
        "wheel_sha256": WHEEL_SHA256,
        "capabilities": _capabilities(),
    }


def _git_run(repo: Path, env: dict[str, str], *args: str, raw: bool = False):
    out = subprocess.run(
        [
            "git",
            "-c", "core.hooksPath=/dev/null",
            "-c", "core.autocrlf=false",
            "-c", "core.precomposeunicode=true",
            "-c", "core.quotePath=true",
            "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid",
            "-C", str(repo),
            *args,
        ],
        capture_output=True,
        check=True,
        env=env,
        timeout=15,
    ).stdout
    return out if raw else out.decode("utf-8").strip()


class ReviewEnvelopeImportTests(unittest.TestCase):
    """#74 offline wheel/capability/inventory/envelope import qualification."""

    def test_cli_reports_oversized_diff_before_receipt_validation(self):
        from code_sensei.validation import MAX_DOCUMENT_BYTES
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            document = root / "empty.json"
            document.write_bytes(b"{}")
            diff = root / "diff"
            with diff.open("wb") as file:
                file.truncate(8 * MAX_DOCUMENT_BYTES + 1)
            run = subprocess.run([sys.executable, "-m", "code_sensei", "--json", "review-envelope-import",
                "--request", str(document), "--result", str(document), "--diff", str(diff), "--result-bytes", str(document),
                "--outcome-bytes", str(document), "--wheel-sha256", WHEEL_SHA256], capture_output=True, timeout=15)
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(json.loads(run.stdout)["errors"][0]["code"], "document_too_large")

    def test_capability_precheck_refuses_wrong_wheel_and_missing_operation(self):
        ok = verify_review_artifact_and_capability(_capabilities())
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["capability"], INVENTORY_CAPABILITY)
        for bad, code in (
            (_capabilities(version="0.9.4"), "review_release_unsupported"),
            (_capabilities(caps=[]), "review_inventory_unavailable"),
            (_capabilities(wheel="0" * 64), "review_artifact_mismatch"),
            (_capabilities(wheel=None), "review_artifact_mismatch"),
            (_capabilities(payload="1" * 64), "review_artifact_mismatch"),
        ):
            with self.subTest(bad=bad), self.assertRaises(CodeSenseiError) as err:
                verify_review_artifact_and_capability(bad)
            self.assertEqual(err.exception.code, code)
            self.assertEqual(err.exception.effect_outcome, "not_sent")

    def test_canonical_diff_inventory_covers_add_modify_delete_u2028_space_unicode(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1")
            _git_run(repo, env, "init", "-b", "main", "--object-format=sha1")
            (repo / "retired.txt").write_bytes(b"removed\n")
            (repo / "zeta.py").write_bytes(b"before\n" + b"middle\n" * 12 + b"old\n")
            _git_run(repo, env, "add", ".")
            _git_run(repo, env, "commit", "-m", "baseline")
            (repo / "retired.txt").unlink()
            (repo / "with space.txt").write_bytes(b"@@ -0,0 +1 @@\ndiff --git a/f b/f\n--- literal\n+++ markers\n")
            (repo / "café.txt").write_bytes("Value\u2028separator\n".encode("utf-8"))
            (repo / "zeta.py").write_bytes(b"after\n" + b"middle\n" * 12 + b"new\n")
            _git_run(repo, env, "add", "-A")
            _git_run(repo, env, "commit", "-m", "freeze")
            diff = _git_run(repo, env, "diff", "--binary", "--no-renames", "--no-ext-diff", "--no-textconv", "HEAD^", "HEAD", raw=True)
            base_sha = _git_run(repo, env, "rev-parse", "HEAD^")
            head_sha = _git_run(repo, env, "rev-parse", "HEAD")

        paths = ["café.txt", "retired.txt", "with space.txt", "zeta.py"]
        hunks = [{"index": n, "path": p} for n, p in enumerate(paths + ["zeta.py"], start=1)]
        inventory = {"schema_version": "1.0", "diff_sha256": _sha(diff), "paths": paths, "hunks": hunks}
        validate_canonical_diff_inventory(diff, inventory)

        # Positive #772 import with zero subprocesses (not_requested + none).
        bundle = _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory)
        with patch("subprocess.Popen", side_effect=AssertionError("zero review calls allowed")):
            imported = import_review_envelope(**bundle)
            replayed = import_review_envelope(**bundle)
        self.assertTrue(imported["accepted"])
        self.assertEqual(imported["publication_status"], "not_requested")
        self.assertEqual(imported["effect_certainty"], "none")
        self.assertTrue(imported["zero_inference"])
        self.assertEqual(imported["reviews_started"], 0)
        self.assertEqual(imported["covered_paths"], paths)
        self.assertEqual(imported["covered_hunks"], 5)
        self.assertEqual(imported, replayed)

        # Positive #772 import with unpublished + confirmed.
        unpublished_bundle = _make_envelope_bundle(
            base_sha=base_sha,
            head_sha=head_sha,
            raw_diff=diff,
            inventory=inventory,
            publication_status="unpublished",
            effect_certainty="confirmed",
        )
        with patch("subprocess.Popen", side_effect=AssertionError("zero review calls allowed")):
            unpublished_imported = import_review_envelope(**unpublished_bundle)
        self.assertTrue(unpublished_imported["accepted"])
        self.assertEqual(unpublished_imported["publication_status"], "unpublished")
        self.assertEqual(unpublished_imported["effect_certainty"], "confirmed")

        # Idempotent storage and conflict refusal.
        with tempfile.TemporaryDirectory() as state_tmp:
            with RunService(Path(state_tmp) / "state") as svc:
                stored = svc.import_review_envelope(**bundle, import_key="imp-1")
                self.assertEqual(svc.import_review_envelope(**bundle, import_key="imp-1"), stored)
                self.assertEqual(read_review_import(svc._store, import_key="imp-1"), stored)
                # Keep literal bytes, including JSON whitespace; keyed import is not issuer provenance.
                req_bytes = (json.dumps(bundle["request_envelope"], indent=2) + "\n").encode()
                env_bytes = (json.dumps(bundle["result_envelope"], indent=4) + "\n").encode()
                pretty = svc.import_review_envelope(**bundle, import_key="pretty",
                    request_envelope_bytes=req_bytes, result_envelope_bytes=env_bytes)
                self.assertEqual(pretty, stored)
                with patch.object(svc._store, "setting", wraps=svc._store.setting) as lookup:
                    originals = read_review_originals(svc._store, import_key="pretty")
                    lookup.assert_called_once()
                self.assertEqual(originals, (stored, {
                    "request_envelope": req_bytes, "result_envelope": env_bytes, "diff": diff,
                    "result": bundle["result_bytes"], "outcome": bundle["outcome_bytes"]}))
                # Dict-only readback must not downgrade or overwrite an existing originals pointer.
                self.assertEqual(svc.import_review_envelope(**bundle, import_key="pretty"), pretty)
                self.assertEqual(read_review_originals(svc._store, import_key="pretty")[1]["result_envelope"], env_bytes)
                # Restore immediately: model an unavailable original in this disposable private fixture.
                target = svc._store.blob_root / _sha(env_bytes)
                unavailable = Path(state_tmp) / "offline-original"
                target.rename(unavailable)
                try:
                    for readback in (
                        lambda: svc.import_review_envelope(**bundle, import_key="pretty"),
                        lambda: svc.import_review_envelope(**bundle, import_key="pretty",
                            request_envelope_bytes=req_bytes, result_envelope_bytes=env_bytes),
                        lambda: read_review_originals(svc._store, import_key="pretty"),
                    ):
                        with self.assertRaises(CodeSenseiError) as lost:
                            readback()
                        self.assertEqual(lost.exception.code, "review_evidence_missing")
                finally:
                    unavailable.rename(target)
                for single_key in ("request_envelope_bytes", "result_envelope_bytes"):
                    with self.subTest(single_key=single_key):
                        with self.assertRaises(CodeSenseiError) as partial:
                            svc.import_review_envelope(**bundle, import_key="half", **{single_key: req_bytes})
                        self.assertEqual(partial.exception.code, "invalid_request")
                with self.assertRaises(CodeSenseiError) as absent:
                    read_review_originals(svc._store, import_key="half")
                self.assertEqual(absent.exception.code, "review_import_unobserved")
                # Dict-only projections stay readable; replays never synthesize missing historical bytes.
                with self.assertRaises(CodeSenseiError) as upgrade:
                    svc.import_review_envelope(**bundle, import_key="imp-1",
                        request_envelope_bytes=req_bytes, result_envelope_bytes=env_bytes)
                self.assertEqual(upgrade.exception.code, "review_import_conflict")
                self.assertEqual(read_review_import(svc._store, import_key="imp-1"), stored)
                self.assertEqual(svc.import_review_envelope(**bundle, import_key="imp-1"), stored)
                with self.assertRaises(CodeSenseiError) as historical:
                    read_review_originals(svc._store, import_key="imp-1")
                self.assertEqual(historical.exception.code, "review_evidence_missing")
                for raw in (req_bytes, env_bytes, diff, bundle["result_bytes"], bundle["outcome_bytes"]):
                    self.assertEqual(svc._store.get_blob(_sha(raw)), raw)
                with self.assertRaises(CodeSenseiError) as conflicting_bytes:
                    svc.import_review_envelope(**bundle, import_key="pretty",
                        request_envelope_bytes=req_bytes, result_envelope_bytes=env_bytes + b" ")
                self.assertEqual(conflicting_bytes.exception.code, "review_import_conflict")
                other_bundle = _make_envelope_bundle(
                    base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory,
                    model="different-model",
                )
                with self.assertRaises(CodeSenseiError) as conflict:
                    svc.import_review_envelope(**other_bundle, import_key="imp-1")
                self.assertEqual(conflict.exception.code, "review_import_conflict")

        # Negative cases: partial, swapped, empty-but-held, resumable, paused, wrong wheel, missing cap, bad path order, bad policy, fixture in live.
        negatives = [
            ("wrong-wheel", {**bundle, "wheel_sha256": "0" * 64}, "review_artifact_mismatch"),
            ("missing-cap", {**bundle, "capabilities": _capabilities(caps=[])}, "review_inventory_unavailable"),
            ("policy-mismatch", {**bundle, "expected_policy_sha256": "9" * 64}, "review_policy_mismatch"),
            ("partial-coverage", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, coverage_complete=False, covered_hunks=4), "review_coverage_incomplete"),
            ("reordered-paths", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, covered_paths=list(reversed(paths))), "review_coverage_incomplete"),
            ("empty-held", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, recovery_state="held", verdict="held", ver_status="held", obligations=["reconcile_effect"]), "review_not_complete"),
            ("resumable", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, recovery_state="resumable", verdict="incomplete", ver_status="incomplete", obligations=["resume_review"]), "review_not_complete"),
            ("paused", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, recovery_state="paused", verdict="incomplete", ver_status="incomplete", obligations=["resume_review"]), "review_not_complete"),
            ("unknown-effect", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, effect_certainty="unknown", verdict="held", ver_status="held", obligations=["reconcile_effect"]), "review_effect_unconfirmed"),
            ("unknown-publication", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, publication_status="unknown", verdict="held", ver_status="held", obligations=["reconcile_effect"]), "review_effect_unconfirmed"),
            ("confirmed-not-requested", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, publication_status="not_requested", effect_certainty="confirmed"), "review_evidence_mismatch"),
            ("none-unpublished", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, publication_status="unpublished", effect_certainty="none"), "review_effect_unconfirmed"),
            ("none-published", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, publication_status="published", effect_certainty="none"), "review_evidence_mismatch"),
            ("nonzero-exit", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, exit_code=1, verdict="failed", ver_status="failed"), "review_not_complete"),
            ("blocking-finding", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, findings=[{"fingerprint": "fp-1", "path": "zeta.py", "severity": "P1", "blocking": True, "status": "open"}], verdict="changes_requested"), "review_required_fixes"),
            ("unselected-blocker", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, unselected_blocking=True), "review_required_fixes"),
            ("fixture-in-live", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, provider="fixture", model="fixture-v1", mode="fixture"), "fixture_in_production"),
            ("extra-obligation", _make_envelope_bundle(base_sha=base_sha, head_sha=head_sha, raw_diff=diff, inventory=inventory, obligations=["reconcile_publication"]), "review_not_complete"),
            ("bad-result-bytes", {**bundle, "result_bytes": bundle["result_bytes"] + b" "}, "review_evidence_mismatch"),
            ("bad-outcome-bytes", {**bundle, "outcome_bytes": bundle["outcome_bytes"] + b" "}, "review_evidence_mismatch"),
        ]
        for label, case, expected_code in negatives:
            with self.subTest(case=label), patch("subprocess.Popen", side_effect=AssertionError("zero review calls allowed")):
                with self.assertRaises(CodeSenseiError) as err:
                    import_review_envelope(**case)
                self.assertEqual(err.exception.code, expected_code)

        for field in ("mode", "provider", "stage"):
            malformed = deepcopy(bundle)
            del malformed["request_envelope"]["qualified_route"][field]
            malformed["result_envelope"]["request_sha256"] = _canonical_sha(malformed["request_envelope"])
            with self.subTest(missing_route_field=field):
                with self.assertRaises(CodeSenseiError) as invalid_route:
                    import_review_envelope(**malformed)
                self.assertEqual(invalid_route.exception.code, "review_schema_invalid")

        # Swapped request digest fails.
        swapped = deepcopy(bundle)
        swapped["result_envelope"]["request_sha256"] = "f" * 64
        with self.assertRaises(CodeSenseiError) as err:
            import_review_envelope(**swapped)
        self.assertEqual(err.exception.code, "review_request_mismatch")

        # Schemas load cleanly with zero network access (including full native 0.9.5 set).
        schemas, _ = load_review_envelope_schemas()
        self.assertEqual(
            set(schemas),
            {
                "diff-inventory",
                "review-result",
                "run-outcome",
                "review-transaction",
                "review-verdict",
                "publication-selection",
                "coverage-manifest",
                "sensei-review-request",
                "sensei-review",
            },
        )

        # RS-723EED: native 0.9.5 schema rejects unexpected field in result.json.
        malformed_res = loads(bundle["result_bytes"])
        malformed_res["unexpected_field"] = True
        malformed_bytes = canonical_bytes(malformed_res)
        malformed_case = deepcopy(bundle)
        malformed_case["result_bytes"] = malformed_bytes
        malformed_case["result_envelope"]["result_sha256"] = _sha(malformed_bytes)
        with self.assertRaises(CodeSenseiError) as err:
            import_review_envelope(**malformed_case)
        self.assertEqual(err.exception.code, "review_schema_invalid")

        # RS-FFA466: bad inventory paths & hunk indices are refused.
        for label, bad_inv, expected_code in (
            ("unknown-hunk-path", {"schema_version": "1.0", "diff_sha256": _sha(diff), "paths": paths, "hunks": [*hunks[:-1], {"index": 5, "path": "other.py"}]}, "review_inventory_invalid"),
            ("duplicate-path", {"schema_version": "1.0", "diff_sha256": _sha(diff), "paths": [paths[0], paths[0]], "hunks": hunks}, "review_inventory_invalid"),
            ("traversal-path", {"schema_version": "1.0", "diff_sha256": _sha(diff), "paths": ["../escape.py"], "hunks": [{"index": 1, "path": "../escape.py"}]}, "invalid_path"),
            ("absolute-path", {"schema_version": "1.0", "diff_sha256": _sha(diff), "paths": ["/abs.py"], "hunks": [{"index": 1, "path": "/abs.py"}]}, "invalid_path"),
            ("noncontiguous-hunk", {"schema_version": "1.0", "diff_sha256": _sha(diff), "paths": paths, "hunks": [*hunks[:-1], {"index": 9, "path": "zeta.py"}]}, "review_inventory_invalid"),
        ):
            with self.subTest(bad_inv=label), self.assertRaises(CodeSenseiError) as err:
                validate_canonical_diff_inventory(diff, bad_inv)
            self.assertEqual(err.exception.code, expected_code)

    def test_ollama_provider_aliases_accept_native_ollama_result_and_reject_mismatches(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1")
            _git_run(repo, env, "init", "-b", "main", "--object-format=sha1")
            (repo / "arithmetic.py").write_text(BEFORE)
            _git_run(repo, env, "add", "arithmetic.py")
            _git_run(repo, env, "commit", "-m", "baseline")
            (repo / "arithmetic.py").write_text(AFTER)
            _git_run(repo, env, "add", "arithmetic.py")
            _git_run(repo, env, "commit", "-m", "fix")
            diff = _git_run(repo, env, "diff", "--binary", "--no-renames", "--no-ext-diff", "--no-textconv", "HEAD^", "HEAD", raw=True)
            base_sha = _git_run(repo, env, "rev-parse", "HEAD^")
            head_sha = _git_run(repo, env, "rev-parse", "HEAD")

        inventory = {
            "schema_version": "1.0",
            "diff_sha256": _sha(diff),
            "paths": ["arithmetic.py"],
            "hunks": [{"index": 1, "path": "arithmetic.py"}],
        }
        schemas, _ = load_review_envelope_schemas()
        native_schemas = {
            name: schemas[name]
            for name in (
                "diff-inventory",
                "review-result",
                "run-outcome",
                "review-transaction",
                "review-verdict",
                "publication-selection",
                "coverage-manifest",
            )
        }
        subject = {
            "base_commit": base_sha,
            "candidate_commit": head_sha,
            "diff_sha256": _sha(diff),
        }

        def _bundle_with_result_provider(route_provider: str, result_provider: object):
            bundle = _make_envelope_bundle(
                base_sha=base_sha,
                head_sha=head_sha,
                raw_diff=diff,
                inventory=inventory,
                provider=route_provider,
                model="deepseek-r1:latest",
            )
            result_doc = loads(bundle["result_bytes"])
            result_doc["provider"] = result_provider
            result_bytes = canonical_bytes(result_doc)
            bundle["result_bytes"] = result_bytes
            bundle["result_envelope"]["result_sha256"] = _sha(result_bytes)
            return bundle, result_doc, loads(bundle["outcome_bytes"])

        # Both local-ollama and cloud-ollama routes accept native "ollama" (and exact route spelling).
        for route_provider in ("local-ollama", "cloud-ollama"):
            for result_provider in ("ollama", route_provider):
                with self.subTest(route=route_provider, result=result_provider):
                    bundle, result_doc, outcome_doc = _bundle_with_result_provider(route_provider, result_provider)
                    imported = import_review_envelope(**bundle)
                    self.assertTrue(imported["accepted"])
                    self.assertEqual(imported["qualified_route"]["provider"], route_provider)
                    validate_review_documents(
                        result_doc,
                        outcome_doc,
                        schemas=native_schemas,
                        diff=diff,
                        inventory=inventory,
                        subject=subject,
                        exit_code=0,
                        qualification="production",
                        expected_provider=route_provider,
                    )

        # Mismatched providers (and non-Ollama routes emitting "ollama", plus None) stay rejected.
        rejected = [
            ("local-ollama", "openai-compatible"),
            ("local-ollama", "fixture"),
            ("local-ollama", "openrouter"),
            ("local-ollama", "cloud-ollama"),
            ("local-ollama", None),
            ("cloud-ollama", "openai-compatible"),
            ("cloud-ollama", "fixture"),
            ("cloud-ollama", "openrouter"),
            ("cloud-ollama", "local-ollama"),
            ("openrouter", "ollama"),
            ("openrouter", None),
            ("openai-compatible", "ollama"),
        ]
        for route_provider, result_provider in rejected:
            with self.subTest(rejected_route=route_provider, rejected_result=result_provider):
                bundle, result_doc, outcome_doc = _bundle_with_result_provider(route_provider, result_provider)
                with self.assertRaises(CodeSenseiError) as err:
                    import_review_envelope(**bundle)
                self.assertEqual(err.exception.code, "review_provider_mismatch")
                if result_provider is not None:
                    with self.assertRaises(CodeSenseiError) as err2:
                        validate_review_documents(
                            result_doc,
                            outcome_doc,
                            schemas=native_schemas,
                            diff=diff,
                            inventory=inventory,
                            subject=subject,
                            exit_code=0,
                            qualification="production",
                            expected_provider=route_provider,
                        )
                    self.assertEqual(err2.exception.code, "review_provider_mismatch")


class ProtocolProjectionTests(unittest.TestCase):
    """#75 projections & explicit qualified route selection."""

    def test_route_selection_refuses_unavailable_excluded_and_unqualified_without_substitution(self):
        self.assertEqual(
            select_qualified_route("codex", mode="fixture"),
            {"provider": "codex", "mode": "fixture", "qualified": True, "substituted": False},
        )
        for p in ("codex", "claude-code", "antigravity"):
            self.assertEqual(
                select_qualified_route(p, mode="live", configured_providers={p}),
                {"provider": p, "mode": "live", "qualified": True, "substituted": False},
            )
        # Refusals without substitution.
        for kwargs, code in (
            ({"provider": "muse", "mode": "live"}, "route_unqualified"),
            ({"provider": "muse", "mode": "fixture"}, "route_unqualified"),
            ({"provider": "codex", "mode": "live", "excluded_providers": {"codex"}}, "route_excluded"),
            ({"provider": "claude-code", "mode": "live", "configured_providers": {"codex"}}, "route_unavailable"),
            ({"provider": "fixture", "mode": "live"}, "fixture_in_production"),
            ({"provider": "unknown-provider", "mode": "fixture"}, "route_unavailable"),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(CodeSenseiError) as err:
                select_qualified_route(**kwargs)
            self.assertEqual(err.exception.code, code)

    def test_task_and_result_projections_distinguish_awaiting_freeze_from_unknown(self):
        subject = {"workflow_id": "wf-1", "task_id": "implement", "task_revision": 1, "role": "code"}
        base = "1" * 40
        common = dict(
            subject=subject,
            base_commit=base,
            criteria_ids=["unit-sum"],
            policy_sha256=POLICY_SHA,
            context_sha256=CONTEXT_SHA,
            producer_revision=PRODUCER_REV,
        )
        for incomplete in ({"state": "proposal_ready"}, {"state": "blocked", "provider": ""}):
            with self.subTest(operation=incomplete):
                with self.assertRaises(CodeSenseiError) as missing:
                    project_provider_checkpoint(incomplete, **common)
                self.assertEqual(missing.exception.code, "route_unavailable")
                self.assertEqual(missing.exception.effect_outcome, "not_sent")
        retained = select_qualified_route("claude-code", mode="fixture")
        projected = project_provider_checkpoint({"state": "proposal_ready"}, route_selection=retained, **common)
        self.assertEqual(projected["route"], retained)

        awaiting = project_provider_checkpoint({"state": "proposal_ready", "provider": "codex"}, **common)
        self.assertEqual(awaiting["schema"], CHECKPOINT_SCHEMA)
        self.assertEqual(awaiting["checkpoint_status"], "awaiting_candidate_freeze")
        self.assertIsNone(awaiting["publication"])
        self.assertFalse(awaiting["independently_accepted"])
        self.assertTrue(awaiting["qa_required_for_delivery"])
        self.assertEqual(awaiting["task"]["schema"], TASK_SCHEMA)
        self.assertEqual(awaiting["result"]["schema"], RESULT_SCHEMA)
        self.assertEqual(awaiting["result"]["execution"], "completed")
        self.assertEqual(awaiting["result"]["assessment"], "pending")
        self.assertEqual(awaiting["result"]["effects"], "confirmed")
        self.assertEqual(awaiting["result"]["publication"], "not_requested")

        unknown = project_provider_checkpoint(
            {
                "state": "blocked",
                "provider": "codex",
                "native_state": "unknown",
                "blockers": [{"code": "provider_operation_unresolved", "effect_outcome": "uncertain"}],
            },
            **common,
        )
        self.assertEqual(unknown["checkpoint_status"], "execution_unknown")
        self.assertEqual(unknown["result"]["execution"], "indeterminate")
        self.assertEqual(unknown["result"]["assessment"], "blocked")
        self.assertEqual(unknown["result"]["effects"], "unknown")
        self.assertFalse(unknown["independently_accepted"])

        # RS-2E6B3E: direct caller cannot forge accepted without store_verified_settled=True.
        with self.assertRaises(CodeSenseiError) as err:
            project_provider_checkpoint(
                {"state": "proposal_ready", "provider": "codex"},
                settled_receipt={"state": "accepted", "independently_accepted": True},
                **common,
            )
        self.assertEqual(err.exception.code, "projection_receipt_unverified")


@unittest.skipUnless(sys.platform in {"linux", "darwin"}, "configured owner requires Linux or macOS")
class LiveHandoffLifecycleTests(unittest.TestCase):
    """#83 explicit qualified live-profile freeze & settlement lifecycle."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root / "product"
        self.repo.mkdir()
        self.env = {k: os.environ[k] for k in ("PATH", "PYTHONPATH", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
        self.env.update(
            HOME=str(self.root),
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            PYTHONNOUSERSITE="1",
            PYTHONDONTWRITEBYTECODE="1",
        )
        _git_run(self.repo, self.env, "init", "-b", "main", "--object-format=sha1")
        self.target = self.repo / "arithmetic.py"
        self.target.write_text(BEFORE)
        self.target.chmod(0o644)
        _git_run(self.repo, self.env, "add", "arithmetic.py")
        _git_run(self.repo, self.env, "commit", "-m", "baseline")
        self.base = _git_run(self.repo, self.env, "rev-parse", "HEAD")

        self.calls = self.root / "submissions"
        exe = self.root / "synthetic-provider"
        invocation = shlex.join([sys.executable, "-I", "-S", "-c", PROVIDER, str(self.calls)])
        exe.write_text(f'#!/bin/sh\nexec {invocation} "$@"\n')
        exe.chmod(0o700)
        self.state = self.root / "state"
        profile = configuration("codex")
        profile["adapter_configuration"]["executable"] = {
            "path": str(exe), "version": "synthetic", "sha256": _sha(exe.read_bytes())
        }
        self.request = {
            "repository": str(self.repo),
            "base_commit": self.base,
            "writable_paths": ["arithmetic.py"],
            "artifact_format": "file-replacements/1",
            "task": "Implement addition.",
        }
        with RunService(self.state) as svc:
            self.configured = svc.configure_provider("codex", profile)
            self.plan = svc.prepare_provider_task("codex", request=self.request)
            self.admission = {
                "command_id": "proposal-1",
                "request_digest": self.plan["digest"],
                "configuration_digest": self.configured["configuration_digest"],
                "expectations": [{"criterion": "sum", "path": "arithmetic.py", "sha256": _sha(AFTER.encode())}],
            }
            self.pre_binding = {
                "workflow_id": "wf-live",
                "task_id": "task-code",
                "attempt_id": "task-code.1",
                "operation_id": "op-1",
                "behavior_digest": "1" * 64,
                "approval_sha256": "7" * 64,
                "baseline_sha256": "8" * 64,
                "journal_sha256": "5" * 64,
                "admission_sha256": digest(self.admission),
            }
            from code_sensei.manager_handoff import _subject_digest
            self.handoff_digest = _subject_digest(self.pre_binding)
            self.run_record = svc.run_provider(
                "codex",
                request=self.request,
                operation_key="proposal-1",
                expected_plan_digest=self.plan["digest"],
                expected_configuration_digest=self.configured["configuration_digest"],
                handoff_digest=self.handoff_digest,
            )

    def _apply_and_commit(self):
        _git_run(self.repo, self.env, "apply", "--index", self.run_record["proposal_path"])
        self.target.chmod(0o644)
        _git_run(self.repo, self.env, "commit", "-m", "apply proposal")
        head = _git_run(self.repo, self.env, "rev-parse", "HEAD")
        diff = _git_run(self.repo, self.env, "diff", "--no-ext-diff", "--no-textconv", "--binary", self.base, head, "--", raw=True)
        candidate = {
            "schema": "sensei.candidate/1.0",
            "repository": str(self.repo),
            "base_commit": self.base,
            "commit": head,
            "tree": _git_run(self.repo, self.env, "rev-parse", "HEAD^{tree}"),
            "diff_sha256": _sha(diff),
            "dirty": False,
            "untracked_sha256": digest([]),
            "fixture_sha256": digest({"criterion": "sum"}),
            "environment_sha256": digest({"os": sys.platform}),
        }
        inventory = {
            "schema_version": "1.0",
            "diff_sha256": _sha(diff),
            "paths": ["arithmetic.py"],
            "hunks": [{"index": 1, "path": "arithmetic.py"}],
        }
        admission = deepcopy(self.admission)
        binding = {
            **self.pre_binding,
            "dispatch_sha256": "4" * 64,
            "candidate_sha256": digest(candidate),
        }
        checks = [{"path": "arithmetic.py", "sha256": _sha(AFTER.encode())}]
        return candidate, diff, inventory, admission, binding, checks

    def test_default_policy_stays_synthetic_and_explicit_live_profile_works(self):
        default = reader_policy()
        self.assertEqual(default["qualification"], "synthetic")
        self.assertFalse(default["live_supported"])
        with self.assertRaises(CodeSenseiError) as err:
            reader_policy(require_live=True)
        self.assertEqual(err.exception.code, "manager_live_handoff_unsupported")

        lp = _live_profile()
        live_pol = reader_policy(live_profile=lp)
        self.assertEqual(live_pol["qualification"], "live_configured")
        self.assertTrue(live_pol["live_supported"])
        self.assertFalse(live_pol["dispatch_authorized"])
        self.assertIsNone(live_pol["publication"])
        self.assertEqual(live_pol["review"]["wheel_sha256"], WHEEL_SHA256)

        # Reject fixture reviewer and excluded providers.
        with self.assertRaises(CodeSenseiError) as err:
            validate_live_profile(_live_profile(review_provider="fixture"))
        self.assertEqual(err.exception.code, "fixture_in_production")
        with self.assertRaises(CodeSenseiError) as err:
            validate_live_profile(_live_profile(excluded=["codex"]))
        self.assertEqual(err.exception.code, "route_excluded")
        with self.assertRaises(CodeSenseiError) as err:
            validate_live_profile(_live_profile(wheel="0" * 64))
        self.assertEqual(err.exception.code, "review_artifact_mismatch")

    def test_live_freeze_settle_replay_lost_acks_and_all_refusals(self):
        candidate, diff, inventory, admission, binding, checks = self._apply_and_commit()
        lp = _live_profile()
        run_id = self.run_record["run_id"]
        freeze_packet = {
            "binding": binding,
            "admission": admission,
            "candidate": candidate,
            "diff_bytes": diff,
            "developer_checks": checks,
            "inventory": inventory,
        }
        good_settle = _make_envelope_bundle(
            base_sha=candidate["base_commit"],
            head_sha=candidate["commit"],
            raw_diff=diff,
            inventory=inventory,
            provider=lp["review_provider"],
            model=lp["review_model"],
        )

        with (
            RunService(self.state) as svc,
            patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=AssertionError("zero review calls")),
            patch("code_sensei.local_provider_runtime.run", side_effect=AssertionError("zero provider calls")),
        ):
            # Freeze produces candidate_observed (unblocks independent inspection), NOT acceptance.
            frozen = svc.manager_handoff_live("freeze", run_id=run_id, live_profile=lp, freeze_packet=freeze_packet)
            self.assertEqual(frozen["state"], "candidate_observed")
            self.assertFalse(frozen["independently_accepted"])
            self.assertIsNone(frozen["publication"])
            self.assertTrue(frozen["qa_required_for_delivery"])

            # Lost ack before import: readback returns exact freeze.
            self.assertEqual(svc.manager_handoff_live("read", run_id=run_id), frozen)
            self.assertEqual(svc.manager_handoff_live("freeze", run_id=run_id, live_profile=lp, freeze_packet=freeze_packet), frozen)

            def _sp(bundle):
                return {**bundle, "diff_bytes": bundle["raw_diff"], "frozen_sha256": digest(frozen)}

            # Rejected, partial, held, and swapped reviews prevent acceptance and preserve freeze.
            for label, bad, expected_code in (
                ("partial", _make_envelope_bundle(base_sha=candidate["base_commit"], head_sha=candidate["commit"], raw_diff=diff, inventory=inventory, provider=lp["review_provider"], model=lp["review_model"], coverage_complete=False, covered_hunks=0), "review_coverage_incomplete"),
                ("rejected-finding", _make_envelope_bundle(base_sha=candidate["base_commit"], head_sha=candidate["commit"], raw_diff=diff, inventory=inventory, provider=lp["review_provider"], model=lp["review_model"], findings=[{"fingerprint": "fp", "path": "arithmetic.py", "severity": "P1", "blocking": True, "status": "open"}], verdict="changes_requested"), "review_required_fixes"),
                ("held", _make_envelope_bundle(base_sha=candidate["base_commit"], head_sha=candidate["commit"], raw_diff=diff, inventory=inventory, provider=lp["review_provider"], model=lp["review_model"], recovery_state="held", verdict="held", ver_status="held", obligations=["reconcile_effect"]), "review_not_complete"),
                ("swapped-head", _make_envelope_bundle(base_sha=candidate["base_commit"], head_sha="f" * 40, raw_diff=diff, inventory=inventory, provider=lp["review_provider"], model=lp["review_model"]), "review_subject_mismatch"),
            ):
                with self.subTest(bad_review=label), self.assertRaises(CodeSenseiError) as err:
                    svc.manager_handoff_live("settle", run_id=run_id, live_profile=lp, settle_packet=_sp(bad))
                self.assertEqual(err.exception.code, expected_code)
                self.assertEqual(svc.manager_handoff_live("read", run_id=run_id), frozen)

            # Stale checkout blocks settlement.
            self.target.write_text(BEFORE)
            with self.assertRaises(CodeSenseiError) as err:
                svc.manager_handoff_live("settle", run_id=run_id, live_profile=lp, settle_packet=_sp(good_settle))
            self.assertEqual(err.exception.code, "provider_task_repository_dirty")
            self.assertEqual(svc.manager_handoff_live("read", run_id=run_id), frozen)
            self.target.write_text(AFTER)

            # RS-E35847: settle uses diff_bytes, not an attacker-supplied raw_diff.
            spoofed_diff = {**_sp(good_settle), "diff_bytes": b"diff --git a/x b/x\n", "raw_diff": diff}
            with self.assertRaises(CodeSenseiError) as err:
                svc.manager_handoff_live("settle", run_id=run_id, live_profile=lp, settle_packet=spoofed_diff)
            self.assertEqual(err.exception.code, "review_inventory_invalid")
            self.assertEqual(svc.manager_handoff_live("read", run_id=run_id), frozen)

            # Valid settlement succeeds, links original freeze, keeps publication=null and QA required.
            accepted = svc.manager_handoff_live(
                "settle",
                run_id=run_id,
                live_profile=lp,
                settle_packet=_sp(good_settle),
            )
            self.assertEqual(accepted["state"], "accepted")
            self.assertTrue(accepted["independently_accepted"])
            self.assertEqual(accepted["frozen_sha256"], digest(frozen))
            self.assertIsNone(accepted["publication"])
            self.assertTrue(accepted["qa_required_for_delivery"])

            # Lost ack after import & identical replay.
            self.assertEqual(svc.manager_handoff_live("read", run_id=run_id), accepted)
            self.assertEqual(
                svc.manager_handoff_live(
                    "settle",
                    run_id=run_id,
                    live_profile=lp,
                    settle_packet=_sp(good_settle),
                ),
                accepted,
            )

            # Conflicting settlement refuses without overwriting accepted receipt.
            other_settle = _make_envelope_bundle(
                base_sha=candidate["base_commit"],
                head_sha=candidate["commit"],
                raw_diff=diff,
                inventory=inventory,
                provider=lp["review_provider"],
                model=lp["review_model"],
                publication_status="unpublished",
                effect_certainty="confirmed",
            )
            with self.assertRaises(CodeSenseiError) as conflict:
                svc.manager_handoff_live(
                    "settle",
                    run_id=run_id,
                    live_profile=lp,
                    settle_packet=_sp(other_settle),
                )
            self.assertEqual(conflict.exception.code, "manager_handoff_conflict")
            self.assertEqual(svc.manager_handoff_live("read", run_id=run_id), accepted)

        # Verify protocol projection reflects awaiting_candidate_freeze -> candidate_observed -> accepted.
        proj_common = dict(
            provider="codex",
            request=self.request,
            operation_key="proposal-1",
            subject={"workflow_id": "wf-live", "task_id": "task-code", "task_revision": 1, "role": "code"},
            criteria_ids=["sum"],
            policy_sha256=POLICY_SHA,
            context_sha256=CONTEXT_SHA,
            producer_revision=PRODUCER_REV,
            route_mode="live",
        )
        with RunService(self.state, _lookup_only=True) as ro:
            p_await = ro.protocol_projection(**proj_common, expected_plan_digest=self.plan["digest"], expected_configuration_digest=self.configured["configuration_digest"], handoff_digest=self.handoff_digest)
            p_obs = ro.protocol_projection(**proj_common, expected_plan_digest=self.plan["digest"], expected_configuration_digest=self.configured["configuration_digest"], handoff_digest=self.handoff_digest, candidate_receipt=frozen)
            p_acc = ro.protocol_projection(**proj_common, expected_plan_digest=self.plan["digest"], expected_configuration_digest=self.configured["configuration_digest"], handoff_digest=self.handoff_digest, candidate_receipt=frozen, settled_receipt=accepted)
            # RS-2E6B3E: forged settled_receipt must be refused.
            forged = {**accepted, "binding": {**accepted["binding"], "behavior_digest": "0" * 64}}
            with self.assertRaises(CodeSenseiError) as err:
                ro.protocol_projection(**proj_common, expected_plan_digest=self.plan["digest"], expected_configuration_digest=self.configured["configuration_digest"], handoff_digest=self.handoff_digest, settled_receipt=forged)
            self.assertEqual(err.exception.code, "projection_receipt_unverified")
            # RS-EF12E1: unconfigured live provider is refused without substitution.
            with self.assertRaises(CodeSenseiError) as err:
                ro.protocol_projection(**{**proj_common, "provider": "claude-code"})
            self.assertEqual(err.exception.code, "route_unavailable")
        self.assertEqual(p_await["checkpoint_status"], "awaiting_candidate_freeze")
        self.assertEqual(p_obs["checkpoint_status"], "candidate_observed")
        self.assertFalse(p_obs["independently_accepted"])
        self.assertEqual(p_acc["checkpoint_status"], "accepted")
        self.assertTrue(p_acc["independently_accepted"])
        self.assertTrue(p_acc["qa_required_for_delivery"])
        # Exactly one Code submission across the entire lifecycle.
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
