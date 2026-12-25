# Delivery Integrity Reconciliation (`IntegrityReceipt/v1` and `CandidateHandoff/v1`)

`code-sensei` reconciles a declared delivery contract (`sensei.code.delivery-contract/1.0`)
against trusted read-only Git inventories, independently observed operations and
checks bound to exact commits and trees, and optional build or candidate receipts
([Issue #135](https://github.com/malsabbagh/code-sensei/issues/135),
[ADR0033](adr/0033-delivery-integrity-reconciliation.md)).

## Schemas

- `src/code_sensei/resources/schemas/v2.14/integrity-receipt.schema.json` (`sensei.code.integrity-receipt/1.0`)
- `src/code_sensei/resources/schemas/v2.14/candidate-handoff.schema.json` (`sensei.code.candidate-handoff/1.0`)

All documents use strict canonical JSON (UTF-8, unique keys, **no floats**).

## Commands

```sh
# Reconcile a candidate and persist an immutable IntegrityReceipt/v1.
code-sensei --state-dir "$STATE" delivery-integrity reconcile \
  --operation-key op-int-1 \
  --repository "$REPO" \
  --contract contract.json \
  --candidate candidate.json \
  --observed-operations ops.json \
  --observed-checks checks.json \
  --claims claims.json \
  --build-receipt build-receipt.json \
  --json

# Recover a retained IntegrityReceipt/v1 without invoking Git.
code-sensei --state-dir "$STATE" delivery-integrity inspect \
  --operation-key op-int-1 --json

# Pure offline verification (zero subprocesses, zero filesystem writes, no State).
code-sensei delivery-integrity verify \
  --receipt receipt.json --expected-contract contract.json --json

# Emit a closed CandidateHandoff/v1 from a verified IntegrityReceipt/v1.
code-sensei --state-dir "$STATE" delivery-integrity handoff \
  --receipt receipt.json --task-revision task-r1 --plan-revision plan-r1 --json

# Read back and verify a retained CandidateHandoff/v1 by digest.
code-sensei --state-dir "$STATE" delivery-integrity inspect-handoff \
  --digest "$HANDOFF_DIGEST" --json
```

`permitted_write_scope` and `permitted_runner_outputs` accept literal relative
POSIX paths or trailing-slash directory prefixes only; glob metacharacters
(`*`, `?`, `[`, `]`) are rejected. `task_revision` and `plan_revision` must be
safe revision identifiers without path separators, `..`, or control characters.

`delivery-integrity verify` exits `0` only when `status == "verified_pass"` and
(when `--expected-contract` is supplied) `contract_matched == true`; otherwise it
exits `3`.

## Semantics and statuses

- `verified_pass`: all declared scope, effect, working-tree, lineage, outcome, mandatory check, operation, claim, and selected P-Stack method checks passed without discrepancies.
- `rejected`: at least one rejection-level discrepancy (out-of-scope write on either side of a rename/copy, disallowed effect including hidden mode changes, uncommitted tracked change, untracked product file, stale or swapped candidate/build/check receipt, missing claimed change, unsubstantiated completion claim, untrusted observer, mandatory check failure, missing required outcome, or P-Stack method failure).
- `not_observable`: no rejection-level discrepancies, and at least one required operation or mandatory check is unobservable.
- `held`: no rejection or unobservable discrepancies, and at least one mandatory check is skipped or absent.

## P-Stack method reconciliation

Supported `admitted_methods`: `prove-it-works`, `test-behavior-not-implementation`, and `tdd`.

- Selecting a method or claiming it executed is never proof of execution.
- `tdd` is restricted to `role == "code"` and requires an independently observed RED (failing) check on `base_commit`/`base_tree` and GREEN (passing) check on candidate `commit`/`tree` with at least one shared `check_id` (`shared_check_id_match: true`).
- `prove-it-works` and `test-behavior-not-implementation` require an independently observed passing behavioral check on the exact candidate `commit`/`tree`.

## Limits and invariants

This reconciler does not claim total detection of semantic defects. It enforces
structural, lineage, scope, and observation reconciliation only. Standalone
reconciliation trusts the OS-authorized caller's `repository` path and
`--state-dir` (matching `candidate_receipt.py` and `build_receipt.py`) and does
not replace execution-fence admission.

Every `IntegrityReceipt/v1` preserves:

- `independent_review_substituted: false`
- `independent_qa_substituted: false`
- `delivery_authorized: false`
- `publication: null`
- `total_detection_claimed: false`
- `worker_prose_used_as_evidence: false`

Every `CandidateHandoff/v1` refuses `rejected` integrity receipts (`delivery_integrity_rejected`), records `integrity_status_admissible` (`true` only for `verified_pass`), keeps non-passing `held`/`not_observable` statuses explicit in `outstanding_gaps`, and preserves:

- `qa_passed: false`
- `native_review_approved: false`
- `delivery_authorized: false`
- `publication: null`
