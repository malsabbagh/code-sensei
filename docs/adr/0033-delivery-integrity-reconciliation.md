# Delivery integrity reconciliation and CandidateHandoff/v1

Status: proposed.

## Context

Worker summaries and model prose can claim edits, passing checks, or completed
methods that do not match the committed Git candidate or independent execution
evidence. Downstream QA and ReviewSensei roles need a closed, immutable Code-role
handoff bound to the exact base, candidate commit, tree, diff digest, and build
lineage without conflating Code checks with independent QA or native review.

## Decision

Add `src/code_sensei/delivery_integrity.py` and versioned `v2.14` schemas for
`sensei.code.integrity-receipt/1.0` and `sensei.code.candidate-handoff/1.0`
([guide](../delivery-integrity.md), [Issue #135](https://github.com/malsabbagh/code-sensei/issues/135)).

- Reconcile committed changes using read-only `git diff-tree -r -M -C --raw -z --no-abbrev`
  cross-checked against `--no-renames`, inspecting both old and new paths on
  renames/copies and detecting deletions, mode-only (`100644`↔`100755`) changes,
  and type changes.
- Reconcile working-tree state separately via `git status --porcelain=v1 -z --untracked-files=all`,
  partitioning `uncommitted_tracked_changes`, `untracked_product_files`, and
  `permitted_runner_output_files`.
- Treat worker claims and model prose strictly as untrusted claims to check
  against independent observations bound to exact commit and tree OIDs.
- Validate optional `candidate_receipt` and `build_receipt` lineage against the
  actual Git inventory and reject stale or swapped receipts.
- Reconcile selective P-Stack methods (`prove-it-works`,
  `test-behavior-not-implementation`, `tdd`) without treating selection or
  prose claims as evidence; restrict `tdd` to the Code role and require base RED
  plus candidate GREEN observations.
- Persist receipts durably in `Store` under `delivery-integrity-op:<operation_key>`
  so exact replays return the identical stored receipt with zero extra Git
  invocations while conflicting payloads fail closed with `operation_key_conflict`.
- Provide pure offline verification (`verify_delivery_integrity_receipt`) with
  zero subprocesses, zero filesystem writes, and zero Store access.

## Consequences

`IntegrityReceipt/v1` and `CandidateHandoff/v1` cannot authorize delivery,
substitute independent QA or ReviewSensei approval, or trigger publication.
They make structural, lineage, scope, working-tree, and observation mismatches
explicit and replayable while explicitly setting `total_detection_claimed: false`.
