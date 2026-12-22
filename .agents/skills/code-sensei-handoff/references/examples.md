# Examples: `code-sensei-handoff`

All examples use synthetic local Git repositories, zero credentials, and zero live provider calls. They require only the installed core `code-sensei` package (no `review` extra), `git`, and Python 3.11+ stdlib.

Run the complete self-contained demonstration from any scratch directory:

```sh
python3 .agents/skills/code-sensei-handoff/scripts/run_handoff_examples.py --work-dir /tmp/handoff-demo
```

The script exits `0` and prints a compact JSON summary of every observed exit code, frozen candidate commit, refusal code, and build-receipt verification status.

## Covered cases

1. **Policy check:** `code-sensei requirement-handoff-policy --json` exits `0`.
2. **Preselected hash refusal (`admit`):** Supplying a preselected candidate hash to `requirement-handoff admit` refuses with `preselected_hashes_forbidden`.
3. **Admit -> Freeze -> Read:**
   - Commits an in-scope edit to `src/store.py`.
   - `requirement-handoff admit` exits `0`.
   - `requirement-handoff freeze` exits `0` and records the actual `candidate_commit`, `tree`, `diff_sha256`, distinct `proposal_sha256`, `limits`, `submissions`, `changed_paths`, and `observed_postimages`.
   - `requirement-handoff read` exits `0` and recovers the exact frozen candidate without consuming another submission.
4. **Candidate receipt without reviewer:**
   - `candidate-receipt` on the clean candidate without a run/reviewer exits `3` with `state: "blocked"`, `implementation_run_not_observed`, and `independently_accepted: false`.
5. **Story settlement refusals:**
   - Feature review (`settlement_target: null`) refuses with exit `3` (`review_scope_mismatch`).
   - A story request with only blob digests and no `review.import_key` refuses with exit `3` (`review_import_unobserved`); the digests cannot identify an owned review.
   - Stale head / mismatched commit refuses with exit `3` (`requirement_handoff_conflict`).
6. **Failed developer check & second freeze refusal:**
   - Failed developer check refuses with exit `3` (`developer_check_failed`) while recording `submissions: 1`.
   - A second `freeze` attempt refuses with exit `3` (`submission_limit_exceeded`).
7. **Out-of-scope edit refusal (`freeze`):**
   - Commits an edit to `outside.py` (not in `permitted_write_scope`).
   - `requirement-handoff freeze` refuses with `unauthorized_edit` while consuming one submission.
8. **Build-receipt record, read, and verify:**
   - `build-receipt --action record` exits `0`.
   - `build-receipt --action read` exits `0`.
   - `build-receipt --action verify` with matching observation and `source_qualified: true` exits `0` (`lineage_status: "verified"`).
   - `build-receipt --action verify` with `source_qualified: false` exits `3` (`lineage_status: "unverified"`).
   - `build-receipt --action verify` with mismatched digest exits `3` (`lineage_status: "mismatch"`).
