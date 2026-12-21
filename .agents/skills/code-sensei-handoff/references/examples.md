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
   - Commits an in-scope edit to `arithmetic.py`.
   - `requirement-handoff admit` exits `0`.
   - `requirement-handoff freeze` exits `0` and records the actual `candidate_commit` and `diff_sha256`.
   - `requirement-handoff read` exits `0` and recovers the exact frozen candidate without consuming another submission.
4. **Out-of-scope edit refusal (`freeze`):**
   - Commits an edit to `outside.py` (not in `permitted_write_scope`).
   - `requirement-handoff freeze` refuses with `unauthorized_edit` while consuming one submission.
5. **Build-receipt record, read, and verify:**
   - `build-receipt --action record` exits `0`.
   - `build-receipt --action read` exits `0`.
   - `build-receipt --action verify` with matching observation and `source_qualified: true` exits `0` (`lineage_status: "verified"`).
   - `build-receipt --action verify` with `source_qualified: false` exits `3` (`lineage_status: "unverified"`).
   - `build-receipt --action verify` with mismatched digest exits `3` (`lineage_status: "mismatch"`).
