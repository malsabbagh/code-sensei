# Recovery: `code-sensei-run`

Follow this sequence whenever a run is interrupted, times out, fails, or is resumed in a new session.

## Rules

1. **Observe before mutating.** Always read retained state (`provider-operation`, `status`, `result`, or `events` for core runs) before calling `reconcile`, `cancel`, or starting any new attempt.
2. **Preserve all evidence.** Keep `--state-dir` (SQLite database, WAL, locks, `blobs/`, and private output directories) intact. Never delete or reset `--state-dir` to retry.
3. **Zero blind retries or fallback.** Do not re-dispatch with a different provider, model, account, write scope, or expanded budget without explicit user authorization.
4. **One key per logical attempt.** Reusing `--key` with the same request replays the retained result with zero extra provider calls; reusing `--key` with a modified request refuses with `operation_key_conflict` (exit `3`).

## Recovery sequence

1. **Check retained operation:**
   ```sh
   code-sensei --state-dir "$STATE" provider-operation --provider codex --request "$REQ" --key "$KEY" --json
   ```
   Extract `run_id`, `run_revision`, `state`, and `data.process.timed_out` (if present).

2. **Reconcile the run:**
   ```sh
   code-sensei --state-dir "$STATE" reconcile "$RUN_ID" --key "reconcile-$RUN_ID" --expected-revision "$REV" --json
   ```
   - **Known terminal process:** When the retained run event carries a `process_receipt` matching `process.json`, `reconcile` exits `0` and reports `status: "observed"`.
   - **Missing or conflicting process evidence:** When `process.json` is present and the run event has a missing or non-matching `process_receipt` (for example, if startup validation failed before `running` persisted), `reconcile` refuses with exit `4`, `provider_control_process_conflict`, and `effect_outcome: "uncertain"`. Preserve all retained files unchanged, stop, and do **not** run follow-on `cancel`, open a second invocation, mint a new key/successor/workspace, or claim a refund/settlement.
   - If the expected revision is stale, read `status` again and pass the current `run_revision`.

3. **Cancel if separately authorized after known cessation (or confirm terminal state):**
   ```sh
   code-sensei --state-dir "$STATE" cancel "$RUN_ID" --key "cancel-$RUN_ID" --expected-revision "$REV" --json
   ```
   - On a known already-terminal run (after `reconcile` returned `observed`), `cancel` exits `0` and reports `status: "observation_only"`.
   - Do **not** run `cancel` after `provider_control_process_conflict` (`effect_outcome: "uncertain"`).

4. **Report and stop:**
   Return the observed `run_id`, `state`, `error` / `protocol_errors` / `timed_out`, staged patch path (if `proposal_ready`), and one safe next action for the user to authorize.
