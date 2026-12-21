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
   - On a terminal run (including after a timeout), `reconcile` exits `0` and reports `status: "observed"`.
   - If the expected revision is stale, read `status` again and pass the current `run_revision`.

3. **Cancel if still active (or confirm terminal state):**
   ```sh
   code-sensei --state-dir "$STATE" cancel "$RUN_ID" --key "cancel-$RUN_ID" --expected-revision "$REV" --json
   ```
   - On an already-terminal run, `cancel` exits `0` and reports `status: "observation_only"`.

4. **Report and stop:**
   Return the observed `run_id`, `state`, `error` / `protocol_errors` / `timed_out`, staged patch path (if `proposal_ready`), and one safe next action for the user to authorize.
