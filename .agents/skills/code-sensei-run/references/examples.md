# Examples: `code-sensei-run`

All examples use the bundled self-contained synthetic double (`scripts/synthetic_codex_double.py`), zero credentials, and zero live provider calls. They require only the installed core `code-sensei` package (no `review` extra), `git`, and Python 3.11+ stdlib.

Run the complete self-contained demonstration from any scratch directory:

```sh
python3 .agents/skills/code-sensei-run/scripts/run_run_examples.py --work-dir /tmp/run-demo
```

The script exits `0` and prints a compact JSON summary of every observed exit code, call count, git status check, and recovery status.

## Covered cases

1. **Completed proposal + idempotent replay + `provider-operation` lookup:**
   - Runs `code-sensei --state-dir "$STATE" run --provider codex --request "$REQ" --key "op-ok-1" --json` with `CS_DOUBLE_MODE=ok`.
   - Exits `0`, `state: "proposal_ready"`, stages `proposed.patch` and `proposal.json` in the private output directory, and leaves the source repo working tree clean (`git status --porcelain` is empty).
   - `provider-operation` and replaying `run` with `"op-ok-1"` both exit `0` and return the same retained event with **zero additional double invocations** (`call_count == 1`).
2. **Changed request with same `--key`:**
   - Re-running `run` with `"op-ok-1"` and a modified task exits `3` (`operation_key_conflict`) with zero additional double invocations.
3. **Rejected out-of-scope edit:**
   - Runs with `CS_DOUBLE_MODE=invalid-path` and key `"op-invalid-1"`.
   - Exits `1`, `state: "failed"`, `error: "provider_local_or_protocol_failure"`, `observation.protocol_errors` includes `"local_provider_result_invalid"`.
   - Replaying `"op-invalid-1"` returns exit `1` and the same failed event with zero additional double invocations.
4. **Timeout + `reconcile` + `cancel`:**
   - Runs with `CS_DOUBLE_MODE=timeout` (short `attempt_seconds: 1`) and key `"op-timeout-1"`.
   - Exits `1`, `state: "failed"`, `process.timed_out: true`.
   - `reconcile <run_id> --key ... --expected-revision <rev> --json` exits `0` with `status: "observed"`.
   - `cancel <run_id> --key ... --expected-revision <rev> --json` exits `0` with `status: "observation_only"`.
5. **Core task lifecycle without `review` extra:**
   - `register-repository`, `register-profile`, `configure-sandbox`, `validate`, `submit`, `authorize`, `start`, `events`, `result`.
   - Stops cleanly at verification with `state: "blocked"` and blocker `required_review_missing`.
