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
4. **Control 3a — Timeout after synchronized start + `reconcile` (`observed`) + `cancel` (`observation_only`):**
   - Runs with `CS_DOUBLE_MODE=timeout` (`attempt_seconds: 5`, double sleeps `15`s and writes a ready marker) and key `"op-to-3a"`.
   - `running` event and `process_receipt` persist before timeout; `run` exits `1`, `state: "failed"`, `process.timed_out: true`, call count `1`.
   - `reconcile <run_id> --key op-rec-3a --expected-revision <rev> --json` exits `0` with `status: "observed"`.
   - Separately authorized `cancel <run_id> --key op-can-3a --expected-revision <rev> --json` exits `0` with `status: "observation_only"`.
   - Repeat inspection via `provider-operation` returns the retained failure with zero extra calls.
5. **Control 3b — Missing or conflicting process evidence (`provider_control_process_conflict`):**
   - Uses a separate controlled disposable fixture with `process.json` present and no matching `process_receipt` on the run event (no real retained record is patched).
   - `reconcile` exits `4`, `errors[0].code == "provider_control_process_conflict"`, `effect_outcome: "uncertain"`.
   - Repeat `reconcile` inspection returns the same refusal without mutating evidence; zero follow-on `cancel` and zero double invocations occur.
6. **Core task lifecycle without `review` extra:**
   - Exercises `register-repository`, `configure-sandbox`, `configure-review` preflight refusal (`review_executable_missing`), `register-profile`, `validate`, `submit`, `authorize`, `start`, `status`, and `events`.
   - Failing behavior check stops without reaching `required_review_missing`; focused repair stops cleanly at verification with `state: "blocked"` and blocker `required_review_missing`.
