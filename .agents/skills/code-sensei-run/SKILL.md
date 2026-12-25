---
name: code-sensei-run
description: Execute one bounded, authorized Code Sensei implementation attempt (configured provider proposal or core task run), inspect retained outcomes, and safely recover after interruption, timeout, or failure without blind retries, silent fallback, or state reset. Use when running an already-approved scoped story attempt or reconciling an interrupted run. Not for initial route selection or pre-run capability inspection, freezing a committed candidate for review, or qualifying a live provider.
---

# `code-sensei-run`

Execute one bounded, authorized Code Sensei implementation attempt, observe retained results, and safely reconcile or recover after interruption, timeout, or failure.

## When to use / when not to use

Use this skill only after route selection and authorization are settled and you are ready to run or recover a single bounded implementation attempt.

Example prompts that **should** select this skill:
- "Run this approved Codex proposal request with key `op-1` and inspect the staged patch without modifying my repo."
- "My Code Sensei attempt timed out or my session restarted—reconcile the run and check whether a proposal was retained before taking any next step."
- "Run a bounded core task lifecycle (`submit` -> `authorize` -> `start`) and check its events and verification blocker."

Example prompts that **should not** select this skill:
- "Check which Code Sensei routes are eligible for this story and pick one." (Pre-run inspection and route selection; use `code-sensei-prepare`.)
- "Freeze this committed change for independent review and verify the build receipt." (Candidate freeze and build-receipt verification; use `code-sensei-handoff`.)
- "Retry with another provider or widen the budget until the task passes." (Unauthorized fallback and budget expansion; out of scope.)

## Before you start

Verify the installed CLI and inspect the existing store read-only before dispatching any work:

```sh
code-sensei --version
code-sensei --state-dir "$STATE" providers --existing-state --json
```

Prerequisites:
- Private, operator-owned `--state-dir` with no symlinks (`symlink_path` is refused).
- Clean target Git repository with an explicit `base_commit` and closed `writable_paths` / `read_paths`.
- A unique caller-owned `--key` (operation key) per distinct attempt.
- Explicit user authorization for the configured provider/model/account, write scope, and local limits.
- Never call a live provider or real coding agent CLI during offline verification; use the bundled synthetic double in `scripts/synthetic_codex_double.py`.

## Effects and permissions

| Operation | Reads | Writes | Network / inference / external | Explicit permission required |
| --- | --- | --- | --- | --- |
| `providers --existing-state --json`, `status`, `result`, `events`, `provider-operation` | Existing `--state-dir` | None | None | No |
| `run --provider PROVIDER --request REQ --key KEY --json` | Repo at `base_commit`, request JSON, store | Persists run/attempt state, private capture, and staged `proposed.patch` / `proposal.json` in `--state-dir`; leaves source repo clean | Runs the configured local provider executable | Yes (authorized single attempt) |
| `submit`, `authorize`, `start` (core task lifecycle) | Repo, spec, profile, store | Persists task run, events, and isolated workspace artifacts in `--state-dir` | Runs the registered local worker profile | Yes (authorized single attempt) |
| `reconcile RUN_ID --key KEY --expected-revision REV --json` | Existing store & process state | Records reconciliation observation (`observed` / `reconciled`) in `--state-dir` | None | Yes (recovery action) |
| `cancel RUN_ID --key KEY --expected-revision REV --json` | Existing store & process state | Requests cancellation or records `observation_only` on terminal runs | Local process signal if still live | Yes (stop action) |

## Workflow

### Path A: Configured provider proposal (`run`)

1. **Generate and record a stable `--key`.** Use one `--key` per logical attempt. Never reuse a key for a modified request.
2. **Execute one bounded attempt:**
   ```sh
   code-sensei --state-dir "$STATE" run --provider codex --request "$REQ" --key "$KEY" --json
   ```
   - Completed proposal: exits `0`, `state: "proposal_ready"`, stages `proposed.patch` and `proposal.json` in the private output directory, and leaves the source repository working tree clean.
   - Rejected edit (for example out-of-scope write): exits `1`, `state: "failed"`, `error: "provider_local_or_protocol_failure"` with `observation.protocol_errors` (e.g. `local_provider_result_invalid`).
   - Timeout: exits `1`, `state: "failed"`, `process.timed_out: true`.
3. **Inspect or replay without re-running the provider:**
   - Look up by operation key:
     ```sh
     code-sensei --state-dir "$STATE" provider-operation --provider codex --request "$REQ" --key "$KEY" --json
     ```
     Returns the retained event with zero additional provider calls.
   - Re-running `run` with the exact same `--key` and request replays the retained result with zero additional provider calls.
   - Re-running `run` with the same `--key` and a changed request exits `3` (`operation_key_conflict`).
   - Note: `events <run_id>` is for core task runs (`submit`/`start`); on configured provider runs it exits `2` (`run_not_found`). Use `status`, `result`, and `provider-operation` for configured provider runs.
   - `provider-successor-plan` and `provider-result-recovery-plan` are Muse-only and exit `3` (`provider_unavailable`) for `codex`.

### Path B: Core task lifecycle (`submit` -> `authorize` -> `start`)

1. Register repository, profile, and sandbox (setup step), then `validate`, `submit`, `authorize`, and `start`.
2. Inspect progress and retained records with `status <run_id> --json`, `events <run_id> --json`, and `result <run_id> --json`.
3. Without a configured reviewer (`review` extra absent), a core run reaches verification and stops with `state: "blocked"` and blocker `required_review_missing`. With a misconfigured required reviewer, preflight refuses before starting work (`review_executable_missing` or `review_artifact_mismatch`).

### Recovery after interruption, timeout, or failure

See [references/recovery.md](references/recovery.md) for the exact reconciliation sequence:
1. Never retry blindly, never switch provider/model/account, and never delete or reset `--state-dir`.
2. Inspect retained state first (`provider-operation`, `status`, `result`, or `events` for core runs).
3. Reconcile with the observed revision:
   ```sh
   code-sensei --state-dir "$STATE" reconcile "$RUN_ID" --key "$RECONCILE_KEY" --expected-revision "$REV" --json
   ```
   - **Known terminal process (Control 3a):** When the `running` event persisted a matching `process_receipt` matching `process.json`, `reconcile` exits `0` with `status: "observed"`.
   - **Missing or conflicting process evidence (Control 3b):** When `process.json` exists with a missing or non-matching `process_receipt` (for example, if pre-release workspace verification stopped before the `running` event was written), `reconcile` refuses with exit `4`, `provider_control_process_conflict`, and `effect_outcome: "uncertain"`. Stop immediately: do **not** run follow-on `cancel`, dispatch a second attempt, create a new key/successor/workspace, or claim a refund/settlement.
4. Only when `reconcile` confirmed a known terminal process and cancellation is separately authorized, `cancel` exits `0` with `status: "observation_only"`.
5. Only after known cessation and explicit user authorization may a fresh attempt be started with a new `--key`.

## Staged workflow execution & repair (`ImplementationPlanner` -> `Coder` -> `SelfReviewer`)

When running under the staged workflow (`code-sensei staged-workflow`, see `docs/staged-workflow.md`):
- Build a fresh, versioned six-key outbound envelope (`sensei.code.<stage>-input/1.0`) for **every** stage call—including repair/retry passes—using `staged-workflow project --stage STAGE --request REQ --json`.
- Never carry growing chat history across calls or retries: `chat_history`, `messages`, `conversation_history`, `prior_turns`, and undeclared fields are rejected (`stage_projection_invalid`), and `chat_history_included: false` is bound on every payload and receipt.
- Pass only declared upstream field projections, pinned `qualified_skills`, and (on a bounded `Coder` repair pass) the projected `RepairFindings/v1` and targeted diagnostic.
- Record stage artifacts durably with `staged-workflow record-plan`, `record-proposal` (`claims_are_evidence: false`), and `record-self-review` (`self_review_only: true`, `substitutes_for_review: false`, `substitutes_for_qa: false`).
- On an upstream revision (for example revising `ImplementationPlan/v1`), use `staged-workflow invalidate` so only dependent downstream receipts (`Coder`, `SelfReviewer`) are invalidated while unaffected upstream receipts stay valid.
- Never fall back to another route if a stage override is unavailable (`stage_route_unavailable`).

## Stop conditions

Stop immediately and report a hold if:
- `run` returns `operation_key_conflict` (exit `3`), `provider_local_or_protocol_failure` (exit `1`), or `timed_out: true` (exit `1`).
- A core run stops with `state: "blocked"` (`required_review_missing`) or preflight refuses (`review_executable_missing` / `review_artifact_mismatch`).
- Cessation is uncertain or the store is locked/unavailable.
- The next step would require changing provider/model/account, widening `writable_paths` or budget, or resetting `--state-dir`.

## Examples

See [references/examples.md](references/examples.md) for runnable offline examples using the bundled synthetic double (`scripts/synthetic_codex_double.py`) and driver (`scripts/run_run_examples.py`).

## Install, update, remove

See [references/install.md](references/install.md) for copying this single folder from a reviewed commit SHA, checking for custom copies, updating, and removing without touching global settings.
