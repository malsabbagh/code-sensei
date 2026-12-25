---
name: code-sensei-prepare
description: Inspect Code Sensei configuration, capability boundaries, execution modes, and story routing policy; prepare scoped provider tasks; and persist an explicit, authorized story route selection without dispatching work or calling a live provider. Use when checking whether Code Sensei can handle a story under current setup and budget, diagnosing unavailable, unsupported, or over-budget routes, or selecting a qualified route. Not for running an implementation attempt, recovering an interrupted run, freezing a committed candidate, or qualifying a live provider.
---

# `code-sensei-prepare`

Inspect Code Sensei configuration, capability limits, and story routing eligibility, or persist an authorized route selection for a bounded story without dispatching work.

## When to use / when not to use

Use this skill for read-only inspection, capability diagnosis, task preparation, and explicit route selection before execution.

Example prompts that **should** select this skill:
- "Can Code Sensei handle this story with my current setup and budget?"
- "Inspect my existing Code Sensei state store without modifying it and list configured providers and their limits."
- "Compare eligible routes for a simple versus complex story and record an authorized `story-routing select` decision."

Example prompts that **should not** select this skill:
- "Run this approved story and recover my interrupted Codex attempt." (Implementation execution and recovery job.)
- "Freeze this committed change for independent review and verify the build receipt." (Candidate freeze and build-receipt verification job.)
- "Enable and qualify live Codex production dispatch on this host." (Live provider qualification and owner governance decision; out of scope for skills.)

## Before you start

Verify the installed CLI, bundled guides, and policy surfaces without opening any state store:

```sh
code-sensei --version
code-sensei --help
code-sensei guide operations
code-sensei execution-modes --json
code-sensei story-routing-policy --json
```

Expected:
- `code-sensei --version` prints `code-sensei 0.1.0a1 (API/schema 1.0)` (exit `0`).
- `code-sensei guide operations` prints the bundled operations guide (exit `0`).
- `code-sensei execution-modes --json` reports `default_backend: "direct-local"`, `silent_fallback_allowed: false`, and platform-specific descendant cessation limits (exit `0`).
- `code-sensei story-routing-policy --json` reports `profile: "code-sensei.story-routing/1"`, `new_providers_enabled: false`, `silent_fallback: false`, and `dispatch_authorized: false` (exit `0`).

If `code-sensei` is missing or older than `0.1.0a1` (lacking `execution-modes`, `story-routing-policy`, or `--existing-state`), stop with zero unintended work and tell the user to install the reviewed core wheel (`code-sensei` without the optional `review` extra is sufficient).

Prerequisites and scope:
- Trusted single-operator POSIX filesystem (`--state-dir` must be private, operator-owned, and free of symlinks).
- Git available for repository inspection (`prepare-provider-task`, `provider-budget`, `story-routing select`).
- Credentials remain native-owned and referenced only by path/profile, never placed in JSON requests, repository files, or logs.
- Keep initialization (`configure-provider`, `register-repository`, `register-profile`) and reconfiguration separate from read-only inspection. `doctor` reports tool presence and static unmet production requirements without inference or login, but opens the selected state store when `--profile-id` is supplied.

## Effects and permissions

| Operation | Reads | Writes | Network / inference / external | Explicit permission required |
| --- | --- | --- | --- | --- |
| `--version`, `--help`, `guide operations`, `execution-modes --json`, `story-routing-policy --json` | Installed package resources | None | None | No |
| `doctor --json` (without `--profile-id`) | `PATH` tool presence, static contract | Initializes `--state-dir` if absent (pass an existing private dir or omit only if default store creation is acceptable) | None | Yes if initializing a new store |
| `--state-dir STATE providers --existing-state --json` | Existing SQLite store read-only | None (SQLite may touch transient `-shm` on an existing WAL store; absent/empty store stays untouched) | None | No |
| `--state-dir STATE prepare-provider-task PROVIDER --request REQ --existing-state --json` | Existing store read-only, clean Git repo, declared files | None | None | No |
| `--state-dir STATE provider-budget PROVIDER --request REQ --json` | Existing store, clean Git repo, declared files | Initializes store if absent; no submission claim | None | Yes if store does not exist |
| `--state-dir STATE story-routing select --request REQ --json` | Git base commit, request JSON, store | Persists route snapshot, ranking, `selection_sha256` (or retained refusal) in `--state-dir` | None (zero dispatches) | Yes (authorized selection) |
| `--state-dir STATE story-routing read --run-id RUN --json` | Existing store | None (reads retained blob) | None | No |
| `configure-provider`, `register-repository`, `register-profile` | Config/executable/repo | Mutates `--state-dir` | None | Yes (separate setup action) |

## Workflow

1. **Check capabilities and policy first.** Run `--version`, `execution-modes --json`, and `story-routing-policy --json`. Confirm `direct-local` default, no silent fallback, and no live provider promotion.
2. **Inspect an existing store without mutating it.** Use `--state-dir STATE providers --existing-state --json` and, for `codex`, `claude-code`, or `antigravity`, `prepare-provider-task PROVIDER --request REQ --existing-state --json`.
   - Absent or empty `STATE` exits `4` (`store_missing`) and leaves the path untouched.
   - Missing `--state-dir` with `--existing-state` exits `2` (`state_dir_required`).
   - Missing coordination locks exit `5` (`store_unavailable`) without recreating locks.
   - Unconfigured implemented provider exits `3` (`provider_not_configured`); unimplemented provider exits `3` (`provider_unavailable`).
3. **Check local bounds with `provider-budget`.** `provider-budget` reports `prompt_bytes`, `plan_digest`, `intent_digest`, and local `limits` (`attempt_seconds`, `max_output_bytes`, `max_protocol_records`, `max_record_bytes`, `max_proposal_bytes`, `max_controller_submissions`) with `controller_submissions: 0` and `response_fit_guaranteed: false`. It bounds local capture and deadlines only; hard token/cost caps and remote usage remain unsupported/unknown.
4. **Translate the story into closed inputs.** Capture `criteria`, `permitted_write_scope`, `permitted_effects`, `required_capabilities`, `data_restrictions`, `task_complexity` (`simple`, `standard`, or `complex`), `budget` (`max_cost_units`, `max_attempts`), and `escalation_policy`. Preserve the authorized provider, model, account, and context policy (`include` or supported partial `native-only`; `exclude` is unsupported). Keep requested model/effort/context distinct from what a host actually observes. Separate synthetic fixtures, configured experimental manual proposals, and unqualified production paths (`runtime_policy_unsupported`).
5. **Apply deterministic ranking rules.** Eligible routes must be `qualified: true`, not `health: "unavailable"`, satisfy all `required_capabilities` and `data_restrictions`, stay within `budget.max_cost_units`, meet `min_expected_effectiveness` if set, and avoid `route_mode: "live_provider"` unless `allow_live_routes: true`.
   - Health tier: `healthy` before `degraded`.
   - `simple`: lowest effective cost (`measured` preferred over `estimated` on tie), then highest `expected_effectiveness`, then lexical `route_id`.
   - `standard` and `complex`: highest `expected_effectiveness`, then lowest effective cost (`measured` preferred over `estimated`), then lexical `route_id`.
6. **Persist selection only when authorized.** Run `story-routing select --request REQ --json`. Retain `selection_reason`, `routes_snapshot_sha256`, `eligibility_inputs_sha256`, and `selection_sha256`. On `no_qualified_route` (exit `3`), the refusal is persisted with `dispatches_attempted: 0`; inspect it with `story-routing read --run-id RUN --json`.
7. **Return the decision.** Report available routes, disqualification reasons, exact constraints, missing inputs, and one safe next action. Never dispatch, escalate, or fall back during preparation.

## Staged workflow alignment (`ImplementationPlanner` -> `Coder` -> `SelfReviewer`)

When preparing work under the staged workflow (`code-sensei staged-workflow`, see `docs/staged-workflow.md`):
- Normalize `CodeTaskInput/v1` into durable keyed `PreparedTask/v1` with `staged-workflow prepare-task --request TASK --key KEY --json`.
- Configure `default_route`, explicit per-stage `stage_overrides`, and pinned `qualified_skills` (`[{skill_id, version, sha256}]`).
- Resolve each stage route with `staged-workflow resolve-route --config CFG --stage STAGE --json`. If an explicit override is unavailable, unqualified, or lacks required capabilities, fail closed (`stage_route_unavailable`) with **no hidden fallback** to `default_route`.
- Keep every outbound stage projection closed (`sensei.code.<stage>-input/1.0`) with `chat_history_included: false`; reject `chat_history`, `messages`, `conversation_history`, `prior_turns`, and undeclared fields (`stage_projection_invalid`).
- Note that staged routing/preparation is a contract and orchestration surface and does not claim live multi-agent vendor qualification.

## Stop conditions

Stop immediately and report a hold if:
- `code-sensei` is missing or lacks the required subcommands.
- `--existing-state` returns `store_missing`, `store_unavailable`, or `state_dir_required`.
- The repository is dirty, the `base_commit` is missing, or paths escape scope / hit protected paths.
- `story-routing select` returns `no_qualified_route` (exit `3`) or `story_routing_conflict` (exit `3`).
- The user asks to enable a live provider, bypass `runtime_policy_unsupported`, change accounts/budgets, or start a worker.

## Failure handling and recovery

- **Restart / repeat:** Re-running `story-routing select` with the exact same `run_id`, `operation_key`, and request replays the original decision (`replayed: true`) with the identical `selection_sha256`.
- **Changed inventory after selection:** Re-running `story-routing select` with the same `run_id` and modified routes refuses with `story_routing_conflict` (exit `3`). Recover the exact original selection and `routes_snapshot_sha256` via `story-routing read --run-id RUN --json`.
- **Evidence to keep:** Preserve `--state-dir` (SQLite database, WAL, locks, and `blobs/`), request JSON, `plan_digest`, `configuration_digest`, and `selection_sha256`. Never delete or reset a store to retry.

## Examples

See [references/examples.md](references/examples.md) for runnable offline examples covering:
1. Missing-store and existing-store read-only inspection (`--existing-state`) with zero provider calls and unchanged files.
2. Simple vs. complex story ranking, `no_qualified_route` retained refusal with zero dispatches, and restart recovery after inventory changes.

Bundled synthetic inputs live in `assets/` (`routes-inventory.json`, `provider-profile.template.json`, `task-request.template.json`) and helper `scripts/run_prepare_examples.py`.

## Install, update, remove

See [references/install.md](references/install.md) for copying this single folder from a reviewed commit SHA, checking for custom copies, updating, and removing without touching global settings.
