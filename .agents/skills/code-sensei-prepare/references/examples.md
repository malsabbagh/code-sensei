# Examples: `code-sensei-prepare`

All examples use synthetic local inputs, zero credentials, and zero live provider calls. They require only the installed core `code-sensei` package (no `review` extra), `git`, and Python 3.11+ stdlib.

Run the complete self-contained demonstration from any scratch directory:

```sh
python3 .agents/skills/code-sensei-prepare/scripts/run_prepare_examples.py --work-dir /tmp/prepare-demo
```

The script exits `0` and prints a compact JSON summary of every observed exit code, route ranking, refusal code, and side-effect check.

## Example 1: Missing store and existing synthetic store inspection

1. **Absent store (`--existing-state`):**
   ```sh
   code-sensei --state-dir "$WORK/absent-state" providers --existing-state --json
   ```
   - Expected exit code: `4` (`errors[0].code == "store_missing"`).
   - Observable writes: none; `$WORK/absent-state` does not exist and no locks are created.

2. **Existing synthetic store (`--existing-state`):**
   After configuring a synthetic `codex` double in `$WORK/state` (a separate setup step), inspect read-only:
   ```sh
   code-sensei --state-dir "$WORK/state" providers --existing-state --json
   code-sensei --state-dir "$WORK/state" prepare-provider-task codex --request "$WORK/task-request.json" --existing-state --json
   ```
   - Expected exit codes: `0` for both commands.
   - `providers` reports `configured: true`, `experimental: true`, `production_dispatch: "unsupported"`, `hard_cost_cap: "unsupported"`, `hard_token_cap: "unsupported"`.
   - `prepare-provider-task` returns `data.digest` (`plan_digest`), `data.intent_digest`, `data.writable_outputs`, and `data.read_context`.
   - Unconfigured implemented provider (`prepare-provider-task claude-code ... --existing-state --json`) exits `3` (`provider_not_configured`).
   - Unsupported provider (`prepare-provider-task cursor ... --existing-state --json`) exits `3` (`provider_unavailable`).
   - Observable writes: zero provider calls, zero new locks, zero SQLite row or blob changes.

3. **Local budget bounds (`provider-budget`):**
   ```sh
   code-sensei --state-dir "$WORK/state" provider-budget codex --request "$WORK/task-request.json" --json
   ```
   - Expected exit code: `0`.
   - Reports `model_free: true`, `controller_submissions: 0`, `prompt_bytes`, `limits`, and `response_fit_guaranteed: false`.

## Example 2: Simple vs. complex routing, `no_qualified_route`, and restart recovery

Using `assets/routes-inventory.json`:
- `fast-local`: `healthy`, `expected_effectiveness: 650`, `measured_cost_units: 100`.
- `deep-local`: `healthy`, `expected_effectiveness: 920`, `measured_cost_units: 500`.
- `down-local`: `health: "unavailable"` (disqualified as `route_unavailable`).
- `unqualified-local`: `qualified: false` (disqualified as `unqualified`).
- `live-remote`: `route_mode: "live_provider"` (disqualified as `live_provider_not_enabled` when `allow_live_routes: false`).

1. **Simple story (`task_complexity: "simple"`, `max_cost_units: 1000`):**
   ```sh
   code-sensei --state-dir "$WORK/routing-state" story-routing select --request "$WORK/select-simple.json" --json
   ```
   - Expected exit code: `0`.
   - Selects `fast-local` (`cost_basis: "measured"`), records `selection_sha256`, `routes_snapshot_sha256`, and `selection_ranking` distinguishing `route_unavailable`, `unqualified`, and `live_provider_not_enabled`.

2. **Complex story (`task_complexity: "complex"`, `max_cost_units: 1000`):**
   ```sh
   code-sensei --state-dir "$WORK/routing-state" story-routing select --request "$WORK/select-complex.json" --json
   ```
   - Expected exit code: `0`.
   - Selects `deep-local` (highest effectiveness among healthy in-budget routes).

3. **Over-budget refusal (`max_cost_units: 50`):**
   ```sh
   code-sensei --state-dir "$WORK/routing-state" story-routing select --request "$WORK/select-overbudget.json" --json
   code-sensei --state-dir "$WORK/routing-state" story-routing read --run-id "$REFUSED_RUN_ID" --json
   ```
   - `select` exits `3` (`no_qualified_route`).
   - `read` exits `0` and returns `state: "refused"`, `selected_route: null`, `refusal.dispatches_attempted: 0`, and `"exceeds_cost_budget"` in `refusal.reasons`.

4. **Changed inventory refusal and restart recovery:**
   Re-running `story-routing select` with the simple story's `run_id` and a modified route inventory exits `3` (`story_routing_conflict`).
   Running `story-routing read --run-id "$SIMPLE_RUN_ID" --json` in a fresh process exits `0` and recovers the exact original `selected_route`, `routes_snapshot_sha256`, and `selection_sha256`.
