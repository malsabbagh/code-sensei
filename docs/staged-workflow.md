# Staged Standalone Implementation Workflow

This document describes the target contract and durable local orchestration layer
for refining standalone implementation into three separately configurable stages:

```text
CodeTaskInput/v1 -> PreparedTask/v1
                 -> ImplementationPlanner (ImplementationPlanInput/v1 -> ImplementationPlan/v1)
                 -> Coder                 (WorkerInput/v1             -> WorkerProposal/v1)
                 -> SelfReviewer          (SelfReviewInput/v1         -> RepairFindings/v1)
```

> **Scope & Honesty Boundary:** This module (`code_sensei.staged_workflow`)
> records **offline contract and orchestration metadata only** (matching
> `story_routing` and `requirement_handoff`, with caller trust bounded by OS
> access to `--state-dir`). It does **not** mutate Git worktrees, does **not**
> dispatch live executors, does **not** claim live multi-agent vendor
> qualification, does **not** enable hidden fallback across providers or models,
> and confers **no** execution, review, QA, or publication authority. Independent
> `ReviewSensei` and `QASensei` verification remain mandatory.

## Schemas (`src/code_sensei/resources/schemas/v2.14/`)

| Artifact / Config | Schema ID | File |
| --- | --- | --- |
| Routing & skill config | `sensei.code.staged-workflow-config/1` | `staged-workflow-config-v1.schema.json` |
| Prepared task | `sensei.code.prepared-task/1.0` | `prepared-task-v1.schema.json` |
| Implementation plan | `sensei.code.implementation-plan/1.0` | `implementation-plan-v1.schema.json` |
| Coder proposal | `sensei.code.worker-proposal/1.0` | `worker-proposal-v1.schema.json` |
| Self-review findings | `sensei.code.repair-findings/1.0` | `repair-findings-v1.schema.json` |

All JSON payloads are strict (no Python floats, NaN, or Infinity), content-addressed,
and screened for recognizable credentials. Persistence reuses `Store.put_blob` and
`settings` without altering SQLite `user_version=13`.

## Common Outbound Stage Envelope

Every stage projection (`build_planner_input`, `build_coder_input`,
`build_self_reviewer_input`, or `code-sensei staged-workflow project`) emits the
exact six-key outbound envelope:

```json
{
  "schema": "sensei.code.<stage>-input/1.0",
  "stage": "<stage>",
  "subject": {"repo": "<repo>", "base": "<base>", "head": "<head-or-null>"},
  "request_digest": "<sha256>",
  "upstream": [
    {
      "artifact_id": "<id>",
      "artifact_digest": "<sha256>",
      "projection_digest": "<sha256>"
    }
  ],
  "payload": {"<only-allowed-fields>": "<sanitized-value>"}
}
```

### No Growing Chat History & Sentinel Isolation

- Every call (including bounded repair/retry passes) receives **only** declared
  versioned field projections plus pinned `qualified_skills` (`[{skill_id, version, sha256}]`).
- `chat_history`, `messages`, `conversation_history`, `prior_turns`, and any
  undeclared field are explicitly rejected with `stage_projection_invalid`.
- Every payload and receipt binds `chat_history_included: false`.
- Upstream artifacts are projected via strict field allowlists: undeclared keys
  (such as injected sentinels) are dropped and never copied downstream or hashed
  into `projection_digest`.
- Wrong-subject upstream artifacts (`repo`, `base`, or `prepared_task_digest`
  mismatch) fail closed with `stage_subject_mismatch`.
- An optional pluggable `sanitizer` callable is invoked on the outbound `payload`
  for every stage call (including repair passes) before `request_digest` is computed,
  providing a clean seam for `SanitizationSession` integration.

## Stage Routing & No Hidden Fallback

`staged-workflow-config/1` accepts:

- `default_route`: default `{provider, model, route_id?, harness?, profile_id?, route_mode?, qualified?, health?, capabilities?}`
- `stage_overrides`: optional per-stage route overrides keyed by `ImplementationPlanner`, `Coder`, `SelfReviewer`
- `qualified_skills`: optional per-stage pinned `[{skill_id, version, sha256}]`

`resolve_stage_route` evaluates the explicit stage override when present, otherwise
`default_route`. If the resolved route is unavailable, unqualified, or missing any
required capability, resolution fails closed with `stage_route_unavailable` and
never falls back to `default_route` or another provider/model.

## Common Stage Receipt & Durable Idempotency

Every recorded stage receipt includes:
`stage`, `schema`, `artifact_id`, `operation_id`, `attempt_id`, `requested_route`,
`observed_route` (`"unknown"` where unavailable), `method_version`, `prompt_version`,
`qualified_skills`, `input_digest`, `output_digest`, `predecessor_digests`,
`sanitizer`, `calls`, `usage_cost` (`"unknown"` where unavailable), `status`,
`limitations`, `chat_history_included` (`false`), and `invalidation`.

Records are keyed by `(run_id, stage, operation_key)`:
- Exact replay returns the retained artifact and receipt with `replayed: true` and
  `invocations_performed: 0`.
- Reusing the same key with mutated inputs fails with `operation_key_conflict` (exit `4`).

## Stage Invariants & Non-Substitution

- `ImplementationPlan/v1`: strictly ascending step `order`, unique `step_id`, all
  `target_paths` and `scope_summary` paths inside `permitted_write_scope` (no scope expansion).
- `WorkerProposal/v1`: bound to `plan_digest`, `selected_step_ids`, and `base_commit`;
  `changed_paths` inside `permitted_write_scope`; `claims_are_evidence: false`.
- `RepairFindings/v1`: bound to `actual_diff_sha256` and `candidate_commit`;
  `self_review_only: true`, `substitutes_for_review: false`,
  `substitutes_for_qa: false`, `delivery_authorized: false`, `publication: null`.
  A clean self-review cannot coexist with blocking findings.

## Partial Replan & Selective Invalidation

`invalidate_dependents` (or revising an upstream stage artifact with a new key)
marks **only** dependent downstream stage receipts as `status: "invalidated"` while
preserving unaffected upstream receipts and retaining invalidated history:

- Revising `PreparedTask` invalidates `ImplementationPlanner`, `Coder`, `SelfReviewer`.
- Revising `ImplementationPlanner` invalidates `Coder`, `SelfReviewer` (keeps `PreparedTask` valid).
- Revising `Coder` invalidates `SelfReviewer` (keeps `PreparedTask` and `ImplementationPlanner` valid).

## CLI Surface

```sh
code-sensei --state-dir "$STATE" staged-workflow prepare-task --request task.json --key op-prep --json
code-sensei staged-workflow resolve-route --config stage-config.json --stage Coder --available-routes routes.json --require-capability edit --json
code-sensei staged-workflow project --stage ImplementationPlanner --request project-req.json --json
code-sensei --state-dir "$STATE" staged-workflow record-plan --request plan-rec.json --key op-plan --json
code-sensei --state-dir "$STATE" staged-workflow record-proposal --request prop-rec.json --key op-prop --json
code-sensei --state-dir "$STATE" staged-workflow record-self-review --request sr-rec.json --key op-sr --json
code-sensei --state-dir "$STATE" staged-workflow invalidate --run-id "$RUN_ID" --revised-stage ImplementationPlanner --reason "Adjusted step scope" --json
code-sensei --state-dir "$STATE" staged-workflow status --run-id "$RUN_ID" --json
code-sensei --state-dir "$STATE" staged-workflow run --repository "$REPO" --base-commit "$BASE" --config stage-config.json --task task.json --run-id "$RUN_ID" --key op-live-1 --max-repairs 1 --json
code-sensei --state-dir "$STATE" staged-workflow replay --run-id "$RUN_ID" --json
```

## Live Staged Runner (`code_sensei.staged_runner`)

`src/code_sensei/staged_runner.py` extends `staged_workflow.py` (#137),
`sanitization.py` (#140), and `delivery_integrity.py` (#138) to execute
separately configured live stages inside isolated detached Git worktrees:

- **Idempotent replay:** Before invoking Git, creating worktrees, or calling
  any provider, `run_staged_workflow` checks for a frozen `CandidateHandoff/v1`
  matching `(repo, base_commit, config_digest, task_digest, max_repairs)`. Exact
  matches replay immediately with `replayed: true` and `new_model_calls: 0`;
  mutated subjects fail closed with `stage_subject_mismatch`, and mutated
  config/task/`max_repairs` fail closed with `stage_replay_conflict`.
- **Single task-scoped sanitizer:** Creates one
  `SanitizationSession(task_scope=f"staged-run:{run_id}")` applied across every
  outbound call (Planner, Coder, SelfReviewer, and repair passes) with
  `chat_history_included: false`.
- **Built-in live dispatchers:**
  - `claude-code`: invokes `claude --print --input-format text --output-format stream-json --verbose --json-schema <strict-schema> --model <model> --permission-mode dontAsk --tools "" --max-turns 3 --no-session-persistence --no-chrome --strict-mcp-config --mcp-config '{"mcpServers":{}}'` via bounded `code_sensei.process.run_bounded` (`minimal_environment(runtime_parent=True)`). Accepts `tools: ["StructuredOutput"]` in `system/init` (rejects any other tool), parses exact decimal cost strings without Python floats, and fails closed on non-zero exit, timeout, error result, missing `structured_output`, or schema violation.
  - `codex`: invokes `codex exec --json --sandbox read-only --skip-git-repo-check --model <model> --output-schema <schema_file> --output-last-message <out_file> -` via bounded `code_sensei.process.run_bounded` (`minimal_environment(runtime_parent=True)`). Parses `thread.started` and `turn.completed`, keeps `observed_route: "unknown"` (Codex JSONL does not report model name), and validates strict JSON from `<out_file>`.
  - Unsupported or unavailable routes fail closed with `stage_route_unavailable`
    (zero hidden fallback to `default_route`).
- **Placeholder rehydration on write-back:** Before writing Coder `changes` into
  the isolated candidate Git worktree, `SanitizationSession.rehydrate_text`
  restores task-local placeholders from the strictly in-memory mapping so
  placeholders (such as `<<CS_EMAIL_1>>`) are not committed verbatim. Any
  unmapped or ambiguous `<<CS_...>>` placeholder fails closed with
  `stage_sanitization_rehydration_failed`.
- **Isolated worktree & `#138` reconciliation:** Coder writes only allowlisted
  non-empty relative paths inside a detached worktree at `base_commit`
  (rejecting empty candidate diffs, absolute paths, traversal, `.git`, and
  symlinks). Worktree cleanup failures surface `git_worktree_cleanup_failed`
  rather than silently deleting directories. Independent checks execute with
  `PYTHONDONTWRITEBYTECODE=1` and `observed_by="code-sensei-runner"`.
  `reconcile_delivery_integrity` verifies the actual committed tree and
  independent checks before `build_candidate_handoff` freezes
  `CandidateHandoff/v1` (`qa_passed: false`, `native_review_approved: false`,
  `delivery_authorized: false`, `publication: null`).

### Redacted Installed-Wheel Live Acceptance Evidence (macOS)

Executed against the audited `code_sensei-0.1.0a1-py3-none-any.whl` installed
into a disposable venv on a benign scoped Python fixture repo (synthetic email
comment redacted before egress; no raw prompts, transcripts, session IDs, thread
IDs, credentials, or local paths retained):

#### 1. Full Live 3-Stage CLI Run + Replay (`code-sensei staged-workflow run` / `replay`)

| Stage | Requested Route | Observed Route | Calls | Usage / Cost | Status |
| --- | --- | --- | --- | --- | --- |
| `ImplementationPlanner` | `claude-code/sonnet` | `claude-code/claude-sonnet-5` (`tools: ["StructuredOutput"]`) | 1 | `input=1`, `output=377`, `cache_create=3982`, `cache_read=9325`, `total_cost_usd="0.024963000000000003"` | `valid` |
| `Coder` | `codex/gpt-5.6-luna` | `"unknown"` (Codex JSONL omits model) | 1 | `input=25390`, `cached=23040`, `output=481`, `reasoning=318`, `total_cost_usd="unknown"` | `valid` |
| `SelfReviewer` | `claude-code/haiku` | `claude-code/claude-haiku-4-5-20251001` (`tools: ["StructuredOutput"]`) | 1 | `input=9`, `output=974`, `cache_create=3395`, `cache_read=6741`, `total_cost_usd="0.01128685"` | `valid` |

- Sanitization: `status: "sanitized"`, `redaction_count: 1`, `categories_detected: ["EMAIL"]`.
- Independent check: `unit-calc` (`passed`, `exit_code: 0`, `observed_by: "code-sensei-runner"`).
- Reconciliation & handoff: `verified_pass`, frozen `CandidateHandoff/v1` digest
  `e8a44c032ccb285d5701663113d365d96edf3b1d6abece3caa869722f8c2dfde`
  (`qa_passed: false`, `native_review_approved: false`, `delivery_authorized: false`, `publication: null`).
- Replay: `replayed: true`, `new_model_calls: 0`, matching handoff digest.

#### 2. Live Bounded Repair-Loop Acceptance (`SelfReviewer` -> `Coder` Repair)

In a separate run against the same fixture, `Coder` attempt 0 was intentionally
seeded with a missing `low > high` `ValueError` guard (labeled honestly as
`seeded-fixture/attempt-0-defect-seed`). All other calls (`ImplementationPlanner`,
both `SelfReviewer` passes, and `Coder` repair attempt 1) executed live:

| Stage / Attempt | Requested Route | Observed Route | Calls | Usage / Cost | Status |
| --- | --- | --- | --- | --- | --- |
| `ImplementationPlanner` (0) | `claude-code/sonnet` | `claude-code/claude-sonnet-5` | 1 | `input=5`, `output=1209`, `cache_create=4792`, `cache_read=36330`, `total_cost_usd="0.048572000000000004"` | `valid` |
| `Coder` (0, seeded defect) | `codex/gpt-5.6-luna` | `seeded-fixture/attempt-0-defect-seed` | 1 | `"unknown"` | `valid` |
| `SelfReviewer` (0) | `claude-code/haiku` | `claude-code/claude-haiku-4-5-20251001` | 1 | `input=9`, `output=1405`, `cache_create=3373`, `cache_read=6741`, `total_cost_usd="0.01339235"` | `invalidated` |
| `Coder` (1, live repair) | `codex/gpt-5.6-luna` | `"unknown"` | 1 | `input=25656`, `output=437`, `reasoning=273`, `total_cost_usd="unknown"` | `valid` |
| `SelfReviewer` (1) | `claude-code/haiku` | `claude-code/claude-haiku-4-5-20251001` | 1 | `input=9`, `output=1399`, `cache_create=3405`, `cache_read=6741`, `total_cost_usd="0.01343435"` | `valid` |

- Live `SelfReviewer` attempt 0 detected the seeded defect as blocking and
  triggered repair; its receipt was automatically invalidated once `Coder`
  attempt 1 was recorded.
- Reconciliation & handoff: `verified_pass`, frozen `CandidateHandoff/v1` digest
  `7ce589657c7f0d80b5cb4134e62351b2bea4495c564f55741bb9bc32e1bebe16`; replay
  returned `replayed: true`, `new_model_calls: 0`.

#### 3. Early Live Refusals Observed & Resolved

- Attempt 1 failed closed with `stage_scope_violation` when `ImplementationPlanner`
  placed prose in `scope_summary`; tightened system instructions to require bare
  relative POSIX paths.
- Attempt 2 passed all 3 live stages and independent unit tests (`exit_code: 0`)
  but `#138` rejected with `unsubstantiated_completion_claim` when `Coder` placed
  prose (`"unit-calc not run"`) in `claimed_checks`/`claimed_outcomes`; tightened
  Coder instructions so `claimed_checks` stays `[]` and claims contain bare IDs only.

### Known Gaps & Boundaries

- **Early macOS run observation vs current code:** The initial macOS runs
  recorded above predated in-memory placeholder rehydration on write-back
  (`SanitizationSession.rehydrate_text`), so that historical fixture diff
  retained `<<CS_EMAIL_1>>`. Post-review live smoke on macOS using
  `code_sensei.process.run_bounded` (`_provider_environment()` adding only
  `USER`/`LOGNAME`/`TMPDIR` on top of `minimal_environment(runtime_parent=True)`
  for Keychain auth) verified `verified_pass`, frozen handoff digest
  `3305a05c67b12331c9e6fcd633cf5095fcf0d004845f298b6e49f413cefbb923`,
  `replay` with `new_model_calls: 0`, original email restored in the committed
  candidate file, and zero `<<CS_EMAIL_1>>` placeholder remaining.
  (`ImplementationPlanner`: `claude-sonnet-5`, `total_cost_usd="0.04799325"`;
  `Coder`: `codex/gpt-5.6-luna`, observed `"unknown"`, `input=24404`,
  `output=439`, `reasoning=269`, `total_cost_usd="unknown"`;
  `SelfReviewer`: `claude-haiku-4-5-20251001`,
  `total_cost_usd="0.017717499999999997"`.)
- **No independent authority:** Independent `ReviewSensei` and `QASensei`
  acceptance gates remain mandatory after `SelfReviewer` and `CandidateHandoff/v1`.
- **Single-host macOS observation only:** Installed-wheel live runs above were
  executed on macOS only and do not constitute Linux/Windows or CI-pinned vendor
  qualification.

## Remaining Story Coverage Under Epic #13

This implementation delivers the versioned staged workflow contracts, strict
allowlisted envelope projections, per-stage routing resolution without hidden
fallback, task-scoped `SanitizationSession` integration with in-memory
rehydration, bounded-process live stage runner with bounded repair, `#138`
reconciliation, frozen `CandidateHandoff/v1` replay, and durable keyed stage
receipts. It does **not** complete:

- Cross-platform (Linux/Windows) live multi-stage vendor qualification.
- Independent `ReviewSensei` and `QASensei` acceptance gates, which remain
  mandatory after `SelfReviewer`.

## Extensible Persona Workflow Overlays (Epic #146: #147–#150)

`src/code_sensei/persona_workflow.py` packages the built-in default recipe
`code.implementation/1` (`ImplementationPlanner` -> `Coder` -> `SelfReviewer`)
as the single source of truth for built-in prompts and port metadata, and adds
declarative zero-code-loading overlays (`sensei.code.persona-overlay/1`):

- **New v2.14 schemas:** `persona-overlay-v1.schema.json`,
  `advisory-output-v1.schema.json`, `effective-workflow-v1.schema.json`, plus
  optional `named_routes` in `staged-workflow-config-v1.schema.json`.
- **Safe overlay loading:** Rejects symlinks (overlay, leaf, and intermediate
  directories), `..` traversal, absolute prompt paths, non-regular files, and
  files over 64 KiB. Public receipts and `explain` output retain only
  config-relative `prompt_source` strings and SHA-256 digests (no host paths or
  raw prompt text).
- **Mandatory stage protection & port ordering:** Built-in stages cannot be
  removed or reordered. Added specialists must use `kind: "advisory/1"` (read-only),
  read only declared ports whose producer order strictly precedes `before`
  (`prepared.*`, `source.snippets`, `plan.*`, `coder.*`), and deliver only to a
  declared downstream `<Stage>.advice` port. Optional advisory failures emit
  typed `status: "absent_optional"`; mandatory failures fail closed.
- **Zero hidden fallback:** Explicit route objects and `named_routes` refs are
  validated via `resolve_stage_route` (`required_capabilities=("structured_output",)`
  for advisory specialists). Missing refs fail with `persona_route_unknown`;
  unavailable/incapable routes fail with `stage_route_unavailable`.
- **Default golden projection preservation:** When `advice is None`, no
  `"advice"` key is added to built-in stage input envelopes.
- **Selective stage reuse (`--base-run-id`):** Completed runs persist a frozen
  per-stage cache (`staged-live-stage-cache:{run_id}`) keyed by semantic input
  fingerprints (`stage_id`, recipe, `prompt_sha256`, `prompt_version`, resolved
  route, `qualified_skills`, and semantic payload digest). Reruns matching
  `(repository, base_commit)` reuse unaffected upstream stages with `0` new
  model calls and re-execute only changed/dependent stages.

### CLI Surface

```sh
code-sensei staged-workflow explain --config stage-config.json [--overlay overlay.json] [--available-routes routes.json] --json
code-sensei --state-dir "$STATE" staged-workflow run --repository "$REPO" --base-commit "$BASE" --config stage-config.json [--overlay overlay.json] [--base-run-id "$BASE_RUN"] --task task.json --run-id "$RUN_ID" --key op-live-1 --json
code-sensei --state-dir "$STATE" staged-workflow replay --run-id "$RUN_ID" --json
```

### Redacted Installed-Wheel Live #150 Qualification Evidence (macOS)

Executed against the freshly built and audited candidate wheel installed into a
clean disposable venv `site-packages` on a disposable real Git fixture repo
(no host paths, raw prompts, transcripts, session IDs, thread IDs, or
credentials retained):

- **Candidate artifacts:**
  - Wheel (`code_sensei-0.1.0a1-py3-none-any.whl`) SHA-256 (pre-doc rebuild):
    `65eda27ae3de2c253e75a7167965c741fde8218ea17f52665755b6282188bf5c`
  - Normalized sdist (`code_sensei-0.1.0a1.tar.gz`) SHA-256 (pre-doc rebuild):
    `36fc9c0d7d302785324bca0248445356d4680b531875f17b2662d31dc707d892`
- **1. Offline `explain` (zero calls, zero writes):**
  - Default stage order: `["ImplementationPlanner", "Coder", "SelfReviewer"]`,
    `effective_workflow_digest`: `6a742efd22dbbe238a59bf56d991720b212072571ef47b3f5121f300915e6fd8`.
  - Overlay stage order: `["ImplementationPlanner", "api-compatibility", "Coder", "SelfReviewer"]`,
    `overlay_sha256`: `ada4a5a4b8b2fc948a1cd3bdba470f632a663a660f540e090de66c3cde390435`,
    `effective_workflow_digest`: `6b1b611d96ab91a072712430f4ea06eda37e224c969a10b50cdbf5477d32f625`.
  - Invariants on both: `calls_performed: 0`, `workspace_mutated: false`,
    `dynamic_code_loaded: false`, `fallback_used: false`.
- **2. Built-in default `code.implementation/1` live repair run (`verified_pass: true`):**
  - `attempts: 2`, `repairs_performed: 1`, `total_model_calls: 5` (live
    `ImplementationPlanner` on `claude-sonnet-5`, `total_cost_usd="0.04706975000000001"`;
    seeded attempt-0 `Coder` defect; live `SelfReviewer` on
    `claude-haiku-4-5-20251001` catching defect and invalidated after repair;
    live `Coder` repair on `codex/gpt-5.6-luna`, observed `"unknown"`,
    `total_cost_usd="unknown"`; live `SelfReviewer` pass 2 on
    `claude-haiku-4-5-20251001`, `total_cost_usd="0.017750000000000002"`).
  - Frozen `CandidateHandoff/v1` digest:
    `8feb9a17175867e617b138624d19d6f79903fd53aee5387443be73458e4dd076`.
- **3. Extended live overlay run (4 separate live CLI calls, `verified_pass: true`):**

| Stage | Requested Route | Observed Route | Calls | Usage / Cost | Prompt Source / SHA-256 Prefix |
| --- | --- | --- | --- | --- | --- |
| `ImplementationPlanner` | `claude-code/sonnet` | `claude-code/claude-sonnet-5` | 1 | `total_cost_usd="0.0359909"` | `builtin:ImplementationPlanner` (`b701d296...`) |
| `api-compatibility` | `named_route:advisory_haiku` | `claude-code/claude-haiku-4-5-20251001` | 1 | `total_cost_usd="0.018930250000000003"` | `prompts/api-compat.md` (`04ad512e...`) |
| `Coder` | `codex/gpt-5.6-luna` | `"unknown"` | 1 | `input=24861`, `output=268`, `reasoning=98`, `total_cost_usd="unknown"` | `builtin:Coder` (`25be3949...`) |
| `SelfReviewer` | `named_route:reviewer_sonnet` | `claude-code/claude-sonnet-5` | 1 | `total_cost_usd="0.05059785"` | `prompts/self-reviewer-strict.md` (`350691da...`) |

  - Advisory artifact `api-compatibility` (`status: "completed"`,
    `deliver_to: "Coder.advice"`) digest:
    `2e04551c43f48267212e3268c80806a0e7a58368d21c43a52e241e4d501e7e69`.
  - Frozen `CandidateHandoff/v1` digest:
    `1d68003fdb5a1141dd4ce27442c95f03122b0a7d9fe6b00f7daaec98e09819db`.
- **4. Prompt-mutated `--base-run-id` selective reuse (`verified_pass: true`):**
  - Mutated only `prompts/api-compat.md` (`04ad512e...` -> `deb292fd...`),
    producing `effective_workflow_digest`:
    `0cdff59bdb11f0826efa56a720ffeeec4fba2dc61d3cbe3fedec390cd8b3ec65`.
  - `reused_stages: ["ImplementationPlanner"]` (`calls: 0`).
  - `executed_stages: ["api-compatibility", "Coder", "SelfReviewer"]`
    (`new_model_calls: 3`; `api-compatibility`: `claude-haiku-4-5-20251001`,
    `total_cost_usd="0.018833250000000003"`; `Coder`: `codex/gpt-5.6-luna`,
    observed `"unknown"`, `input=24879`, `output=374`, `reasoning=201`,
    `total_cost_usd="unknown"`; `SelfReviewer`: `claude-sonnet-5`,
    `total_cost_usd="0.038157750000000004"`).
  - Frozen `CandidateHandoff/v1` digest:
    `77f713867d57deb85141250240d3ceae8fcafe5bd607f404412e4ca2af8b0601`.
  - Note: An initial rerun attempt failed closed with `stage_artifact_invalid`
    when `claude-haiku-4-5-20251001` omitted `structured_output`; rerunning with
    an explicit `StructuredOutput` reminder in the specialist prompt succeeded.
- **5. Unchanged `replay`:** `replayed: true`, `new_model_calls: 0`, matching
  handoff digest `77f713867d57deb85141250240d3ceae8fcafe5bd607f404412e4ca2af8b0601`.
- **6. Negative controls on installed CLI:**
  - Forward port reference: exit `2`, `persona_port_order_invalid`.
  - Unknown overlay key: exit `2`, `persona_overlay_invalid`.
  - Unsupported named route: exit `2`, `persona_route_unknown`.
  - Unauthorized file in plan: exit `3`, `stage_scope_violation`.

## Remaining Story Coverage Under Epic #13

This implementation delivers the versioned staged workflow contracts, strict
allowlisted envelope projections, per-stage routing resolution without hidden
fallback, task-scoped `SanitizationSession` integration with in-memory
rehydration, bounded-process live stage runner with bounded repair, `#138`
reconciliation, frozen `CandidateHandoff/v1` replay, declarative persona overlays
with advisory specialists and selective stage reuse (Epic #146: #147–#150), and
durable keyed stage receipts. It does **not** complete:

- Cross-platform (Linux/Windows) live multi-stage vendor qualification.
- Independent `ReviewSensei` and `QASensei` acceptance gates, which remain
  mandatory after `SelfReviewer`.
