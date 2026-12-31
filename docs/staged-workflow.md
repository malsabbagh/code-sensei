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
| Routing & skill config with budgets | `sensei.code.staged-workflow-config/2` | `staged-workflow-config-v2.schema.json` |
| Persona overlay | `sensei.code.persona-overlay/1` | `persona-overlay-v1.schema.json` |
| Persona overlay with budgets | `sensei.code.persona-overlay/2` | `persona-overlay-v2.schema.json` |
| Prepared task | `sensei.code.prepared-task/1.0` | `prepared-task-v1.schema.json` |
| Implementation plan | `sensei.code.implementation-plan/1.0` | `implementation-plan-v1.schema.json` |
| Coder proposal | `sensei.code.worker-proposal/1.0` | `worker-proposal-v1.schema.json` |
| Self-review findings | `sensei.code.repair-findings/1.0` | `repair-findings-v1.schema.json` |

All JSON payloads are strict (no Python floats, NaN, or Infinity), content-addressed,
and screened for recognizable credentials. Persistence reuses `Store.put_blob` and
`settings` without altering SQLite `user_version=13`.

For explicit offline snapshot inspection, see the
[optional W1 reader](context-snapshots.md).
Use the [offline context commands](context-cli.md) to save, explain and
revalidate an exact source preview before ordinary stage admission.

## Common Outbound Stage Envelope

Every stage projection (`build_planner_input`, `build_coder_input`,
`build_self_reviewer_input`, or `code-sensei staged-workflow project`) emits the
same six keys. The example shows the default offline v1 envelope.
Explicit v2 and runner projections use the corresponding `/2.0` schema.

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

For an ordinary stage, [routing precedence](llm-routing.md) puts the process
environment and the repository YAML ahead of native configuration. Native
selection uses the stage override first, then `default_route`. A stage binding
that matches the selected pair owns the role even if a general profile uses
that pair too. An unqualified or unavailable binding, a missing required
capability or ambiguous evidence returns `stage_route_unavailable` before
dispatch. Live runs also check every mandatory dispatcher and its required
direct API credential before planning. See [direct staged provider APIs](llm-routing.md#direct-staged-provider-apis)
for endpoint and stage-configuration distinctions. The offline
[native CLI previews](llm-routing.md#staged-gemini-and-muse-cli-protocol-previews-offline-only)
for Gemini and Muse have an explicit live hold, even when specified in a
named route. Inspect that hold with `explain --workflow-version 3`; versions 1
and 2 keep their original closed schema and version 2 still drives runtime
replay identity.

`--available-routes` accepts a JSON array or an object with a `routes` array.
A named profile matches only a record with the same provider, model and
`profile_id`. A legacy pair label can describe only an unnamed native route.
For a YAML or environment selection, supply explicit qualification and the
capabilities for each role. For example, the following synthetic record can
describe a coder, with the model ID preserved exactly.

```json
[{"provider":"codex","model":"example@revision+build","profile_id":"coder","qualified":true,"capabilities":["edit"]}]
```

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
code-sensei staged-workflow project --stage ImplementationPlanner --request project-req.json --input-version 2 --json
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
- **Complete source coverage.** The runner inventories the pinned regular
  UTF-8 files under `read_scope` and `permitted_write_scope` before the first
  stage. Each declared read scope must match a file. A write-only path may be
  new. Missing, binary, nonregular and over-budget selections stop execution.
  The local manifest records file count, byte totals, path hashes and content
  hashes. `source_coverage.manifest_sha256` identifies the stored manifest.
  The source text remains in the pinned repository.
- **Whole-file limit before paging.** Each file passes through JSON
  validation and screening as one UTF-8 string. This preserves the full
  context across future page boundaries. Each string must fit 1,048,576
  bytes. For example, a 1,048,577-byte file with a 2 MiB source budget
  stops before dispatch. The `stage_input_capacity` recovery entry names
  `whole_source_utf8_bytes` and reports `required_bytes`, `allowed_bytes`
  and the separate aggregate `max_source_bytes`. Raising the aggregate
  source or prompt budget cannot change the individual string limit.
- **Versioned stage inputs.** The offline `project` command, service API and
  `build_*_input` helpers default to `/1.0` envelopes. Each source row holds
  one whole file and its hash, with no coverage field. Use `--input-version 2`
  or `input_version=2` to request the runner's `/2.0` format. The runner
  selects version 2 for built-in and advisory stages and includes the input
  schema in the reuse fingerprint. This choice is independent of the
  `explain` output version. Version 1 uses the original 1 MiB public JSON
  limit. The version 2 CLI bounds both request files and responses at 8 MiB
  each, including the response wrapper when `--json` is used. The Python API
  checks the shape of an in-memory request before projection and applies the
  wire limit to the complete projected envelope. Serialization stops before
  appending the first fragment that would exceed the limit.
- **Ordered source batches.** Before paging, the runner checks the projected
  rows against the selected file count, ordered paths and source hashes.
  Content can change during projection. A missing, duplicated or reordered
  source stops the request. The runner packs complete files into 256 KiB
  pages. For a larger file, consecutive pieces
  preserve every UTF-8 character and newline. `source_coverage.entries` and
  `batches` refer to half-open `[start, stop)` ranges in the stage's ordered
  snippet list. Join each file's pieces in order. Every page travels in the
  same request. New native runs can mark coverage with
  `projection-inherits-source/1`. In that encoding an omitted
  `projected_sha256` inherits `source_sha256`. Changed projections still
  carry both hashes. Validation checks the concatenated bytes, individual
  pages and original pins. Runs that already have a checkpoint retain
  their original encoding. A capacity error identifies the required and allowed bytes
  so the operator can choose an explicit budget or a narrower task.
  For v2 advisory `source.snippets`, supply the path and complete content
  for each file. As with Planner and Coder, the projector computes a missing
  SHA-256 and rejects a supplied digest that does not match the source.
  No partial plan or additional launch is used to cover an overflow.
  The `max_source_bytes` budget applies to the original file bytes. The
  `max_input_bytes` budget applies to the complete prompt after sanitization,
  paging, JSON encoding and framing, including the stage instruction.
  Before the first launch the runner checks a lower bound for every source
  reader. It counts fixed framing and file identities. Where earlier task
  text could change a label or page boundary, it omits the variable content
  from this estimate. A refusal identifies the stage and reports
  `lower_bound: true`. A passing estimate does not guarantee that the full
  prompt will fit. Each stage checks the complete sanitized, paged packet
  before dispatch. The standalone
  projection reports the required wire bytes and the 8 MiB wire ceiling.
- **Independent check deadlines.** Each base or candidate check has a
  300-second default. Set `task.check_timeout_seconds` to a positive integer
  to choose a different deadline for both phases. The task digest binds this
  setting. The architecture repair workflow keeps its 120-second check
  deadline. Stage provider timeouts and `task.build.timeout_seconds` apply to
  their respective processes.
- **Completion evidence.** Each saved stage binds its semantic input, route,
  budget, output hash and terminal reason. Truncation, missing output and
  contradictory terminal events cannot supply clean findings. Declared
  `finish_reason` and `stop_reason` must agree. For Claude, the final
  assistant message and result must agree when both report a reason.
  A truncated final message blocks the stage even if the result omits
  its reason and contains valid JSON. A bare `tool_use` cannot
  complete a stage. Claude can report it with a successful, explicitly
  completed `StructuredOutput` result that passes the output schema. The
  saved reason is then `structured_output.tool_use`. A completed review
  with an empty findings array remains valid. Replay reads the frozen
  manifest and completion records without launching a model.
  An interrupted journal with output bytes from before completion records
  existed returns `legacy_stage_completion_unrecorded` during reconciliation.
  Preserve the journal and its blobs. Use the original CodeSensei version
  to inspect the run. The new reader cannot supply a missing terminal or
  start a replacement stage for that receipt.
  Legacy initialization, preparation intent, preparation acknowledgment
  and the first unsent planner intent can resume when the exact journal
  prefix, original workflow and subject match and all counters are zero.
  Recovery verifies any acknowledged preparation against the retained
  prepared task. If base checks could already have run without a receipt,
  or a launch is ambiguous, recovery holds. The next intent binds the
  current budgets and retains `legacy_effective_workflow_digest`.
- **Task-scoped sanitization.** The runner uses one
  `SanitizationSession(task_scope=f"staged-run:{run_id}")` applied across every
  outbound call (Planner, Coder, SelfReviewer, and repair passes) with
  `chat_history_included: false`. Local size previews and retained assertion
  diagnostics use separate sessions. Restoring an already sanitized check
  leaves the outbound placeholder sequence identical to fresh execution.
  Each mandatory assertion is sanitized and stored before the next check.
  Repair reads stop with a capacity error if the evidence cannot fit.
  Check labels such as `<<CK_EMAIL_1>>` are allocated per check. The runner
  preserves literal text and JSON keys and records only the label counts,
  bound to the sanitized evidence and preview. A file containing an issued
  check label or a source token quoted in the repair evidence stops the
  entire change set before any write or deletion, including during replay.
  An example in a document remains editable when no such label was sent.
- **Built-in live dispatchers:**
  - `claude-code`: invokes `claude --print --input-format text --output-format stream-json --verbose --json-schema <strict-schema> --model <model> --permission-mode dontAsk --tools "" --max-turns 3 --no-session-persistence --no-chrome --strict-mcp-config --mcp-config '{"mcpServers":{}}'` via bounded `code_sensei.process.run_bounded` (`minimal_environment(runtime_parent=True)`). Accepts `tools: ["StructuredOutput"]` in `system/init` (rejects any other tool), parses exact decimal cost strings without Python floats, and fails closed on non-zero exit, timeout, error result, missing `structured_output`, or schema violation.
  - The `codex` dispatcher invokes `codex exec --json --sandbox read-only --skip-git-repo-check --model <model> --output-schema <schema_file> --output-last-message <out_file> -` via bounded `code_sensei.process.run_bounded` (`minimal_environment(runtime_parent=True)`). It requires exactly one `turn.started` followed by one terminal `turn.completed` before reading strict JSON from `<out_file>`. The observed route stays `unknown` because the stream omits the model name.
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
  declared downstream `<Stage>.advice` port. A confirmed no-send from an
  optional specialist emits `status: "absent_optional"`; an unknown result
  remains held, and mandatory failures fail closed.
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

Advisory execution uses the original native run journal, not the portable
workspace projection. The journal binds each specialist, placement, concrete
attempt and input to its original operation. A restart can reuse a committed
outcome before or after artifact projection; it cannot resend an ambiguous
operation. The API can accept an exact original-result or definite no-send
readback from a trusted status probe. Without that evidence, the CLI reconcile
path holds with zero new calls, including after an optional specialist's
unknown outcome. An interrupted older advisory run without a dispatch record
also holds; upgrading does not prove that its operation was never sent.
Completed historical runs remain replayable. Call counts are runner/fixture
observations, not proof of upstream provider deduplication or billing.

### CLI Surface

```sh
code-sensei staged-workflow explain --config stage-config.json [--overlay overlay.json] [--available-routes routes.json] [--workflow-version 2] --json
code-sensei --state-dir "$STATE" staged-workflow run --repository "$REPO" --base-commit "$BASE" --config stage-config.json [--overlay overlay.json] [--base-run-id "$BASE_RUN"] --task task.json --run-id "$RUN_ID" --key op-live-1 --json
code-sensei --state-dir "$STATE" staged-workflow replay --run-id "$RUN_ID" --json
```

By default, `explain` keeps the closed `sensei.code.effective-workflow/1.0`
format. Use `--workflow-version 2` or the API keyword `workflow_version=2`
for `sensei.code.effective-workflow/2.0` with each route's requested,
default and effective budgets and their sources. Each version hashes its
own document. Execution and reconciliation bind the version 2 digest.

Choose the input schema independently for each file. To set `timeout_seconds`,
`max_source_bytes`, `max_input_bytes`, `max_output_tokens`, `max_calls` or
`max_retries` directly on a native route, set the config's `schema` to
`sensei.code.staged-workflow-config/2` or the overlay's `schema` to
`sensei.code.persona-overlay/2` in the file carrying those fields.
Version 1 files and overlays with no schema retain their original field sets.
The `--workflow-version` flag selects the explanation format only.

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

## Round-2 Check-Triggered Repair, Build Lineage & Exact-Wheel Qualification

Starting from `f4319e7e332a2cabc41ab536eb7187065f48743c`, Round 2 closed two
code gaps and qualified the exact final wheel built from the frozen `src/`
tree:

- **Wheel:** `code_sensei-0.1.0a1-py3-none-any.whl` — SHA-256
  `ccc44ae2645124727c30a63e67d5443820b627575b9baf6fa33cf69c844207f4`.
- **Normalized sdist (qualified pre-docs build):**
  `code_sensei-0.1.0a1.tar.gz` — SHA-256
  `91b086a7b6366ab1e1393fdca65306196c50330561cfef04b6942e0f2dde5fde` (`docs/`
  are excluded from the `.whl`, so only `.dist-info/*` zip timestamps change
  when rebuilding the wheel without `SOURCE_DATE_EPOCH`).

### Code changes

1. **Failed mandatory check triggers bounded repair (`staged_runner.py`):**
   - Candidate checks are classified via
     `_run_independent_checks_with_diagnostics` as passed, an evidenced
     product assertion failure, or non-repairable. A nonzero exit is not
     proof of an assertion failure. Python `-m unittest` must report run tests
     and assertion failures without errors. Empty suites are not observable.
     An opaque command needs an opted-in, trusted check-specific report.
   - A frozen check may set `"repair_evidence": "sensei.code.assertion-failure/1.0"`.
     Its trusted driver may exit 1 and emit one JSON object to stdout:
     `{"schema":"sensei.code.assertion-failure/1.0","check_id":"chk-math","outcome_ids":["ac-add"],"expected":5,"observed":6}`.
     The check ID and sorted outcome IDs must match the admitted check and
     the values must differ. A bare exit or diagnostic string is not evidence.
     Use this contract only for a driver you trust to execute the check and
     emit the report for real assertion mismatches, not setup failures.
   - A missing executable or Python driver, collection/setup failure,
     timeout, interruption, output limit, unproven failure or older retained
     exit-only failure stops automatic repair and build; no extra model
     generation is spent on those outcomes.
   - The 4 MiB combined check capture bounds the strict assertion report.
     The unittest failure section must decode as strict UTF-8. Invalid
     bytes retain the raw stream digest in the check observation and stop
     automatic repair with `assertion_evidence_invalid_utf8`.
     The v1 Coder accepts only its original diagnostic fields. The runner's
     v2 Coder receives all mandatory failures in `targeted_diagnostic.failures`,
     including each check ID, outcomes, evidence digest, full sanitized report
     or unittest failure section and its retained blob hash. Reports with
     scalar values stay inline. For objects and arrays, concatenate the
     `report_json` strings in `sensei.code.assertion-json-evidence/1.0` in
     order without a separator, then parse the canonical JSON report.
     This keeps keys such as `messages` inside the compared data. For a
     text failure, concatenate the chunks without a separator. The field
     `diagnostic_sha256` covers the canonical report or complete UTF-8 text
     in the final request. If projection changes those bytes, the original
     blob reference appears separately as `retained_diagnostic_sha256`.
     Missing or reordered failure identities stop projection. A single failure
     also has a 400-character compatibility preview. The complete projection
     must fit the input budget. The runner requests a correction even when
     `SelfReviewer` reports clean, preserving `repair_trigger`
     (`"independent_check_failure"`, `"self_review_findings"`, or
     `"self_review_and_check_failure"`).
   - When `SelfReviewer` is clean, `attempt >= max_repairs`, and a mandatory
     check still fails, the runner falls through to `#138` reconciliation so
     the rejected `IntegrityReceipt/v1` preserves the check discrepancies.
   - Candidate builds are skipped on failed or non-repairable mandatory checks
     (`build_status="skipped_check_hold"` when required).
2. **Native build receipt and lineage binding (`delivery_integrity.py`,
   `staged_runner.py`, `api.py`, `cli.py`):**
   - Added `--build-receipt` on `staged-workflow run` and `build_receipt` on
     `RunService.run_staged_workflow` / `run_staged_workflow` supporting
     `mode: "not_applicable"` (with reason) or `mode: "required"` (recording
     and verifying `sensei.code.build-receipt/1.0` in an isolated candidate
     worktree via `run_bounded`, verifying clean `HEAD`/`tree`/tracked diff,
     hashing non-empty non-symlink artifact bytes, and binding
     `build_receipt_digest` and `build_lineage` into `CandidateHandoff/v1`).
   - Extended `reconcile_delivery_integrity` with `build_required`
     (`missing_required_build_receipt` hold) and
     `expected_build_output_sha256` (`stale_or_swapped_receipt` reject on
     mismatch), and surfaced `build_status` for externally supplied receipts
     (`"verified"` vs `"mismatched"`). `staged-workflow replay` intentionally
     reads stored state without accepting `--build-receipt`.
   - Hardening added after PR `#158` review: required `build.command` executes
     inside an isolated disposable clone (rejecting `.git` admin changes and
     unexpected untracked files outside `output_path`), artifact hashing
     streams regular non-symlink files up to `_MAX_BUILD_ARTIFACT_BYTES`
     (64 MiB), `verify_build_receipt` always receives the measured artifact
     digest (`expected_output_sha256` is enforced separately),
     `artifact_match=False` / lineage mismatch cannot yield `verified_pass` or
     handoff, `_hash_declared_build_inputs` explicitly rejects symlinks, and
     hold-path `build_reason` falls back safely.

### Exact-final-wheel qualification results

- **Unit/integration suite (local):** 76/76 passed (`0` skipped) prior to
  final `platform.system()` and supplied `build_status` edits; 54/54 passed
  across `test_round2_repair_and_build`, `test_persona_workflow`,
  `test_staged_runner`, and `test_delivery_integrity` after those edits.
  `tools/check_dist.py --dist-dir dist` returned `"ok": true`.
- **Linux Docker (`--network none`, `site-packages` only,
  `PR_SET_CHILD_SUBREAPER` = `0 1`):** 85 passed, 1 skipped
  (`test_non_linux_helper_never_releases_target`), 0 failed across
  `test_linux_lifetime` (including 6 closed-gate driver callback repetitions),
  `test_round2_repair_and_build`, `test_persona_workflow`,
  `test_staged_runner`, `test_delivery_integrity`, and `test_build_receipt`.
  `test_autofix_preservation` passed 3/3 once `/usr/bin/python3` was present.
- **macOS live Run 1 (default `code.implementation/1` + P0-1 check-triggered
  repair + P0-2 real archive build):**
  - `verified_pass: true`, `attempts: 2`, `repairs_performed: 1`,
    `repair_trigger: "independent_check_failure"`, `new_model_calls: 5`.
  - Routes: `ImplementationPlanner` requested/observed
    `claude-code/claude-sonnet-5` (`total_cost_usd="0.0494405"`); attempt-0
    `Coder` and blind `SelfReviewer` were seeded fixtures; repair `Coder`
    requested `codex/gpt-5.6-luna` (observed `"unknown"`,
    `total_cost_usd="unknown"`, `input=24816`, `output=401`, `reasoning=289`);
    pass-2 `SelfReviewer` requested/observed
    `claude-code/claude-haiku-4-5-20251001` (`total_cost_usd="0.017149"`).
  - Build: `build_status: "verified"`, `build_receipt_id: "br-fed8035cbac738e6"`,
    `build_receipt_digest: "9f51a087f8e809c5a0d8f4798f29ab5b6d57c2628e7969e055fe8c3b8a602d9f"`,
    `build_output_sha256: "9a00054ea8fb8e2c72261648778eba74c593d99987a546feb1e2384cf854d5f6"`
    (`archive_bytes_sha256_match: true`,
    `handoff_build_lineage_matched: true`).
  - Subject: base `9530b487045ce11dab72f470c9e467c7744bff14`, candidate
    `3606c2f00ce47d41145b055b9fdae5ffbbb36622`, tree
    `778d8cee4b0617006af2046fe548b9ae5a216c53`, diff
    `3364e93c13088e41f9be4da6b05b3cf7a72f5672a2d78047700c37b20e9bf005`,
    handoff digest
    `67d60fe7a9c0fff971fba1e0bb07a1a45c1bbee16d023d76c048850429f6ca76`.
- **macOS live Run 2 (4-persona overlay via installed CLI + P0-2 build):**
  - `verified_pass: true`, `new_model_calls: 4`,
    `stage_order: ["ImplementationPlanner", "api-compatibility", "Coder", "SelfReviewer"]`,
    `overlay_sha256: "f53b9c4cdb5968ccbf62611aaa38e757add1ab3e06ac601102e4897d9b490431"`,
    `effective_workflow_digest: "3e194312dfc50432244c8abe0b1f772dbf80335f994fc0489e5bbc8dd1bc9858"`.
  - Routes: `ImplementationPlanner` `claude-code/claude-sonnet-5`
    (`total_cost_usd="0.03689565"`); `api-compatibility`
    `claude-code/claude-haiku-4-5-20251001` (`total_cost_usd="0.021447"`);
    `Coder` `codex/gpt-5.6-luna` (observed/cost `"unknown"`, `input=25130`,
    `output=243`, `reasoning=137`); `SelfReviewer`
    `claude-code/claude-sonnet-5` (`total_cost_usd="0.04385625"`).
  - Build: `build_receipt_id: "br-bea5dafca6e3440c"`,
    `build_receipt_digest: "9a99269bc66a87a4994a2f80f79e74badc34bedb3e4dfaf3ad38900b387e400e"`,
    `build_output_sha256: "27e6e7b1d45a94f4c03b9a09c52d1631387d701ef7518cc5f27587e3d19e7264"`
    (`archive_bytes_sha256_match: true`,
    `handoff_build_lineage_matched: true`).
  - Candidate `7a60c459535a198453dfbddcc702ec5994c2ea9f`, handoff digest
    `57773d6ebf4bed6204bff03d32ce57e3d628f426a24e24439ec1bee9da56836f`.
- **macOS live Run 3 (mutated advisory prompt `--base-run-id` selective
  reuse):**
  - `verified_pass: true`, `reused_stages: ["ImplementationPlanner"]`
    (`calls: 0`), `executed_stages: ["api-compatibility", "Coder", "SelfReviewer"]`
    (`new_model_calls: 3`),
    `effective_workflow_digest: "cbf1a7b657b02c8f7e72f835ab03ec126b8a4f77a6ff63adf201c1a26da25068"`.
  - Costs: `api-compatibility` `total_cost_usd="0.024792750000000002"`; `Coder`
    observed/cost `"unknown"` (`input=25239`, `output=302`, `reasoning=196`);
    `SelfReviewer` `total_cost_usd="0.035909500000000004"`.
  - Build: `build_receipt_id: "br-fa588009a1c954c8"`,
    `build_receipt_digest: "ea47589a4cbd3b8908b52e450f7a100fbd77158ecebf765e8d7a92d47c88e9bd"`,
    `build_output_sha256: "57e021491842dbe3768f0ed8a22b888a421bca8c8ceba38c40f3c98270273365"`.
  - Candidate `843d1c0959346a469646d7940b6d4efa40fab48d`, handoff digest
    `896b1b18ab0ab0cd383f8c536e0ebd625eef5d481165f948dc5b05b4553e2cc3`.
- **macOS live Runs 4a/4b (real vendor CLI held-base to follow-up reuse, zero
  mocks):**
  - Run 4a: exit `3`, `status: "held"`, `reason: "repair_exhausted"`,
    `verified_pass: false`, `handoff: null`, `new_model_calls: 3`,
    `attempts: 1`.
  - Run 4b (`--base-run-id` pointing to Run 4a): exit `0`,
    `status: "verified_pass"`, `reused_stages: ["ImplementationPlanner"]`,
    `executed_stages: ["Coder", "SelfReviewer"]`, `new_model_calls: 2`,
    handoff digest
    `11efc3dee335069aa049a919ccbf9521231e13aa5c842cdae21821d07d45b35f`.
  - Subject: base `bdfbbb552c03a467c12d70cbb9d784550d4c279d`, candidate
    `dc0360971bc2bfc9ffe1dca06957ecf85fb84072`, tree
    `2c14b901da6b33a3d11eb5530e39edef69012250`, diff
    `3364e93c13088e41f9be4da6b05b3cf7a72f5672a2d78047700c37b20e9bf005`.
- **macOS Run 5 (unchanged `replay` on Run 2):** `replayed: true`,
  `new_model_calls: 0`, `handoff_digest_match: true`,
  `build_receipt_digest_match: true`.

## Remaining Story Coverage Under Epic #13

This implementation delivers the versioned staged workflow contracts, strict
allowlisted envelope projections, per-stage routing resolution without hidden
fallback, task-scoped `SanitizationSession` integration with in-memory
rehydration, bounded-process live stage runner with check-triggered and
self-review bounded repair, `#138` reconciliation with native
`sensei.code.build-receipt/1.0` lineage binding, frozen `CandidateHandoff/v1`
replay, declarative persona overlays with advisory specialists and selective
stage reuse (Epic #146: #147–#150), and durable keyed stage receipts. It does
**not** complete:

- Strict paired Linux live-vendor-CLI `handoff-run` qualification with M9
  `actual_provider` operator-trust receipts (`#12`/`#13`; upstream
  `codex-cli 0.163.0` reports `reported_model: null` and macOS credentials are
  not extracted into Docker).
- Live hosted Autofix canary qualification and authorized expected-head
  publication (`#122`–`#124` / ReviewSensei `#824`; canary PR `#7` remains
  unchanged at `3726952e50a32cb159e3c38258a3ceb392a9e364` with zero GitHub
  Environments and only `OLLAMA_API_KEY` configured).
- Independent `ReviewSensei` and `QASensei` acceptance gates, which remain
  mandatory after `SelfReviewer`.

## Selected context for staged Python hosts

A Python host can explicitly supply a `SelectedContext` to
`RunService.run_staged_workflow`. The normal staged entry point uses the
original complete-source policy when no selection is supplied.

```python
from code_sensei.context_checkpoint import ContextAuthority
from code_sensei.staged_context import SelectedContext

authority = ContextAuthority(
    policy_digest=approved_policy_digest,
    scope_digest=approved_scope_digest,
)
selection = SelectedContext(authority, select=select_approved_stage)
result = service.run_staged_workflow(**run_arguments, selected_context=selection)
```

The local selector receives a `StageTarget` with the pinned repository,
commit, tree, task, stage, attempt, route and route ceilings. Return
`StageEvidence` containing a selected `ContextRequest`, its observed
`PinnedInventory`, a K4-compatible local `SelectionPlan`, complete
source rows and any independently verified `Obligation` records. The
[offline context preflight](context-preflight.md) uses the same coverage
and packing logic. Predictions for stages that depend on unfinished
upstream work remain provisional until those inputs are available.

The runner checks known mandatory evidence for every configured stage
before the first call. It builds and measures the complete packet again
when the stage's actual inputs become available.

- ImplementationPlanner gets its approved planning reads and prepared
  requirements.
- Coder gets the accepted plan, complete writable baselines and approved
  implementation reads. Planner output cannot expand the original
  concrete write targets.
- Advisory stages get only their declared ports. A source port can carry
  the advisory's own selected files.
- SelfReviewer gets approved base governing evidence together with the
  actual candidate diff, commit and claims. Independent checks and manual
  patch review still control acceptance.

The API adapter verifies its final encoded body against the admitted
wire digest before transmission. When optional outbound privacy is
required, the API also runs that verifier over its complete request.
Further transformations that alter the sealed body hold the stage.
Selected mode currently supports the direct text-only API routes.
Native clients with unverified implicit source access hold before any
stage dispatch.

The native checkpoint retains the selection reference and exact packet
identity. Freeze independent of the selector allows acknowledged stages
to replay locally. Reconciliation checks the original selected request
and does not rerank a possibly dispatched attempt. An unknown provider
effect stays with its original operation. The local `context_selection`
report records stage counts, wire sizes and digests.

To roll back for a new task, omit `selected_context`. Resume or reconcile
an admitted selected run under its original authority. Offline fixtures
exercise the adapter protocol and exact wire without requiring an
installed external selector or qualifying a live route.

### Bounded repair with selected context

Selected staging can use a retained mandatory check failure to prioritize the
failed source, its pinned test and caller relationships, and verified contract
alternatives for the next Coder attempt. The next attempt edits the original
base. The failed candidate commit and tree identify the observation. Original
acceptance criteria, mandatory whole files, writable outputs and route ceilings
still govern packing and dispatch. A host can associate a verified `Obligation`
with an existing outcome using `repair_outcome_evidence_id(outcome_id)`.
Raw console excerpts are omitted from the
selected repair packet. Structured assertion data passes through existing local
sanitization and the exact-wire privacy boundary.

The local Python runner can also accept an explicitly supplied lookup of
`PeerReference` values for the exact `FailureSubject` using the optional
`SelectedContext.repair_observations` callback. Each reference addresses
an already verified Code architecture observation and retained producer record.
The runner executes no peer CLI from this lookup. Missing, stale, unsupported or
outside-grant evidence yields a hold. Final Review and QA decisions remain with
their own verification paths. A local repair attempt cannot resolve an external
finding.

Each ready repair stores a private immutable admission binding the failed
candidate, authority, evidence receipts and prior repair signature. The next
Coder input binds that admission through its diagnostic identity. Replay uses
its frozen selection. Unknown effects, repeated equivalent failures on unchanged
evidence, exhausted attempts and missing failure anchors cannot schedule another
call. Enable this behavior only with selected staging. New tasks using ordinary
full-scope staging continue to use the existing repair flow.

In the offline addition fixture, the initial Coder packet holds the edit base,
a test and unrelated logging notes. On the next allowed attempt, the test and
edit base remain, the caller and governing contract are added, and the logging
notes are omitted. The redacted delta is two retained, two added and one removed.
The fixture uses local test execution and a stage transport double.

```sh
python -m unittest discover -s tests -p 'test_context_repair.py'
```
