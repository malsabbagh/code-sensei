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
```

## Remaining Story Coverage Under Epic #13

This implementation delivers the versioned staged workflow contracts, strict
allowlisted envelope projections, per-stage routing resolution without hidden
fallback, pluggable outbound sanitizer hook, durable keyed stage receipts, and
selective downstream invalidation. It does **not** complete:

- Live multi-stage vendor executor qualification (running separate live
  `ImplementationPlanner`, `Coder`, and `SelfReviewer` provider CLIs end-to-end).
- Automated integration with Workstream 1's live `SanitizationSession` instance
  (only the pluggable `sanitizer` callable boundary is wired here).
- Independent `ReviewSensei` and `QASensei` acceptance gates, which remain
  mandatory after `SelfReviewer`.
