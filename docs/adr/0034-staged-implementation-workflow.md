# ADR 0034: Staged Standalone Implementation Workflow

Status: proposed.

## Context

Standalone implementation historically operated as a single monolithic attempt.
Complex stories benefit from separating planning, coding, and self-review into
distinct, inspectable, separately configurable stages with minimal context per
call, explicit route overrides without hidden fallback, and selective replanning
when an upstream artifact changes.

## Decision

Introduce `code_sensei.staged_workflow` and five versioned Draft 2020-12 schemas
under `src/code_sensei/resources/schemas/v2.14/` (`staged-workflow-config-v1`,
`prepared-task-v1`, `implementation-plan-v1`, `worker-proposal-v1`, and
`repair-findings-v1`).

1. **Stage separation:** `CodeTaskInput/v1` -> `PreparedTask/v1` ->
   `ImplementationPlanner` -> `Coder` -> `SelfReviewer`.
2. **Closed outbound envelopes:** Every stage call receives a six-key envelope
   (`sensei.code.<stage>-input/1.0`) containing only allowlisted upstream field
   projections plus pinned `qualified_skills` and `chat_history_included: false`.
   Chat history keys (`chat_history`, `messages`, `conversation_history`,
   `prior_turns`) and undeclared fields are rejected with
   `stage_projection_invalid`. Undeclared upstream keys are dropped rather than
   propagated. An optional callable `sanitizer` runs on every outbound payload.
3. **Explicit routing without hidden fallback:** `default_route` plus per-stage
   `stage_overrides` resolve deterministically; an unavailable, unqualified, or
   capability-deficient resolved route fails closed with
   `stage_route_unavailable`.
4. **Durable keyed receipts and selective invalidation:** Stage records persist
   in `Store` via `put_blob` + `settings` without changing SQLite
   `user_version=13`. Exact replays return retained receipts with zero extra
   invocations; conflicting inputs fail with `operation_key_conflict`. Revising
   an upstream artifact invalidates only dependent downstream receipts.
5. **Non-substitution invariants:** `WorkerProposal/v1` sets
   `claims_are_evidence: false`. `RepairFindings/v1` sets
   `self_review_only: true`, `substitutes_for_review: false`,
   `substitutes_for_qa: false`, `delivery_authorized: false`, and
   `publication: null`.

See [staged-workflow.md](../staged-workflow.md) for schemas, CLI commands, and
remaining Epic #13 coverage.

## Consequences

- Callers can configure different models/providers per stage, verify zero
  chat-history leakage, plug in outbound sanitization, and selectively replan
  without discarding valid upstream receipts.
- Live multi-agent vendor qualification remains a separate, unfinished track
  under Epic #13.
- Independent `ReviewSensei` and `QASensei` gates remain mandatory; a clean
  `SelfReviewer` artifact grants no delivery or publication authority.
