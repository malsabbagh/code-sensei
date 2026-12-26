# ADR 0035. Opt-in architecture repair candidates

Status proposed. Implements [epic 151](https://github.com/malsabbagh/code-sensei/issues/151).

## Context

Architecture findings can be stale, partial or covered by an approved exception.
An advisory audit has no execution authority. Its report can describe several
repositories, while a Code attempt must have one owner and an exact effect.

## Decision

Use the packaged architecture v1 request, baseline and report schemas. Verify
the externally pinned evidence against Git before accepting one finding and
one literal modification. Revalidate the entire approved subject at each
dispatch and before freezing. Reject incomplete audits. Store the approved
plan, immutable report, one-use reservation and per-path exclusion in the
existing private Store. Preserve prior results and consumed attempts.

Reuse [requirement handoff](../requirement-handoff.md),
[story routing](../story-routing.md), [staged execution](0034-staged-implementation-workflow.md),
[local sanitization](0032-local-model-context-sanitization.md) and
[delivery integrity](0033-delivery-integrity-reconciliation.md). Disable repair
iterations. An observation cannot pass with newly introduced confirmed drift
under any rule or path in the full audit. An unrelated unchanged finding does
not grant authority to edit an additional path. A held dispatch needs external cessation evidence. The optional
Manager wrapper narrows the same standalone transport. The PR Autofix protocol
and independent Review import policy remain unchanged.

## Consequences

The [operator guide](../architecture-repair.md) describes the supported bounds.
The independent gates are separately installed native tools. Code records
verified observations and leaves publication, resolution and acceptance unset.
Local replays can recover evidence without new dispatch. Withdrawal can disable
new admissions while preserving read access and all outstanding holds. No
Store schema upgrade, scheduler or additional runtime dependency is required.
