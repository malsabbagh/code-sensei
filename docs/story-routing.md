# Bounded Story Routing (`code-sensei.story-routing/1`)

This opt-in profile implements Code `#99` without modifying `manager_handoff.py`, expanding Code `#10`'s fixed-route execution slice, enabling any new live provider, or changing default execution modes. Publication remains `null` and independent Review and QA verification are still required.

## Policy & Commands

```sh
# Inspect story-routing policy without opening State.
code-sensei story-routing-policy --json

# 1. Select an exact named, already-qualified route for a bounded story.
code-sensei --state-dir "$STATE" story-routing select --request select.json --json

# 2. Reserve one authorized, budgeted attempt (no scope, effect, or data broadening).
code-sensei --state-dir "$STATE" story-routing begin-attempt --request begin.json --json

# 3. Record confirmed completion, confirmed cessation, or hold an unknown dispatch.
code-sensei --state-dir "$STATE" story-routing record-outcome --request outcome.json --json

# 4. Reconcile a held unknown dispatch before any retry or escalation.
code-sensei --state-dir "$STATE" story-routing reconcile --request reconcile.json --json

# 5. Freeze the exact committed candidate with provenance (publication stays null).
code-sensei --state-dir "$STATE" story-routing freeze --request freeze.json --json

# 6. Recover the exact original selection and evidence after restart.
code-sensei --state-dir "$STATE" story-routing read --run-id "$RUN_ID" --json
```

## Guardrails

- Reads the story's `criteria`, `permitted_write_scope`, `permitted_effects`, `required_capabilities`, `data_restrictions`, `task_complexity`, `budget` (integer cost and attempt limits), and explicit `escalation_policy`.
- Filters out unqualified routes, unavailable routes, routes missing required capabilities or violating data restrictions, routes exceeding `budget.max_cost_units`, and live routes unless explicitly opted in.
- Ranks eligible routes deterministically by health tier (`healthy` before `degraded`), then:
  - `simple`: lowest effective cost (preferring `measured` over `estimated` cost), then highest `expected_effectiveness`.
  - `standard` and `complex`: highest `expected_effectiveness`, then lowest effective cost (preferring `measured` over `estimated` cost).
- Pins `eligibility_inputs_sha256`, `routes_snapshot_sha256`, `selection_ranking`, `selection_reason`, and `selection_sha256` durably; restart and replay recover the exact original selection without re-ranking or duplicate active attempts.
- Refuses cleanly with `no_qualified_route` and zero dispatches when no route qualifies, while persisting the refusal record for inspection.
- Bounded escalation requires an explicit `escalation_policy.permitted: true`, available escalation count and budget, an explicitly permitted `route_id`, confirmed cessation of the prior attempt, and a fresh `authorization_ref`.
- Unknown or uncertain dispatch outcomes transition to `held_unknown`, blocking new attempts and freezing until explicitly reconciled via `reconcile`.
- Never broadens write scope, permissions/effects, data access, or budget limits across attempts or escalations.
- Freezes regular-file `add`/`modify` Git candidates inside the attempt's `permitted_write_scope`, recomputes `observed_postimages`, requires bound passing `developer_check_results` and distinct `proposal_sha256` vs `diff_sha256`, records full provenance (`escalation_chain`, `effective_model`, `effective_profile`, `harness`, `total_cost_units`, `total_attempts`), and sets `publication: null`, `review_required: true`, `qa_required: true`.
