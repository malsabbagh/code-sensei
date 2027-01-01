# CodeSensei Durable Workspace and Checkpoint Binding (`#139`)

This document describes CodeSensei's standalone binding to the normative
**Sensei Durable Workspace and Checkpoint Contract v1** (`1.0.0`, layout
version `1`) frozen under ManagerSensei `#124` / Epic `#123`.

## Contract Pin

- **Contract version:** `1.0.0` (layout version `1`)
- **ManagerSensei `#124` commit:** `9757423e44ee26c6edcd0157bd8a5be270d3611a`
- **Golden fixture manifest SHA-256:**
  `5af54ac7cc1795439a9379892eb1add813ba78fc6784bcf37a017dd4b5ebb3dd`
- **Vendored schemas:** `src/code_sensei/resources/schemas/workspace-v1/*.schema.json`
  (8 Draft 2020-12 closed schemas, byte-identical to `#124`, zero peer runtime
  dependency).
- **Contract pin fixture:** `tests/fixtures/workspace_v1/code_contract_pin.json`

## Standalone vs Opt-In Workspace Root Resolution

When no workspace option is configured, CodeSensei retains its existing
standalone default state directory (`--state-dir` or OS default).

When opted in, root precedence is strictly:

1. Explicit `--sensei-dir PATH`
2. Environment variable `SENSEI_DIR`
3. Project config `workspace.root` (relative paths resolved against the config
   file's parent directory, never the shell `cwd`)
4. Unset (`configured: false`, `source: "unset"`)

Conflicting explicit roots (including passing both `--state-dir` and
`--sensei-dir`, or conflicting repeated `--sensei-dir` flags), empty/whitespace
values, NUL bytes, symlinks, and relative `workspace.root` without a config
anchor fail closed.

## Directory Layout and Three-Tier Authority

```text
<sensei-root>/
  workspace.v1.json
  code-sensei/v1/runs/<sanitized-run-id>--<sha256(repo + "\0" + run_id)[:12]>/
    manifest.json
    design/
    stories/
    tickets/
    checkpoints/
      native-state/state.sqlite3   # Authoritative Code store (user_version=13)
      *.checkpoint.json            # Immutable redacted exports
    artifacts/sha256/<digest>
    events/code-sensei.jsonl
    status/
      derived-status.json          # Disposable derived view (authoritative: false)
      timeline.md
```

- **Tier 1 (Authoritative):** Code's private SQLite store (`user_version=13`),
  `blobs/`, and Git worktree lease remain the sole source of execution, lock,
  and receipt authority. No shared writable SQLite database or daemon exists.
- **Tier 2 (Immutable exports):** `manifest.json`, `artifacts/sha256/<digest>`,
  `checkpoints/*.checkpoint.json`, `events/*.jsonl`, and snapshot records are
  bounded, allowlisted, redacted (`contains_secrets: false`,
  `contains_raw_prompt: false`), and never grant approval or dispatch authority.
- **Tier 3 (Disposable derived views):** `status/derived-status.json` and
  `status/timeline.md` carry `authoritative: false`, `disposable: true`,
  `dispatch_authority: false` and can be deleted and rebuilt deterministically
  from verified immutable exports.

## Per-Stage Checkpointing and Reconciliation

`src/code_sensei/staged_runner.py` persists durable per-stage checkpoints in
`Store` settings under `staged-workflow-checkpoint:{run_id}` without changing
SQLite `user_version=13`:

- Pre-launch (`intent_committed`, `dispatched=False`)
- Dispatched / awaiting result (`dispatched_unacknowledged`, `dispatched=True`)
- Result staged before receipt (`receipt_staged`, raw wire blob pinned)
- Candidate commit frozen (`candidate-freeze:<attempt>`)
- Independent candidate checks verified (`checks:<attempt>`)
- Build receipt recorded (`build-receipt`)
- `#135` integrity receipt and `CandidateHandoff/v1` (`handoff`)

`reconcile_staged_workflow` (CLI: `code-sensei staged-workflow reconcile`):

- Replays terminal frozen runs with zero new calls, checks, commits, builds, or
  handoffs.
- Reuses verified `receipt_staged` / `acknowledged` outputs, candidate commits,
  verified check observations, build receipts, and handoffs without duplicating
  work or charges.
- **Never blindly redispatches** a `dispatched_unacknowledged` provider stage:
  when `original_status_probe` is absent or reports unknown/unavailable, returns
  a structured `held` outcome (`next_safe_action: "hold"`, zero new model calls).
- Holds without mutation on changed repo/base/config/task/overlay/authority or
  missing/corrupt blobs.

All exported records preserve `#135` semantics (`claims_are_evidence: false`,
`independent_review_substituted: false`, `independent_qa_substituted: false`,
`delivery_authorized: false`, `publication: null`).

## Optional private context bindings

A trusted in-process host can pass `context_checkpoint=ContextCheckpoint(
authority, admit)` to the native staged workflow. The authority identifies
the current scope, policy and optional advisory overlay. The local admission
callback supplies a `ContextAdmission` containing the pinned request,
ready preflight and the final packet rendered with the live task session.
The native runner checks the selection against its actual whole-file input
and current read and write scopes before it records a stage intent. The
current binding covers Codex and Claude prompt input and configured API
request bodies. An unsupported renderer holds.

Each provider attempt gets a content-addressed private receipt with the
canonical selection, selected file hashes, snapshot and selector identities,
and sanitized envelope, schema and wire digests. The receipt also binds the
task, checkout pins, stage, attempt, operation and native input fingerprint.
A blob without a journal reference grants no authority. Neither the source
bodies nor the wire are saved by this binding. Shared workspace v1 exports
use the existing redacted projection.

Private receipt v2 (`sensei.code.context-checkpoint/2`) uses the ready
manifest digest as `selection_digest`. The manifest binds the request and
its complete-file evidence. Admission checks the ready preview's digest
against that manifest and verifies the manifest against pinned Git evidence.
The receipt reader recomputes the manifest digest and checks the stored
selection identity. The ranking-plan digest is retained as `selector_digest`
for provenance.

Private receipt v1 (`sensei.code.context-checkpoint/1`) used `selection_digest`
for the ranking-plan digest. The reader preserves that identity and verifies
the stored request and manifest without rebuilding the ranking plan, whose
inputs were not retained.

The original preflight and finalizer enforced the smaller of the context and
route byte ceilings. The v1 binder trusted the host callback to supply that
preflight and could retain an oversized packet supplied directly by the
callback. The current reader requires `input.wire_bytes` to fit the stored
request's `budget.max_input_bytes` for both receipt versions. An oversized v1
receipt yields `context_checkpoint_invalid` and holds reconciliation before
any provider status probe. Preserve the original receipt and treat the
original send status as unresolved.

- Before intent commit, an interrupted attempt can obtain a fresh selection.
  Any unreferenced blob remains in the private store under the existing
  retention rules.
- After intent commit and before send, recovery reopens the bound receipt and
  verifies the pinned files and current authority. It checks that the native
  envelope and rendered input are identical before sending. The admission
  callback runs only for stages with no original intent.
- After a possible send, native effect reconciliation decides whether the
  original operation completed or was confirmed unsent. An unknown operation
  stays held. A staged receipt is reused without repeating that call.
- After terminal freeze, `replay_staged_workflow` verifies the stored
  references and uses the completed receipts. It starts no provider
  operations, checks, builds or candidate commits.

A disposable index can be cleared without touching these receipts. Preserve
the authoritative store, its blobs and the pinned Git objects while
recovering. Use the same `ContextAuthority` when reconciling an interrupted
context-bound task. To roll back for new tasks, omit the optional binding.
Existing context-bound attempts keep their original requirements.

## Capability Matrix (`sensei.workspace.capabilities/1.0`)

| Stage | Inspect | Reconcile | Resume | Replay | Hold | Read-Only Copy Resumable |
| --- | --- | --- | --- | --- | --- | --- |
| `code:prepare` | supported | supported | supported | supported | supported | `false` |
| `code:advisory` | supported | conditional | conditional | supported | supported | `false` |
| `code:plan` | supported | conditional | conditional | supported | supported | `false` |
| `code:attempt` | supported | supported | conditional | supported | supported | `false` |
| `code:self-review` | supported | conditional | conditional | supported | supported | `false` |
| `code:checks` | supported | supported | conditional | supported | supported | `false` |
| `code:candidate-freeze` | supported | supported | conditional | supported | supported | `false` |
| `code:build-receipt` | supported | supported | conditional | supported | supported | `false` |
| `code:handoff` | supported | supported | unsupported | supported | supported | `false` |
| `code:publish` | supported | supported | conditional | supported | supported | `false` |

## Backup, Read-Only Replica, and Cold Secondary-Runner Recovery

- **Quiescent backup (`workspace backup`):** Uses `Store.maintenance()` +
  `maintenance.create_backup()` and rejects any live `-wal`/`-shm`/`-journal`
  sidecars.
- **Read-only replica (`workspace import-readonly`):** Restores strictly as
  `authority_mode: "read_only_replica"`, `writer_eligibility: "inspect_only"`,
  `freshness.mode: "offline_archive"`. Attempting to resume or write from a
  replica fails closed with `readonly_copy_cannot_write`.
- **Cold secondary-runner writer (`attach_secondary_runner_writer`):** Requires
  explicit writer authorization, a qualified `local_private_fs` or
  `hosted_durable_private` (`durable_across_job_loss: true`,
  `single_writer_fenced: true`, `authoritative_eligible: true`) backend,
  matching `store_uuid` SHA-256 and `subject_ref`, and a non-retired worktree
  lease. `actions_cache` and `shared_network_sqlite` fail closed with
  `unsupported_storage_backend`; an `unavailable` backend holds cleanly
  (`held_requires_reconcile`, `next_safe_action: "hold"`).

## Known Limitations

- Live vendor CLIs (`codex`, `claude-code`) do not currently expose a
  qualified remote original-operation status API; post-launch interruptions
  without a conclusive probe hold rather than claiming universal mid-call
  resume.
- Hosted ephemeral second-job recovery requires a separately provisioned
  private durable backend; no cloud storage backend or Actions cache is
  authorized as writer authority.
- Non-destructive adoption (`workspace adopt`) preserves the legacy store in
  place; `workspace rollback-adoption` removes only workspace projection files.
