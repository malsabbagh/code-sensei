# Architecture

The [local outbound sanitizer](sanitization.md) replaces recognizable
credentials and personal data per call with task-scoped opaque placeholders
before prompts, disposable harness workspaces, autofix contexts, or cross-CLI
handoffs leave the controller. [ADR0032](adr/0032-local-model-context-sanitization.md)
records the in-memory mapping, fail-closed policy, external restriction hook
composition, and candidate-evaluator limits.

The [delivery integrity reconciler](delivery-integrity.md) emits closed
`IntegrityReceipt/v1` and `CandidateHandoff/v1` records bound to trusted Git
diff-tree/status inventories and independent observations without substituting
QA or native review. See [ADR0033](adr/0033-delivery-integrity-reconciliation.md).

The [existing-branch publisher](autofix-publish.md) consumes independently
verified postimages and a fresh human confirmation. [ADR0031](adr/0031-autofix-publish.md)
separates its one-write ledger, credentials and readback from the draft-PR publisher.

The [staged standalone implementation workflow](staged-workflow.md) refines
standalone implementation into separately configurable `ImplementationPlanner`,
`Coder`, and `SelfReviewer` stages with closed outbound envelopes, no growing
chat history, per-stage routing without hidden fallback, and selective
downstream invalidation. [ADR0034](adr/0034-staged-implementation-workflow.md)
documents the non-substitution invariants and remaining Epic #13 qualification
work.

The [synthetic hosted-preview controller](autofix-host.md) exercises
independent job clients with one durable local owner. See
[ADR0030](adr/0030-autofix-host.md) for the enrollment and recovery limits.

The [direct autofix adapter](autofix.md) binds a versioned repair request
to the configured provider owner. [ADR0028](adr/0028-autofix-operation.md)
records reservation, historical lookup and private export boundaries.
The [independent verifier](autofix-verification.md) binds a frozen baseline to
a disposable candidate tree. [ADR0029](adr/0029-autofix-verification.md)
records the separate observation, recovery and limited authority.

The explicit 2.10 artifact family reuses the ordered owner and adds exact
producer-manifest, resolved-input and import-journal associations. A committed
import forms a separate edge between predecessor and target checkpoints;
M10's 2.7 equality rule remains unchanged. Existing Codex/Claude fixture routes
retain independent admission, fresh sessions and separate final acceptance.
See [ADR0015](adr/0015-immutable-artifact-handoff.md).

RunService and its thin CLI own durable task lifecycle operations, SQLite
state/events, explicit authority, fenced worktrees and independent acceptance.
An internal closed registry selects the worker driver; independent commands have
a separate sandbox seam. Explicit versioned Codex and Claude fixture contracts
are registered; both refuse production while actual runtime qualification is
incomplete. No task-selected imports, arbitrary vendor flags or fallback exist.

The synthetic Muse route adds a distinct supervisor-authored execution handoff
for plain opaque output. It binds authoritative Store operations, owned cessation
and a scope snapshot, then uses the same candidate/verification/acceptance path.
It does not invent a vendor result or provider identity. See the proposed
[handoff ADR](adr/0012-muse-supervisor-handoff.md); production remains refused.

Worker results are untrusted data bound to exact packet, task, attempt and
candidate inputs. Deterministic checks and independent ReviewSensei evidence
cannot be replaced by a worker's success claim. External effects have durable
intent and observation; ambiguity keeps the worktree reserved. A heartbeat,
signal, PID disappearance or empty group is not complete descendant proof.

The separate [experimental Darwin foreground API](adr/0014-experimental-darwin-foreground.md)
reuses the existing process owner but returns a distinct observation with
descendant cessation always unknown. It records root exit, group cessation,
forks and tracking errors separately and grants no production handoff,
workspace reuse or acceptance. It does not register a worker or enable inference.

The offline Claude wire component validates synthetic framing and structured
results only. It does not launch, observe, cancel or resume a real CLI. Provider
profiles and versioned semantic bindings now have offline v2 data contracts;
offline qualification evidence has separate v2.1 contracts and a pure evaluator.
Immutable store history now retains these definitions and historical decisions;
durable admission supports explicit synthetic projections; live provider execution
remains unqualified.
Cross-harness continuation must use explicit immutable artifacts and a
new session; opaque sessions are not transferable. No scheduler or task DAG is
provided.

`code_sensei.bindings` describes installation identity separately from provider
selection and immutable policy references. Explicit version-aware readers do
not resolve references, look up credentials or register drivers. The proposed
[semantic contracts ADR](adr/0001-semantic-execution-documents.md) records this
boundary and alternatives; [contract examples](contracts.md#offline-semantic-documents-v2)
show the installed resources. V1 lifecycle/store contracts remain unchanged.

The [contracts](contracts.md), [operations](operations.md) and
[qualification](qualification.md) describe executable behavior and limits. All
runtime/acceptance rules remain in effect regardless of repository visibility.

The [offline qualification ADR](adr/0002-offline-qualification.md) describes exact
subjects, explicitly trusted approvals and bounded evidence snapshots. This
evaluator changes no lifecycle or runtime admission; every report keeps production
dispatch disabled. See the [offline example](contracts.md#offline-qualification-v21).

The proposed [maintenance ADR](adr/0003-quiescent-store-maintenance.md) describes
explicit format-2 migration under exclusive ownership, complete private control
backups and quarantined fresh-directory restores. Stored decisions grant no
current authority. The [operations guide](operations.md#quiescent-store-maintenance)
describes the operator API and failure boundaries.

The proposed [single-step admission ADR](adr/0004-single-step-execution-admission.md)
connects exact immutable bindings and current trusted qualification to the same
Workflow, supervisor, reservations and fences. It adds an explicit 2.2 contract
family, independently bound verifier policies, a synthetic Codex wire projection
and read-only capabilities/result views. Explicit format 3 excludes older clients
before executable v2 state is interpreted. No new harness, scheduler or production
dispatch is introduced.

The [Claude fixture ADR](adr/0005-claude-fixture-driver.md) adds a separate 2.3
DriverConfig and exact registry contract to the same lifecycle. Explicit format 4
excludes predecessor clients before executable driver state. The original external
fixture exercises protocol, cancellation and restart; actual CLI execution,
routing and isolation remain unqualified and production remains disabled.

The [Ollama fixture ADR](adr/0006-ollama-fixture-profiles.md) adds one explicit 2.4
contract descriptor to that same Claude driver, with four additive resources
and a backed-up format-5 fence. A pure route plan plus exact capture linkage and
two current exact-mode decisions admit only offline local/direct-cloud fixtures.
The unchanged binding is evaluated in full in both modes. No fifth executor,
provider daemon, HTTP transport or production dispatch is introduced.

The [Cursor fixture ADR](adr/0007-cursor-fixture-driver.md) adds an independent
2.5 driver/decoder to the same lifecycle. It observes a fresh native session
separately from untouched worker JSON and binds exact private captures to the
fenced finish operation. Format 6 excludes predecessor clients. This synthetic
protocol does not qualify actual Cursor execution or enable production.

The [Antigravity fixture ADR](adr/0008-antigravity-fixture-driver.md) adds the
independent 2.6 driver/decoder and four schemas while reusing neutral result 2.5.
A frozen descriptor in the same closed registry selects shared private capture
validation without changing 2.5 meanings or adding another lifecycle. Format 7
fences executable conversation state. Exact input/output and reported usage are
rechecked by core. This original fixture does not qualify actual agy execution.

The [runtime experiment ADR](adr/0009-runtime-experiment-evidence.md) adds a
closed no-inference host-canary tool and pure bounded proof/replay readers.
It reuses the existing process owner, preserves original private captures and
separates original proof subjects from installed replay-verifier identity.
There is no new launcher, Store format, M2 trust authority or production path.

The [E1 preparation ADR](adr/0010-e1-offline-trial-preparation.md) adds a separate
2.8 intent/observation family and explicit format 8 fence. `trial.py` handles pure
immutable links, `trial_review.py` decodes supplied exact released-schema review
evidence, and `trial_control.py` owns historical registration and non-executing
inspection. The unchanged closed executor registry has no E1 factory. A complete
observation or consistent attributed assessment still cannot satisfy the combined
local-review gate until producer qualification is independently established.


Production Muse preparation is a separate offline measurement module behind
RunService. It retains an immutable local-input and pinned-base manifest in
additive settings, without allocating lifecycle state. Readback remeasures the
subject and rejects drift. Symbolic argv bindings remain plans: no prompt,
workspace, execution packet or admission exists. See proposed
[ADR0016](adr/0016-muse-production-preparation.md).


The [production Muse lifecycle ADR](adr/0017-muse-production-lifecycle.md) adds
explicit 2.12 contracts and format 12 through the same owner. A closed runtime
authenticator refuses the unsupported native tuple before dispatch. Neutral
opaque capture/handoff mechanics are shared with 2.9 without changing its schemas.
