# Qualification

This candidate is a fixture-qualified foundation with **production dispatch
disabled**. It does not claim usable live Codex/Claude execution, model review,
provider cancellation, complete runtime isolation or actual GitHub publication.

Candidate receipts are kept by the owner outside the distribution and bind exact
source, interpreter/host versions, artifact, lock and test-input hashes.
Linux-specific lifetime tests are skipped on macOS and require actual Linux
execution; no macOS result qualifies them. Local checks do not qualify a different
hosted OS image. Every intended Python/platform cell needs its own exact-head CI
receipt; matching Python versions alone do not establish platform equivalence.

Maintenance exclusion uses a composed proof: actual byte-pinned predecessor
compatibility and active-client refusal, plus fresh real SQLite subprocesses
that bypass the advisory gate and receive numeric BUSY at the protected read
and write-reservation operations. Only the witnesses use zero busy retry time;
neither the predecessor nor production settings change. Unlocked controls and
an advisory-only counterexample must expose missing kernel exclusion, and
application rows/schema/identities/blob/control inventory must remain unchanged.
The ten-second witness deadline is containment; timeout, wrong/missing evidence,
unrelated errors or unconfirmed cleanup fail qualification. The historical
default busy-handler constructor timeout remains unexplained. The replacement
proves exclusion within the trusted local-filesystem scope, not legacy response
latency, native scheduling behavior or hostile same-user isolation.

```sh
python -m pip install --require-hashes -r requirements-dev.lock
python -m build --no-isolation --sdist --wheel
python tools/normalize_sdist.py dist/*.tar.gz
python tools/check_dist.py --dist-dir dist
python tools/qualify_installed.py --dist-dir dist --artifact wheel --mode fixture
python tools/qualify_installed.py --dist-dir dist --artifact sdist --mode fixture
python tools/qualify_installed.py --dist-dir dist --artifact wheel --core-only
```

The qualifier creates fresh ordinary environments outside the checkout. Source
reads/import fallback are denied. External synthetic CLI/GitHub fixtures remain
outside the installed wheel. ReviewSensei 0.9.5 is checksum-pinned and uses its
actual released fixture backend; this is not live model review. Synthetic
lost-response publication must reconcile one fixture create. Missing required
review blocks acceptance. These checks produce no runtime authority.

## Standalone reviewer boundary

The [published consumer lock](https://github.com/malsabbagh/review-sensei/blob/12054803528f7e9853c3a06096bffa485bcec90a/docs/validation/review-0.9.5.lock.json)
selects **ReviewSensei 0.9.5**,
`c3c32333d2b601dc58c45f4123a0400b887cf2e407b8ddca1fa9447bad907e62`.
Use the direct wheel install in the [walkthrough](fixture-walkthrough.md).
The optional extra alone pins the version, not the archive. Before reserving
a worker or verification pass with a configured reviewer, Code checks the
direct archive hash, the installed wheel payload (including the inventory
operation and schemas), and the pip launcher and interpreter in one POSIX
environment. The two qualified POSIX pip entry points (current
`removesuffix` and older `re.sub`) must match independently of the generated
`RECORD`. An index-only, editable, missing or changed installation cannot
supply that proof. The environment and operator remain trusted; these checks
do not isolate a hostile host. New tasks use `0.9.5/v1`. Historical 0.8.8
and 0.9.4 task documents remain readable but cannot dispatch under a different policy.
Reading the same submission key and request in its original store only
returns the saved receipt. A new key or a new dispatch of that old task
is refused. The shipped schemas and public registry stay byte-compatible;
the validator separately admits the current contract for new work.
The offline 2.8 trial keeps its own reviewer contract.

With **no reviewer configured**, core-only work can still reach verification
and wait there with `required_review_missing`. A configured reviewer whose
installation no longer matches the pin instead fails before reservation.

Each standalone invocation obtains the canonical inventory with
`review-sensei plan --diff INPUT --json --diff-inventory-only`, without
inference. It requires a zero exit, one matching stdout capture and no
stderr. Code cross-checks the declared file paths and hunk counts against
the original Git headers and LF boundaries. One review must cover every
ordered path and hunk, and the exact file set. Code rechecks the installation
and schemas before recording the measured wheel identity. Private evidence
stores the sealed receipt **first**, then the original result, outcome and
inventory bytes in that order. Only the clean synthetic `fixture-v1`
legacy-policy exercise can omit its verdict; this is not an approval.
An inventory by itself never satisfies Review.

The [producer correspondence vector](https://github.com/malsabbagh/review-sensei/tree/3c6564b7e008ed9c5cf51a563a20f67ce8d2d549/tests/fixtures/review-correspondence/v1)
is a synthetic interoperability test only. It cannot issue Code evidence,
accept a run, trigger a fallback review or replace the mandatory standalone
check. Only the [configured synthetic handoff](configured-providers.md#installed-manager-handoff-synthetic-only)
can import typed evidence from Manager. The same installed wheel and
launcher must pass both checks. Real provider settlement remains unqualified.

## Installed qualification

Each wheel or rebuilt-sdist journey uses one frozen artifact, harness and lock
snapshot in one fresh environment. A separate inventory child discovers the
copied installed tests. The scheduler visits whole modules by descending
test count, breaking ties lexically. Each module goes to the batch with the
fewest tests, choosing the lowest index on ties. Each batch runs its modules
and tests in lexical order. The digest covers the version, rule, complete
inventory digest and exact ordered batches. Prior outcomes, skip predictions
and timings have no effect on assignment.

Default format 2 uses `whole-modules-count-desc-greedy-two-v2` and runs two
batches in sequence. Explicit format 3 retains four batches in two pairs
under `whole-modules-count-desc-greedy-four-v3`. Explicit format 4 retains
eight batches in four pairs under `whole-modules-count-desc-greedy-eight-v4`.
Format 5 uses `whole-modules-count-desc-greedy-twenty-v5`. Twenty smaller
batches reduce the chance that several slow modules share one phase. Format 6
uses `whole-modules-count-desc-greedy-twenty-v6`, keeps a bounded two-worker
local pool per runner (`format6_max_workers() == 2`), and supports deterministic
`--batch-shard INDEX/TOTAL` splits across CI runners. A module still runs in
a single child.

In paired formats (3 and 4) the inventory and sample finish first and the
parent runs consecutive pairs in schedule order. Format 5 schedules the twenty
batches on a bounded two-worker pool without lockstep pair barriers: as soon
as one child finishes successfully and checks pass, the next batch starts
under the same shared artifact deadline. Format 6 uses the same barrier-free
two-worker local pool, and hosted CI splits the twenty batches across two
alternating runner shards per artifact (`wheel-core-1`/`wheel-core-2` and
`sdist-1`/`sdist-2`) with `core-only` running alongside `wheel-core-1` (4×
combined parallelism across two runners). At most two children run concurrently
per runner in format 5 and format 6, and any failure stops further
admissions while awaiting the in-flight peers. The extra child startups and
repeated checks count against that deadline. Each child has separate inputs,
streams, progress and receipts. Core-only runs only the sample.

The installed command, shard seal and aggregate gate must select the same
qualification format. Formats 3, 4, 5 and 6 use shard and aggregate envelope
version 2 with the exact `qualification_format_version`. Format 6 receipts
record `batch_shard` (`{"index": i, "total": n}` or `null`) and aggregation
requires every shard to cover a complete, disjoint union of all twenty batches
with identical producer, schedule, harness and lock identities. An older
receipt, a missing last phase or a mixed pair of lanes cannot qualify a new
run.

On failure the parent stops further launches, signals the peer supervisor to
stop its direct child and joins both supervisors before exporting evidence.
The original failure stays primary. A stopped peer reports `peer_failed`.
The parent writes a receipt even if it refused to start a child. In that
case the exit code is absent and the parent cannot claim a reap.
`receipt_persisted` records whether the parent saved its file. If the peer
receipt could not be saved, the failure report retains that observation
under `unpersisted_peer`. A failing peer input check outside the child
supervisor appears in `secondary_errors` with its stage and optional error
number. Preserve the failed run for reconciliation.

The sample and every scheduled batch must succeed. The disjoint union of
executed test IDs must equal the discovered inventory,
including shared subclasses, with exactly the platform-specific skip cases and
reasons. Missing, duplicate or unexpected tests, skips, or terminal receipts fail.
Ordinary full discovery remains unpartitioned in its original order.

Every child repeats checkout/build-root read and import denial, checks installed
identity and package nonmutation, and binds its terminal receipt to the artifact,
harness, lock, schedule and phase. Phase and test start/outcome/stop records are
flushed durably; test stop follows cleanup. Use `--evidence-dir NEW_DIRECTORY` to
retain the allowlisted progress, inventories and parent receipts. Raw streams
and failed synthetic state stay outside the public export. Stdout contains one
terminal JSON document. Failure preserves bounded stream prefixes, their hashes,
truncation flags and the direct-child exit/reap observation; it does not prove
detached descendants ceased. A timeout, pipe uncertainty or nonzero/malformed
terminal result stops the campaign and remains a failure.
Closed phase payloads are validated before aggregation. The copied harness and
lock manifest are rechecked before and after each phase, including the sample's
fixture aliases. Evidence export excludes arbitrary JSON files and private
fields. Cleanup, diagnostic-read or export errors retain the first failure and
separate closed error codes; unavailable hashes and unconfirmed reaping stay
explicit. A receipt-write failure cannot claim durable persistence. The new
export destination is reserved before setup begins.

Inventory has a 60-second ceiling. The sample and each behavior batch have
a 600-second ceiling. All phases share the same artifact deadline. The whole run has
a 2,100-second budget across setup and phases (300 seconds for format-6 core-only lanes), with at most nine seconds of owned
child finalization outside an execution deadline. Finalization permits only
termination, reaping and evidence retention. These are finite harness bounds;
product, individual test, SQLite, cancellation and process deadlines are
unchanged. The earlier combined-child 600-second timeout remains incomplete
qualification with its precise inner position unknown. Partitioning does not
establish its cause or repair a product defect.

Hosted qualification splits build from test execution so `producer` tests and
the eight installed shards start immediately after `producer-build` uploads the
immutable matching OS/Python bundle. Two `producer-build` jobs build/audit the
wheel and sdist and retain the bundle and inventory. Two `producer` jobs run
the ordinary test suite across three concurrent per-file `unittest discover`
workers (`tools/qualification_shards.py run-tests --workers 3`, falling back to
serial discovery if nested packages exist), plus standalone skill and
documentation checks. Eight `installed-shards` jobs (`wheel-core-1`,
`wheel-core-2`, `sdist-1`, `sdist-2` on both `ubuntu-24.04` and `macos-15`)
verify the bundle identities before running fresh wheel, rebuilt sdist and
core-only qualification under format 6. Retained workflow metadata supplies
numeric job/artifact IDs for acceptance. A failed/skipped dependent lane is
unqualified; all build, producer and installed jobs plus the Windows portable
job require actual success before the final gate validates their receipts.
Feature branch pushes do not duplicate PR qualification; PR concurrency cancels
superseded runs while `main` pushes run to completion. Permissions and
repository rules are unchanged.

The existing Codex CLI target is 0.163.0. Prior controlled-responder probes did
not establish complete descendant cessation or effective instruction/tool
isolation. Resume must not follow an unconfirmed lifetime. The current Darwin
backend quarantines forks; Linux subreaper tests still do not, by themselves,
qualify a real CLI, filesystem/network containment or remote provider cessation.
Use an existing approved runtime environment and exact profile for a separate
actual start/cancel/resume/tool/isolation campaign. No runtime installation,
credential change, model pull or provider fallback is implied.

The single-step 2.2 admission path currently admits only an explicitly trusted
`codex-v1-fixture/1` registration. The shared executor contract suite observes one
supervised fake CLI, real local cancellation, canonical/wire identity mapping and
independent synthetic verification. It also checks production/native-resume
refusal. The simulated provider declaration does not prove the actual endpoint,
account, model, instructions, tools or containment of any vendor CLI. Revocation
before dispatch or before owned gate release prevents target execution; retained
unknown windows remain quarantined rather than manufacturing cessation evidence.
Adding another shared driver case or installing a binary grants no runtime
authority. Production stays disabled until separately reviewed exact-mode proof.

Claude wire tests are original synthetic frames, not installed-version
transcripts. Its decoder is unregistered and reports untrusted protocol data;
no provider identity, billing proof, native-resume or cessation receipt follows.

The intended CI matrix is standard GitHub-hosted Ubuntu 24.04 x64 and macOS 15
arm64 on CPython 3.14.10, plus Windows 2022 portable package contracts on that
same interpreter. A configured workflow is not evidence that those cells
passed; each requires its own exact-head results. Repository visibility does not
override runtime preflight or qualify an execution mode.

The explicit distribution inventory excludes control stores, credentials, user
homes, raw logs, Git history and unrelated source. Pattern screening is a
secondary check, not proof of arbitrary-secret absence or rights ownership.
Source-archive normalization removes tar ownership, extended metadata and build
timestamps without changing file payloads or modes. The auditor rejects those
headers if they return, optional wheel metadata, and unapproved package contact
or source-URL metadata. These checks complement the source/content review.
The project uses the [MIT License](../LICENSE). The auditor requires exactly
the approved MIT metadata and license bytes in source, wheel and sdist, while
rejecting additional identity/contact/source metadata. License and notice changes
require rebuilding and fresh qualification. Public visibility and registry
publication remain separate owner decisions.

## Claude fixture qualification scope

M5 implements the synthetic `claude-print-fixture/1` contract through the existing
owned supervisor/runner. The same public durable-driver tests cover Codex and
Claude fixtures. Adversarial stream, denial, identity, output/time, cancellation,
restart and lifetime cases are fixture evidence only. A separate independent
check profile and released offline reviewer fixture are required for acceptance.
No real Claude start/cancel/resume, auth/routing, protective context/tool policy
or complete vendor descendant lifetime is qualified. Production stays disabled;
native resume, hard token/cost enforcement and Ollama remain unsupported here.

## Ollama fixture qualification scope

M6 adds local and direct-cloud Ollama profiles through the same Claude driver
and durable lifecycle under the distinct 2.4 projection. Its route reader and
real offline evaluator require exact identities and separately approved start
and provider-lookup evidence. The controlled responder lives inside the fake
worker, opens no socket and never calls a provider or changes server/model state.
Its invocation record retains route/model/session/config/provider identities and
auth presence/match predicates, never a token. These are synthetic request and
environment observations, not actual HTTP or managed-settings isolation proof.

Shared contract cases cover worker/result separation, independent acceptance,
owned and closed-gate cancellation, persistent restart budgets and native refusal
for both profiles. Route/evidence negatives cover forwarding, unknown identity,
availability, auth, endpoint, mode, provenance, revocation and expiry. Format-5
maintenance must preserve complete prior state and exclude the byte-pinned M5
client. Source and installed artifact results qualify only their recorded head,
platform and synthetic mode; they do not enable production or real credentials.
External-server cessation and real token/cost accounting remain unsupported.

## Cursor fixture qualification scope

M7 adds the explicit 2.5 `cursor-print-fixture/1` projection. Original fixtures
exercise strict whole-object terminal output, fresh observed sessions, exact
model/config/provider bindings, private stream association, owned cancellation
and independent acceptance through the shared lifecycle. Captures are consistency
evidence; they do not establish vendor execution or current authority.

No real Cursor start/edit/model route, account access, project instruction/tool/
hook/MCP isolation, native resume or complete vendor lifetime is qualified. The
fixture permits only balanced scoped Edit events and no nonempty stderr. It
performs no provider request and proves no remote cancellation or cost. Unknown
usage stays unknown; production and hard cost/token caps refuse. See the
[protocol boundary](cursor-protocol.md) and [2.5 contracts](contracts.md#cursor-fixture-contracts-v25).

## Antigravity fixture qualification scope

M8 adds the explicit 2.6 Antigravity fixture and reuses neutral worker-result 2.5.
Original fake_agy framing exercises one input envelope, exact observed
conversation/model/tool/schema, sticky denial, strict step order and terminal
structured output. Any stderr blocks success, even at exit zero. Raw counters
are one reported cumulative snapshot; core independently rechecks them without
summing step counters, inferring missing values or granting budget refunds.

Shared contracts cover owned and closed-gate cancellation, exact-mode authority,
independent checks/review, fresh restart, preserved budgets and uncertainty after
supervisor loss. Tampered private input/output, observations and predecessor
captures must refuse without dispatch or journal mutation. Format7 maintenance
preserves complete prior state and excludes the actual byte-pinned format6 Store.
Source and every wheel/rebuilt-sdist/hosted profile need their own current receipts.

Installed agy 1.4.0 help/version evidence establishes only version and flags.
No actual start, schema enforcement, model/account route, conversation persistence,
instruction/tool/config isolation or complete vendor lifetime is qualified.
Native resume, provider lookup, remote cancellation, hard token/cost caps and
production remain unsupported. No credential lookup, provider request, new host
or registry release is introduced. See the [protocol](antigravity-protocol.md).

## Model-free host experiments and offline replay

M9 adds `tools/qualify_runtime.py` in the reviewed source/sdist tool set. It does
not install dependencies, discover vendor CLIs or make an inference request.
With an already prepared locked developer environment, run from the checkout:

```sh
python tools/qualify_runtime.py --help
python tools/qualify_runtime.py --stage model-free --package-origin source \
  --profile owned-host-canaries-v1 --inference never \
  --evidence-dir ../host-experiment-NEW
```

Choose a new private destination outside the checkout. `inventory` measures the
explicit file catalog without starting a helper. `model-free` runs seven closed
cases through the existing process owner: permitted read/write, bounded private
capture, pre-dispatch tool refusal, owned completion, closed-gate cancellation and
running cancellation. A successful campaign observes six owned boundary receipts
and five helper target markers. The refused operation remains unsupported even
when its negative test passes. Original input/stdout/stderr, effects and controls
are privately hash-bound; redacted process output is never substituted for them.

Inventory is cooperative and bounded at ten seconds. Each helper has at most
five seconds and 64 KiB combined output; the campaign has a 60-second execution
budget. Refresh the remaining budget before each launch. Existing owned cleanup
bounds remain unchanged. Finalization time is separately measured through input
rechecking; its reported measurement precedes the manifest write itself. Arbitrary
filesystem operations are not preemptible and no new product latency SLA follows.
A timeout, truncation, input drift, incomplete cleanup or evidence persistence
failure refuses a complete result. Stop after the first failed/uncertain case;
remaining cases are explicitly not run. Never signal a process from saved IDs.

The installed artifact qualifier freezes the actual audited wheel payloads,
METADATA, lock and copied tool/helper identities. Its copied tests run the same
host experiment with `--package-origin installed --artifact-inventory FILE`,
checkout/build reads denied and installed bytes checked before/after. An sdist
lane records both its source archive and rebuilt installed-wheel identity.
Arbitrary self-written inventory files are consistency inputs, not trusted
producer approval or proof of an exhaustive native/runtime closure.

`--stage installed-replay --package-origin installed --artifact-inventory FILE
--replay-dir PRIVATE_PROOF --evidence-dir NEW_PRIVATE_OUTPUT` performs only
bounded offline reads and in-process validation. It starts no child, listener or
provider request. Preserve the original manifest, subject, origin, timestamps and
raw bytes. A separate `replay-report.json` binds the original proof/evidence set
and an independently measured verifier inventory in `manifest.json`; the latter
is explicitly an inventory, with no executed cases. A valid unsuccessful original
retains `original_passed=false`; replay cannot replace a fresh host campaign.
Input/output overlap, unsafe permissions, symlinks, changed/missing bytes,
oversized or unreferenced evidence and reused destinations refuse.

Exit 0 means the selected required oracles and durable evidence checks passed.
Exit 1 means failed, incomplete or uncertain evidence, including integrity-valid
replay of an unsuccessful original. Exit 3 is an unsupported stage or unmet
prerequisite before helper effects; exit 2 is invalid usage. Stdout is an
allowlisted JSON summary with no raw paths, nonces, captures, environment values
or exception text. A write failure cannot claim a durable proof. Evidence
hashes and producer IDs do not authenticate a producer or grant M2 approvals.

Darwin experiments use only the existing non-forking kqueue boundary. Linux
synthetic descendant tests remain separate actual Linux evidence. Neither
qualifies vendor instruction/tool discovery, filesystem/network containment,
remote cessation/accounting, native resume or hard token/cost caps. The
`controlled-responder`, `actual-provider` and `native-resume` selections return
typed unsupported before package discovery, credentials, sockets or dispatch.
See the [experiment ADR](adr/0009-runtime-experiment-evidence.md).

Each private host inventory records the controller's actual effective UID and
its zero/nonzero class, bound by `host_digest`. The profile inherits the invoking
process identity and never requests a UID or privilege change. A zero UID is an
observation, not authorization or a qualified elevated profile; a nonzero UID
does not prove absence of capabilities, entitlements, group access or other
ambient authority. Child identity and privilege confinement remain unqualified.
Missing initial observation blocks before helpers. Identity drift before an
owned launch or during final input/replay rechecking stops completion while
preserving earlier observations and actual cleanup facts. Public summaries omit
UID details. Replay keeps the original observation and the current verifier's
observation separate; differing identities do not promote or relabel the proof.

## E1 preparation and real trial gates

The 2.8 contracts, format 8 fence, offline observation/assessment readers and
completed-handoff recovery regression are preparation only. Generated complete
ReviewSensei 0.8.12-shaped captures prove parser consistency, not an actual
installed-provider review. The durable recovery regression uses the current
0.9.5 fixture reviewer and an original synthetic worker; it does not qualify
Codex, Ollama, another vendor, instruction/tool isolation or real E1 readiness.

Before the first real task, select and independently qualify one concrete
authorized host/profile: exact installed worker/reviewer closures, provider,
model/account/config, bounded workspace and permitted data, effective policy,
cancellation and owned descendant cessation, results and enforceable budgets.
No available tool, schema, healthy process or synthetic/Linux canary alone proves
that tuple. Unknown token/cost limits or remote effects remain unsupported.
Attaching an unrelated version output cannot authenticate a review invocation.
The actual native App approval stage is separate from local CLI output and
Code Sensei's attributed engineering assessment.

The first real trial must agree a bounded genuine bug and expected behavior,
show RED before/GREEN after, retain a completed-worker interruption/recovery
without repeated work, invoke the actual installed local ReviewSensei before
creating the draft, and reach complete exact-head native App APPROVED with
legitimate findings dispositions. Retain elapsed time, human interventions,
rework and unsupported steps so the user can assess the run without reconstructing
it. The user is the final merge gate for that trial PR. Optional multi-provider
features are not prerequisites for a narrower safe entry point. Milestone
completion alone is not this acceptance evidence. The October 24–25, 2026
America/Toronto target is a target, never permission to waive these gates.


## CI coverage and Windows boundary

Core qualification runs 14 jobs on standard CPython 3.14.10: two Ubuntu/macOS
`producer-build` jobs, two `producer` test jobs, eight installed
wheel/core-only/sdist shards, one Windows portable
package job, and one Complete qualification gate. Feature branch pushes do not run
Core; PRs, main pushes and tags do. The final gate rejects missing or failed jobs
and validates the complete same-run/attempt artifact receipts. Pip download caches
never replace hash-locked installation or qualification evidence.

Python 3.11–3.13 remain in the declared install range but no longer receive CI
qualification on every change. No receipt for an untested version is implied.

The Windows job qualifies separately installed wheels and wheels rebuilt from the
sdist, outside the source tree. Its eight explicit contracts cover CLI entrypoints,
guides/resources, invalid CLI envelopes, canonical JSON, schemas, literal relative
paths, installed import origins, and refusal of unsupported process supervision.
The closed receipt records the input wheel/sdist and exact installed rebuilt-wheel
digests, standard CPython identity, and isolated installed origins. The final gate
audits all three retained Windows archives against the reviewed source and their
receipt digests; independent OS builds need not have identical archive bytes.
Unexpected skips or failures fail qualification. It does not qualify a Windows
state store, migration, workspace lifecycle, task execution or live agents.
Those features still require POSIX locking, ownership and process supervision;
fixture or portable smoke results do not establish Windows production support.


## Production Muse preparation evidence

The preparation tests use original disposable inputs and a sentinel executable,
never actual Muse. They exercise public CLI/API measurement, immutable retention,
reopen/drift refusal, malformed inputs and a killed pre-commit transaction. These
are local preparation consistency checks. They do not qualify the sentinel as
Muse, measure effective instructions/tools/dependencies, establish account/endpoint
or included allowance, bound combined observer/judge/subagent inference, or prove
complete descendant cessation or remote settlement. No real execution is enabled.

The wheel carries this module and canonical guides under the exact distribution
inventory. The sdist and installed qualification harness also carry its regression
tests. Existing eight CI
lanes, full behavior tests and the separate Windows portable boundary remain
required; local source results never substitute for fresh hosted/platform receipts.
See [the proposed preparation ADR](adr/0016-muse-production-preparation.md).


## Production lifecycle contract evidence

The 2.12 tests use original disposable inputs, pure non-authoritative packet data
and the closed runtime gate. They never enable a fixture as production or invoke
Muse. They cover versioned schema/resource preservation, current-input drift,
preallocation refusal, imported-state start refusal, exact runtime/prompt/authority
bindings, immutable reviewer routing and the actual format 11 reader's refusal of 12.
Original 2.9 completion/cancellation/no-replay tests also run on format 12 through
the shared handoff mechanics. This is contract evidence, not runtime qualification.

Timed-out installed campaigns retain their original uncertainty and synthetic
state. A current process-list absence or an already settled fixture run cannot
retroactively prove complete descendant cessation. Never retry or settle those
campaigns from a new qualification run. Source build tests need authorized write
access to their checkout for setuptools metadata; a separate writable rerun does
not relabel an earlier failed full-suite receipt.

## Muse local shutdown and retained exposure

Store13 adds a backed-up append-only local exposure ledger for production2.12.
The read-only `muse-exposure` command separates local cessation from unknown
remote usage and cannot authorize dispatch or settlement. A possible release
holds later Muse attempts across destination aliases within that Store. This is
not an account-wide spending cap. No absolute vendor cessation promise is
required; actual whole-process containment and account/checker observations are
still missing here. See the [execution plan](muse-shutdown.md) for exact controls,
qualification limits and the Linux host/security action awaiting approval.

## Installed core check

A core-only wheel installation (without the optional `review` extra and without
a source checkout) supports read-only capability inspection (`--version`,
`guide operations`, `execution-modes --json`, `story-routing-policy --json`,
`requirement-handoff-policy --json`, `providers --existing-state --json`),
bounded local provider proposal runs, `story-routing`, `requirement-handoff`,
and `build-receipt` verification. Standalone agent skills under
`.agents/skills/` (`code-sensei-prepare`, `code-sensei-run`,
`code-sensei-handoff`) verify against this installed core surface while
keeping required review and acceptance blocked when no reviewer is configured.
