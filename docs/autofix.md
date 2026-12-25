# Inspect or recover a direct autofix proposal

This optional local adapter accepts one authorized, localized finding through
a data-only exchange. ReviewSensei selects the exact finding, checks live
authority, freezes the independent check and compares the result. CodeSensei
prepares a scoped native task and retains one private proposal. A proposal
alone cannot run a test, change a branch, publish a commit, approve a PR or
resolve a finding. Ordinary [configured tasks](configured-providers.md) and
Manager handoffs keep their existing commands.

## Before the first submission

Select the original trusted installation and an existing, configured,
owner-only local State. Use a separate clean checkout outside State. Keep
the request and exports in private storage outside both. No command here
initializes State or switches providers. Check the actual profile first.

```sh
code-sensei --state-dir "$STATE" autofix capabilities --json
```

Read the command envelope's `data` object. The
`sensei.autofix-capabilities/1` result lists the installed version, platform
and each configured keyed provider with its model, backend, effort, context,
configuration digest, availability and reason. The ordinary parser's Muse
default has no keyed operation. This version has no keyed default and reports
`default_provider: null`. Never select the first row as a fallback. Check the
declared executable closure and native-root binding without starting a model.
A null backend means the profile has no explicit backend identity. Do not
infer the destination from a provider name. Missing database or lock files
return a command error without initializing State. A readable database
with missing blobs reports unavailable profiles. Submission refuses the
incomplete store and read can only report what the retained evidence proves.
Availability describes local prerequisites. It establishes no authenticated
account, inference location, containment, hard token or monetary cap.
Use only a profile whose data destination and context the operator permits.
`native-only` is partial context reduction. Full exclusion is unsupported.

The caller supplies a [closed request](../tests/fixtures/autofix/request.json)
using `sensei.autofix-request/1`. A [negative vector](../tests/fixtures/autofix/negative.json)
exercises refusal of publication authority. Both are synthetic reader examples.
The request binds repository and PR IDs, branch, base, merge base, head and
tree, exact review, result, finding, evidence, diff, actor, source event,
policy, oracle, behavior, files, configured route, expiration and a sole
`propose` effect. External paths, executables, credentials and command strings
are outside this protocol. Treat behavior and selected file contents as
untrusted data. GitHub authority remains the caller's responsibility.

Use SHA-256 over compact, key-sorted UTF-8 JSON without ASCII escaping or a
trailing newline. Reject duplicate keys, floats, integers outside the exact
53-bit range and documents over one MiB. Compute the operation key over all
fields except `operation_key` and `expires_at`. The request digest includes
both. Preserve the original bytes and expiry on recovery. A changed expiry
cannot extend a reservation. The original diff digest covers these raw bytes.

```sh
git diff --no-ext-diff --no-textconv --binary --full-index --no-renames --no-color \
  --src-prefix=a/ --dst-prefix=b/ --diff-algorithm=myers --no-indent-heuristic \
  -U3 "$MERGE_BASE" "$HEAD" --
```

Use a clean, complete Git SHA-1 checkout at the reviewed PR head. The source
reader isolates Git configuration and rejects unsupported local filters,
alternate histories, hidden index changes and dirty or untracked contents.
The task uses the head as its base. Select up to 32 reads and 1–20 writes in
one sorted list of existing regular text files. Paths must be literal,
distinct and free of case or ancestor aliases. At any depth the adapter
blocks hidden components and the names AGENTS.md, CLAUDE.md, GEMINI.md and
CODEOWNERS, ignoring case. Treat all other files as untrusted, including any
additional tool instructions. Every file's Git blob and executable bit
must match. The configured owner's file and aggregate snapshot limits apply.
The task encodes the opaque key and expected behavior as a single JSON
value. Only these values and declared native plan inputs enter the prompt.
The file allowlist and independent checker enforce scope even if the model
misreads the data. Native context, credential handling and process limits follow the
existing [provider policy](configured-providers.md).

For [independent verification](autofix-verification.md), collect the frozen
baseline before any provider reservation. Only a reproduced defect can advance
to candidate verification. The direct proposal alone provides no check proof.

## Submit once

After admitting the finding and reproducing the problem independently, the
trusted caller can request a proposal. This step can invoke the configured
provider. It has no GitHub writer or Manager requirement.

```sh
code-sensei --state-dir "$STATE" autofix propose --request "$REQUEST" \
  --repository "$ABSOLUTE_CHECKOUT" --json
```

Inspect both the command envelope and `data.state`. A zero exit reports an
observation. The `sensei.autofix-result/1` object binds the original request,
native run, plan and configuration. A ready proposal includes the native
proposal digest and the SHA-256 of its patch bytes. Those identities differ
from the original Git diff digest and the caller's authenticated proposal
record. Use `provenance` to distinguish requested and reported model, effort,
reported token counts, controller submissions and observed descendant
cessation. Null counters mean unavailable. Billing, remote settlement,
native retries and independent acceptance remain outside this record.

| Observation | Operator action |
| --- | --- |
| `proposal_ready` | Inspect the retained patch privately. Require separate independent verification. |
| `needs_planning` | A deletion exceeds the localized change policy. Reconsider scope with the owner. No patch is exported. |
| `held` | Preserve all evidence and the original charge. Inspect the same operation. |
| `refused` | Inspect the preflight, expiry or export reason. Do not generate a replacement key. |

A refusal during read concerns only this observation or private copy. A
previously completed submission remains charged. Its run identity and known
usage survive, while both patch identities are withheld. Missing, changed
or unauthenticated history and an uncertain write stay held. Export checks
the held directory chain against State and the checkout and exclusively
creates an absent leaf under the same private directory descriptor.
State and checkout directory identities are held and rechecked before
creation, before writing and after readback. Use a cooperative, private
workspace. A filesystem check cannot isolate a concurrent process with the
same privileges or make Git observation atomic with a file copy.

Every `held` observation denotes uncertainty about the requested operation
or its evidence. Inspect `reason` to distinguish `provider_operation_unobserved`,
`autofix_history_conflict` and `autofix_evidence_unavailable`. Unknown counts
are null. No such result authorizes another submission. A missing database
also cannot prove that an earlier submission never happened.

An independent baseline can dispute a finding before this operation starts.
A dispute has no applicable patch. Unknown schemas, malformed requests and
missing State can return an error envelope instead of an observation.

## Recover without dispatch

After interruption, an uncertain effect or a lost acknowledgement, run only
the original read. Do not run a replacement task, reset a claim, move output
or select a new State. Ordinary read opens SQLite read-only and revalidates
private evidence. Match the original request and repository selection.

```sh
code-sensei --state-dir "$STATE" autofix read --request "$REQUEST" \
  --repository "$ABSOLUTE_CHECKOUT" --json
```

For an authorized private export, add `--patch-output "$ABSOLUTE_NEW_FILE"`.
Use an absent file in an existing private directory outside State and the
checkout. The reader rechecks the original clean checkout and selected plan,
then creates a 0400 file exclusively. Keep partial or
uncertain output for reconciliation. It never prints patch bytes. Missing,
expired, altered, unsettled or unobserved evidence cannot export a proposal.
Avoid public logs, comments or shared caches for any request or native
receipt. Local `status RUN_ID` and revision-bound `cancel RUN_ID --key KEY
--expected-revision REV` use the original configured owner. A cancellation
intent, root exit or closed capture alone cannot prove remote settlement or
workspace reuse. Preserve unresolved state even after disabling the feature.

The [decision record](adr/0028-autofix-operation.md) describes compatibility
and rollback. The [installed tests](../tests/test_autofix.py) exercise
synthetic processes, interruption and private recovery. They do not qualify a
live provider, hosted persistence, deployment or publication.

## Contained executable checks (`sensei.autofix-oracle/2`)

Alongside the existing data-only `sensei.autofix-oracle/1` (`json-fields`)
and historical `autofix-offline-controls/1` procedures (both preserved
unchanged), `sensei.autofix-oracle/2` adds `kind: "contained-checks"` for
trusted, operator-frozen executable checks covering localized single- or
multi-file repairs authorized in `request["files"]`. Unknown or unqualified
kinds (such as `isolated-python`) continue to fail closed with
`autofix_sandbox_unavailable`.

### Contract and containment boundaries

- **Strict check list:** 2–32 entries with unique `id` values. Index `0` is the
  defect check (`before_exit_code != 0`, `expected_exit_code == 0`); indices
  `>= 1` are regression checks (`before_exit_code == 0`,
  `expected_exit_code == 0`). Each entry specifies `timeout_seconds` (`1..30`),
  `max_output_bytes` (`1024..262144`) and optional `before_stdout_substring` /
  `expected_stdout_substring`.
- **Allowlisted argv:** only `["python3", "-I", ...]` (mapped directly to
  `sys.executable` with no `shell=True`). Shell metacharacters, backslashes,
  newlines, NUL bytes, absolute paths, `..` traversal, symlinks and protected
  policy/workflow/CODEOWNERS paths are rejected in both `argv` and
  `request["files"]` with `autofix_invalid_oracle`. No PR-defined check runner
  is accepted.
- **Materialization and cleanup:** each observation materializes the exact
  `original` or `candidate` Git tree files into a fresh `0o700` temporary
  directory outside both `store` and `repository` (no `.git`, no symlinks, no
  hooks, modes restricted to `0o600`/`0o700`), runs each check via
  `run_bounded(..., env=minimal_environment())`, and deletes the temporary
  directory in `finally`.
- **Proof and gates:** private observation proofs record per-check
  `{id, exit_code, timed_out, output_limited, stdout_sha256, stderr_sha256, before_matched, expected_matched}`
  and hash `process.py` in the `autofix-contained-checks/2` environment binding
  (leaving `autofix-data-only/1` untouched for `sensei.autofix-oracle/1`).
  All `#122` gates apply: already-passing baseline → `disputed`; baseline
  regression failure → `inconclusive`/`unrelated_failure`; candidate regression
  or unfixed defect → `failed`; replay executes zero extra checks;
  `publication: null`; `independently_accepted: false`.
- **Remaining live boundary:** the [executable check tests](../tests/test_autofix_executable.py)
  verify `sensei.autofix-oracle/2` multi-file Python repairs and chain
  installed-wheel `#122` → `#123` (hosted controller restart recovery with zero
  extra provider calls) → `#124` (expected-head publisher with counting
  synthetic GraphQL transport, moved-head refusal, lost-ack reconciliation and
  zero duplicate commits). They do **not** run or authorize live hosted GitHub
  Actions, a single-repository fine-grained PAT credential, or the live
  ReviewSensei `#823` canary; those require separate explicit owner
  authorization and secret provisioning outside chat without weakening any gate.
