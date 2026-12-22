# Prepare a two-harness handoff campaign

`tools/qualify_handoff.py` validates a bounded manifest and its local evidence
snapshots. It is preparation only: it cannot start a campaign, reserve a provider
submission, run task checks, open a Store, register trust or change durable state.
The installed `code-sensei` command supports the registered fixture rehearsal below
and a separate, opt-in configured-provider handoff.
Issue #12 still requires a qualified actual campaign and separate E1 evidence.
See the [executor support matrix](executor-support-matrix.md) and the
[redacted two-harness campaign report](handoff-campaign-report.md) for current
driver boundaries and recorded macOS/Docker observations.

The [public example](examples/handoff-campaign/campaign.json) is generated from
the synthetic fixture in [the campaign tests](../tests/test_handoff_campaign.py).
It includes generated arithmetic input, a prewritten handoff note and eight
synthetic mode-evidence files. Installation paths, account references, source/build
hashes and context identities are placeholders, not observations of an installed
client or account. No credentials or real provider output are included. The
prewritten note does not prove that a producer emitted it.

## Read-only example

From the source checkout, using an existing supported Python environment with the
repository's dependencies:

```sh
python -B tools/qualify_handoff.py --help
PYTHONPATH=src python -B tools/qualify_handoff.py \
  --manifest docs/examples/handoff-campaign/campaign.json --dry-run
```

The second command is expected to exit **3** with blocked preparation: the
example supplies neither independent operator trust nor destination approval,
and its receipts are explicitly synthetic. Receipt dates can also become stale;
the validator evaluates current UTC time rather than accepting a manifest clock.
It never contacts the declared endpoints or launches the commands in the task.

Exit codes are **0** for preparation checks passing, **2** for malformed or
unavailable input, and **3** for a well-formed blocked preparation. Even exit 0
does not admit execution. Every completed preparation assessment retains these
boundaries:

```json
{
  "qualification": "preparation_only",
  "execution_admitted": false,
  "production_dispatch_allowed": false,
  "controller_submissions": 0,
  "state_mutated": false,
  "producer_association_verified": false,
  "source_identity_verified": false
}
```

## Manifest and separate operator inputs

The closed wrapper is `handoff_campaign_preparation`, schema version `1.0`.
`source` pins declared commit, wheel, sdist and dependency-lock identities;
`task_spec` is an unchanged [M11 2.10 task](artifact-handoff.md). The two `routes`
pin distinct harness declarations, M9 installations/profiles/bindings, configuration
and context digests, and start/observe/cancel/result receipts. Artifact references
pin local relative paths, hashes, byte sizes, media types and public classification.
`fixture`, `handoff_artifact`, finite `limits` and the closed `cleanup` policy
complete the wrapper. Unknown fields and native/cross-harness resume modes refuse.
The dry-run checks that every declared repository-file input has matching UTF-8
bytes in the generated fixture and that fixture files can coexist at their paths.
The proposed text handoff must be valid UTF-8 without NUL bytes and pass the same
content screen as an M11 text output. Diagnostics identify the affected fixture,
step or artifact by its declared identity.

The manifest cannot grant its own trust or destination permission. An operator
can provide destination IDs independently with repeated `--allow-destination ID`
arguments, and an existing private, operator-controlled M9 policy with
`--trust-policy POLICY.json`. These inputs only affect offline assessment; they
are not execution grants. The synthetic example remains blocked even if its
destination IDs are supplied. The report hashes the operator inputs separately
from the campaign manifest.

Use the existing [M9 qualification rules](qualification.md) for trusted receipts,
approvals, revocations and exact subject/mode evidence. Do not turn synthetic
claims into actual evidence by changing their level, names or hashes. A supplied
policy does not authenticate the source/build declarations or the truth of a
measurement. Missing, stale, mismatched, revoked or tampered proof remains a
blocker; artifact and receipt diagnostics identify the relevant digest.

## Bounds and filesystem support

The manifest is limited to 1 MiB, with at most 128 artifacts, 1 MiB per artifact
and 16 MiB in total. Reads are also bounded by each declared size. Preparation
ceilings are eight submissions, 1,440 seconds, 64 MiB capture and 1 MiB handoff
artifact; task and route budgets must fit them. These declarations allocate no
calls, time, account spending or runtime capacity.

The filesystem-backed CLI uses POSIX descriptor-relative safe file reads. It
requires owned regular single-link files, rejects symlink/path escapes and does
not weaken checks for portability. Evidence paths resolve beneath
`--evidence-root`, or beneath the manifest directory when omitted. Trust-policy
reads additionally require private permissions. Filesystem campaign reads on
Windows are not qualified; the existing Windows portable checks do not establish
support for this new CLI. An unsupported safe read can return exit 2 rather than
falling back to an unsafe reader.

## Rehearse a registered fixture handoff

Use a submitted [2.10 fixture task](artifact-handoff.md) with two registered
Codex and Claude fixture routes and one text import from the producer. Use the
scoped authority ID returned by `code-sensei authorize` for that run and task.
The producer command starts the ordinary durable workflow. Read `status` until
the producer is complete and its attempt has stopped. Then supply the current
revision and the expected SHA-256 of the artifact to the consumer command.

```sh
code-sensei --state-dir STATE handoff-rehearse RUN_ID --phase producer \
  --spec-digest SPEC_SHA256 --authority-id AUTHORITY_ID \
  --key campaign-producer --expected-revision SUBMITTED_REVISION --json
code-sensei --state-dir STATE status RUN_ID --json
code-sensei --state-dir STATE handoff-rehearse RUN_ID --phase consumer \
  --spec-digest SPEC_SHA256 --authority-id AUTHORITY_ID \
  --artifact-sha256 EXPECTED_ARTIFACT_SHA256 \
  --key campaign-consumer --expected-revision STOPPED_REVISION --json
```

The consumer checks the pin against the resolved import before reserving an
attempt. It retains the pin with the attempt and rechecks it before staging
inputs and when validating the committed import. Repeating the same phase with
the same operation key and inputs returns its durable response. The operator
initiates each phase explicitly. Use `handoff-proof` after the consumer stops to
read the final artifact and acceptance evidence.

## Verify a retained handoff

After a two-step 2.10 fixture run has stopped, use its original
`task_spec.digest` to verify the handoff against the controller's local store:

```sh
code-sensei --state-dir STATE handoff-proof RUN_ID --spec-digest SPEC_SHA256 \
  --artifact-sha256 EXPECTED_ARTIFACT_SHA256 --json
```

Omit `--artifact-sha256` to read the retained artifact identity. Supply it to
compare against the expected SHA-256 in reviewed evidence. The command verifies
the completed step receipts, producer output manifest, consumer import and
packet, and ordered chain. Its report includes the artifact's digest and size,
separate independent acceptance status, and the observed qualification level.
Incomplete runs, unsettled effects and mismatched identities are rejected.

The report verifies retained synthetic handoff evidence. A production campaign
still requires actual two-harness execution, runtime/source authentication,
containment and settlement evidence.

## Hand off a generated fixture between configured coding harnesses

`code-sensei handoff-run` calls the existing configured provider owner once per
explicit phase. It reads the same preparation manifest and M9 evidence as the
dry-run. For generated output, set `handoff_artifact` to null. If the manifest
pins expected bytes, the runtime also checks that pin against the native proposal.
Each step selects one literal writable file. The producer returns the note through
its file-replacement proposal. The consumer receives its exact UTF-8 content and
SHA-256 in a fresh task packet. Both stages leave patches for manual inspection.

The table records the implemented admission boundary. Actual-provider qualification
has not been established for any cell. The first row describes what the
controller permits, not a verified end-to-end handoff. A live attempt requires
independently trusted observations on the selected host and an existing
allowance for this exact campaign.

| Host and selection | Configured handoff disposition |
| --- | --- |
| Linux, Claude Code with its configured Anthropic account producing, Codex profile /5 with its native ChatGPT route consuming | Conditional start with current M9 start, observe, cancel and result evidence for **both** subjects. A completed Codex turn may report a session and usage. Its current dialect omits the model, so its terminal receipt holds qualification at `campaign_observed_model_unverified`. |
| Linux, Codex producing | Refused before submission because the producer dialect lacks an observed model. |
| macOS, both directions | The configured foreground owner leaves full descendant cessation unknown. Campaign launch is unsupported. Existing experimental proposal commands keep their configured behavior. |
| Linux, Claude/Ollama, Codex/proxy, Antigravity, Cursor or Muse | Unsupported by this handoff adapter. Two model profiles on one harness also refuse. |
| Windows and other hosts | Unsupported configured handoff host. |
| Native resume, cross-harness session transfer, hard token or cost caps | Unsupported. Native usage, internal retries and remote settlement retain their observed or unknown values. |

An operator selects the two installed harnesses, their existing private trust
policy and current context observations, and the exact previously reviewed
canonical campaign SHA-256. Supply the registered generated repository in the
manifest. Its tracked files and selected input bytes must match the fixture
and it must contain no non-ignored untracked files. Use a clean, dedicated
fixture checkout rather than deleting local development files. Use absolute canonical paths. `--source` identifies the Code Sensei build
checkout at the declared commit. `--dist` contains its wheel and normalized
sdist. Admission compares the pinned lock and artifacts, installed package bytes,
Git source blobs and locked runtime dependency versions. Use the reviewed wheel in
a user-owned virtual environment: its installed package in `site-packages` must
contain exactly the tracked `src/code_sensei` payload (no generated modules).
Editable and system-package layouts are not qualified by this check.

For this adapter the installation IDs for the drivers are `claude-local` and
`codex-local` in `adapter_id`. The driver version is the Code Sensei package
version. The backend ID is `linux-child-subreaper`. The runtime-closure digest
covers the configured adapter's `runtime_closure` object. The host digest covers
the OS, architecture, kernel release, host name, operator UID, Python version
string and interpreter fingerprint as serialized by `handoff_admission.host_identity`.
The effective-context digest binds the configuration digest, the existing native
root binding and SHA-256 of the separately selected private context observation.
The observations must come from the existing qualified host/operator process.
Hashing a file records its identity. The separate M9 receipts and approvals
provide its trust and freshness. Keep those files and the policy outside worker
write authority. At the native release gate, Code Sensei checks validity at the
current time and requires the policy and operator-input digests to match the
phase reservation.

With the reviewed inputs and existing authority in place, run each phase in a
POSIX shell.

```sh
handoff_phase() {
  code-sensei --state-dir "$STATE" handoff-run \
    --manifest "$MANIFEST" --campaign-sha256 "$CAMPAIGN_SHA256" \
    --producer claude-code --consumer codex --source "$SOURCE" --dist "$DIST" \
    --trust-policy "$POLICY" --producer-context "$PRODUCER_CONTEXT" \
    --consumer-context "$CONSUMER_CONTEXT" --evidence-root "$EVIDENCE" \
    --allow-destination "$CLAUDE_DESTINATION" --allow-destination "$CODEX_DESTINATION" \
    --json "$@"
}
handoff_phase --phase producer --key plan
code-sensei --state-dir "$STATE" handoff-status --campaign-id "$CAMPAIGN_ID" --json
handoff_phase --phase consumer --key edit --artifact-sha256 "$PRODUCER_ARTIFACT_SHA256"
```

Take the consumer pin from the producer's checkpoint. The controller reserves
the operation key and native run ID together before launch. On interruption,
repeat the same phase with the original key and inputs. It reads the reserved
native run and can finish storing its terminal checkpoint. An outstanding
intent with no provable outcome stays held. Another key cannot replay the
phase. The campaign shares the original wall deadline and a maximum of two
controller submissions. The receipt records the native session digest, requested
and reported routing/model information, Linux lifetime evidence and native
usage separately. A mismatched pin or changed artifact refuses before the
consumer is claimed. A consumer with an unverified reported model retains its
terminal evidence as a hold, not a successful checkpoint. Replaying the
original key returns that hold without resubmission. Its status receipt has
`state: blocked`; a hold with uncertain effects exits 5.
`handoff-status` can read retained handles after trust expires. For a checkpoint
it also reopens the manifest, artifact, native event and staged proposal before
reporting the recorded result.

## Bind an ordinary bug fix to a shared candidate

Use the existing `prepare-provider-task` and `provider-budget` commands for
one authorized source-bound bug request. Preserve the failing protected regression
before running the worker. An E1 trial requires existing exact-route
qualification for start, observe, local cancel and result, along with authority
for the selected nonsecret source and budget. Keep that independent evidence
with the trial. Supply a stable operation key to record the native handle before
dispatch.

```sh
code-sensei --state-dir "$STATE" run --provider "$PROVIDER" --request "$REQUEST" --key implement-bug --json
```

After an interruption, repeat the original request and key to read the retained
handle. A completed proposal is revalidated against its original bytes even
after the source checkout advances. A reservation with an unknown outcome stays
held. A conflicting request refuses. Inspect the staged patch, apply
it manually in a disposable worktree, run the same regression, and freeze the
resulting clean commit. Have QASensei produce its shared `sensei.candidate/1.0`
manifest. For the shared configured owner (Codex, Claude Code or Antigravity),
Code Sensei can bind the candidate to its retained proposal.

```sh
code-sensei --state-dir "$STATE" candidate-receipt --repository "$CANDIDATE_WORKTREE" \
  --candidate "$SHARED_CANDIDATE" --run-id "$NATIVE_RUN_ID" --json
```

The command checks the native repository identity, Git base, HEAD, tree, binary diff and physical tracked
bytes, then verifies the complete changed file set, modes and postimages against
the revalidated native proposal. The fixture and environment hashes are carried
from the shared manifest. The Code Sensei store retains the exact receipt and
native event under their returned blob references. Manager can retain those
originals and the shared candidate. Keep private receipt bytes local.

For a separately retained 2.8 local ReviewSensei observation, supply
`--local-review-digest SHA` together with its `--run-id`. Code Sensei checks the exact subject, opens the
stored reviewer profile, schemas and original captures and reproduces the
assessment. Local observations, installation qualification and later GitHub App
approval have separate fields. A local receipt cannot issue a GitHub review or
approve the candidate. This command makes no publication or reviewer call.

Omitting `--run-id` lets Manager record a locally authored reference candidate
truthfully. Code Sensei verifies the frozen Git bytes, returns
`implementation_run_not_observed` and exits 3. An incompatible native format
refuses. Muse retains its own proposal history. The repo-owned
`tests/provider_inventory_probe.py` is the ordinary provider-listing regression.
Running it with `--installed` checks the console script in the current Python
environment. It emits the native QA observation protocol on both RED and GREEN.
