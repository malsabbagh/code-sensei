# Check a proposed autofix without changing the checkout

Use this optional procedure with the [direct local adapter](autofix.md).
The host owns the independent check, expected behavior, reviewed scope and
authorization. The worker receives the behavior and selected files. It cannot
choose a check or provide its outcome. These commands run no candidate code.
They support one narrow data repair and a pinned historical control pair.

## Freeze the check before generation

Use an existing private State and a clean, complete Git checkout at the exact
reviewed head. Store the operator-selected UTF-8 oracle in a regular file
outside both. Set the request's `oracle_sha256` to the SHA-256 of **all file
bytes**, including any trailing newline. Recalculate the request's operation
key. Retain the same request and file for both phases and subsequent reads.

This example tests an existing `rules.json` with a numeric `limit` of 1
and a boolean `strict` of true. Only the numeric token can change.

```json
{
  "schema": "sensei.autofix-oracle/1",
  "kind": "json-fields",
  "checks": [
    {"path": "rules.json", "field": "limit", "before": 1, "expected": 2},
    {"path": "rules.json", "field": "strict", "before": true, "expected": true}
  ]
}
```

The first row names the single writable JSON file and an existing top-level
scalar whose exact value must change. Mark other selected files read-only.
Supply one to 31 additional distinct field
checks with unchanged values in selected files. JSON types matter. Integers,
booleans, strings and null are supported. The expected replacement uses
canonical JSON spelling. Preserve every other byte, including whitespace,
other fields and other selected files. A changed policy or workflow cannot
qualify. Unsupported or executable check types return a refusal.

## Observe once and recover by reading

Use absolute paths. Check the command envelope, its `data.status` and
`data.evidence` before advancing. A zero exit says the command returned an
observation. It can still describe a dispute or a failed check.

```sh
code-sensei --state-dir "$STATE" autofix baseline --json \
  --request "$REQUEST" --repository "$CHECKOUT" --oracle "$ORACLE"
```

Proceed only for `reproduced` with `matched` evidence and independently
current authorization. An already passing baseline is `disputed`. Missing,
invalid or unrelated behavior is `inconclusive`. Stop in both cases.
Keep the finding open and retain the evidence for a human decision.

Only the separately authorized [proposal step](autofix.md#submit-once) can
invoke the configured provider. It must follow baseline collection. A
pre-existing proposal can still be inspected through the direct adapter,
but cannot acquire a retroactive baseline. After a ready proposal, run the
independent verifier with the original selections.

```sh
code-sensei --state-dir "$STATE" autofix verify --json \
  --request "$REQUEST" --repository "$CHECKOUT" --oracle "$ORACLE"
```

Append `--read-only` to either command to reopen the stored proof without a
new check. It revalidates the source, environment, operator check and stored
identities. A changed observation intent stops recovery even if its result
is missing. The candidate claim and result each require the same reproduced
baseline receipt. Candidate reads additionally reconstruct the tested tree and
diff from the original native evidence, including with `--read-only`. A
missing proposal or changed tree stops the read. Reconstruction does not
repeat the behavioral observation or dispatch a worker. Expired records
are historical only.
On missing, stale, changed or interrupted evidence, stop. Preserve the
original State and the outstanding intent. A missing acknowledgement never
authorizes another model call or a new observation.

## Private scratch data

Each tree reconstruction uses an owner-only temporary directory under
`/tmp` with the prefix `code-autofix-`. It can contain selected private file
contents. The temporary directory is removed on ordinary exit. If a process
is killed, the operator should check ownership and confirm that the job
has stopped before removing its specific leftover directory. The OS can
also reclaim temporary files. Keep the durable private State and proof
blobs for recovery independently of this scratch directory.

## Interpret the evidence

The `sensei.autofix-verification/1` receipt binds the operation and request,
original head, oracle and environment digests, tested tree and observations.
The baseline tree is the original and the candidate fields are null. The
candidate receipt includes the original baseline observation, native run ID,
raw proposal patch digest, canonical Git diff digest and a sorted list of
every writable path, mode and tested Git blob identity. The diff uses the
[request's Git options](autofix.md#before-the-first-submission) with the
original and candidate trees. The top-level `digest` covers compact sorted
UTF-8 JSON excluding that field. Each observation binds its private proof
and reports expected behavior, actual verdict and a bounded reason.

To compare `environment_sha256`, hash the compact sorted UTF-8 JSON of
the private observation's `subject.environment`. It contains `format`
(`autofix-data-only/1`), the three-part Python version array `python`,
`implementation` (Python implementation name), `git` (trimmed version
output), `files` (SHA-256 of the installed bytes of `autofix_verify.py`,
`autofix_oracle.py`, `autofix_tree.py` and `validation.py` keyed by filename)
and `historical` (the pinned report's environment, otherwise null).
The private subject also binds the checkout separately as
`checkout_sha256`, the digest of a one-key object mapping `path` to
the absolute repository path. Keep this path and original evidence private.
Replaying from a different checkout or installation can be refused.

A valid `failed` candidate can have `matched` evidence. An `inconclusive`
check has `incomplete` evidence. Only `verified` with `matched` evidence
demonstrates a passing candidate for this procedure. It grants no review,
application, publication, signing or disposition authority. A later publisher
must separately authenticate the original State, request and still-current
head. A commit must have exactly that parent and tested tree regardless of
commit metadata. Fresh independent review and CI remain separate.

## Reproduce the installed preview offline

The [fixture builder](../tests/fixtures/autofix/host_fixture.py),
[inert provider](../tests/fixtures/autofix/host_provider.py) and
[request](../tests/fixtures/autofix/request.json) belong to the test harness.
Use this revision's `tests/fixtures/autofix` directory as the
`--code-fixtures` input for ReviewSensei's installed preview check. It
verifies all three files by digest and runs them in a disposable directory.
No hosted controller or provider account is needed. The baseline must
reproduce the defect before generation. An already-correct control must
produce a dispute without a submission. Neither exercise qualifies a live
account.

## Replay historical controls offline

The [pinned controls](../tests/fixtures/autofix-offline-controls.json) are
the complete independent observation from ReviewSensei's
`tests/qualification/qualify_autofix_pilot.py`. From the matching ReviewSensei
checkout, use its qualified Python 3.12 environment to compare the saved file.

```sh
python -IB tests/qualification/qualify_autofix_pilot.py --verify "$SAVED_REPORT"
```

The verifier replays the saved observation without running the historical
procedure again. It recognizes the exact report as an offline oracle on the
original PR 811 tree only. It requires the matching repository, review, full
finding identity and single authorized write path. The original derived-line defect
fails its check, so its baseline status is `reproduced`. The disabled route
is already rejected as required. That check passes, so its baseline status
is `disputed`. Both receipts have a null candidate. The reference correction
exceeded scope. No proposed tree can pass using this report. It supplies no
live PR authorization or current provider evidence.

See [ADR0029](adr/0029-autofix-verification.md) for the isolation, retention
and rollback boundaries.
