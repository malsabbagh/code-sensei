# ADR 0036. Pinned context requests and selection coverage

Status proposed. Implements [Code #179](https://github.com/malsabbagh/code-sensei/issues/179).

## Decision

Use product-owned [ContextRequest](../../src/code_sensei/resources/schemas/context-v1/context-request.schema.json)
and [SelectionManifest](../../src/code_sensei/resources/schemas/context-v1/selection-manifest.schema.json)
records. `code_sensei.context_contracts` seals private records with `ContextRequest.seal`
and `SelectionManifest.seal`. Their constructors verify existing records. Both
return independent JSON copies via `to_document()`. See the synthetic
[request](../../tests/fixtures/context-v1/request.json) and
[manifest](../../tests/fixtures/context-v1/manifest.json).

Full mode is the default for new requests. It accounts for every pinned source
under the declared read and write scopes. Selected mode requires an explicit
set of candidate files approved by the host. A path ending in `/` denotes a
directory scope. Other paths denote a single file. Required reads force
complete coverage even when they expand a directory. Selected mode requires
concrete targets for every write scope. Modify and delete targets require
complete pinned baselines. Create targets declare absence at the pinned tree,
including file and directory conflicts. Include hints stay inside the candidate
set. The host provides a separate, complete native inventory of the relevant
tree entries. A candidate can point to an unread file, but complete evidence
requires a verified byte count and SHA-256 from the pinned Git blob.

Each edit path can appear only once, including across different operations.
Consumers must run native request validation with `ContextRequest(document)`
or `ContextRequest.seal(fields)` before using edit targets. This validation
enforces uniqueness by path in addition to the published JSON Schema checks.

Each manifest path must likewise appear once across all evidence dispositions.
JSON Schema `uniqueItems` compares complete objects. Before indexing either
array, validate its shape and compare its length with the number of distinct
`path` strings. Reject any difference, even if the rows carry different
operations, evidence IDs or dispositions. The installed package exposes this
check without a checkout or inventory.

```python
from code_sensei.context_contracts import validate_context_path_uniqueness

validate_context_path_uniqueness(request_document)
validate_context_path_uniqueness(manifest_document)
```

Both calls raise `CodeSenseiError` on invalid shape or duplicate paths.
Use the full readers for identity, base-tree and coverage checks.

The optional index reference pins the W1 interface, producer, extractor and
snapshot digest. The request also pins repository, commit, tree, task,
acceptance criteria, stage, attempt, effective policy and scope digests,
controller limits, algorithm versions and non-source stage input references.
An authorized host supplies those pins from current native policy. An index,
advisory inference or user-supplied record carries no access grant. The host
independently enforces exact wire capacity, ordinary admission, one-use effects
and manual patch application. Independent Review and QA retain their native
authority. This ADR adds no dispatch or workspace persistence.

## Identity and reporting

Normalize all path sets as ascending strings, edit targets by path and input
references by port. Duplicates are invalid. Sort evidence rows by their stable
ID and remediation codes lexically. Canonical encoding uses compact sorted-key
UTF-8 JSON, with no trailing newline, floats or duplicate JSON members. The
request and manifest digests omit only their own top-level `digest` member.
Each evidence ID hashes the complete canonical row omitting `id`. The manifest
pins its request through `request_digest`. Stage sources refer to selected row
IDs and complete file byte hashes. The host keeps wire digests, elapsed time
and cache observations in separate runtime records.

Evidence rows distinguish selected, excluded and missing paths, with
closed reason and coverage codes. Selected rows contain complete byte counts and
hashes. Excluded and missing rows expose no content hash. A row records the
origin of its selection rationale as observed, intended, advisory or runtime
verified. A non-observed rationale references its own provenance digest. These
labels carry no additional trust. The product corroborates actual source
identity independently regardless of the rationale.

`ready` requires an empty remediation list and permits the caller to begin
its ordinary admission checks.
`needs_evidence` requests missing mandatory or candidate evidence.
`blocked` calls for revising source or item limits. `partial` requires explicit
opt-in, a verified subset and full mandatory coverage. It remains a local
plan pending remediation. The redacted view exposes the outcome, stable
remediation codes and aggregate counts. Raw source, paths, identities and
provenance references belong to the private local view. To roll back new work,
omit the index and use the default full-source mode.

## Verification

The public examples use synthetic hashes. They demonstrate deterministic local
contracts and packaged schema validation. A compatible installed index
producer requires separate interoperability verification.
