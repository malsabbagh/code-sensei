# Inspect a pinned knowledge snapshot

Code can inspect an explicitly supplied W1 snapshot offline. The product-owned
reader checks the closed `sensei.knowledge/1` bytes, the expected digest, the
producer and extractor, current policy and scope, and every repository pin
against a separate trusted local grant. It verifies Git blob kinds, content
hashes and line ranges at the pinned base. Git replacements and lazy fetching
are disabled for these reads. The indexed files are treated as data.

## Preview a synthetic snapshot

Create a synthetic Git project containing a gateway, a service, a client and a
related test, as in the [offline test](../tests/test_context_index.py). Supply
the intended producer and extractor, policy and scope digests, expected snapshot
digest, repository pins and allowed literal paths in a trusted local grant.
Keep the repository root mapping separate. Production callers obtain these
values from the product's current authority and expected artifact record.

```python
from code_sensei.core_snapshot import verify_snapshot

report = verify_snapshot(snapshot_bytes, grant=local_grant, roots={"app": checkout_root})
print(report)
```

The preview reports `verified`, `incomplete`, `stale`, `incompatible`, `denied`
or `invalid`. A successful preview includes aggregate fact and omission
counts. Loader errors and refusals expose neither source bytes nor paths.

## Project into Code's source inventory

Select literal paths from the [context request](adr/0036-context-selection.md).
Pin the same snapshot, effective policy, repository and base. Supply mandatory
fact IDs and independently approved rule IDs from local policy.

```python
from code_sensei.core_snapshot import read_context_snapshot
from code_sensei.staged_evidence import source_inventory

selection = read_context_snapshot(
    context_request,
    snapshot_bytes,
    grant=local_grant,
    root=checkout_root,
    selected_paths={"gateway.py", "service.py", "client.py", "test_gateway.py"},
    required_fact_ids=mandatory_fact_ids,
    approved_rule_ids=approved_rule_ids,
)
inventory = source_inventory(list(selection.sources))
```

The private result provides complete pinned UTF-8 files and an independently
checked inventory for `SelectionManifest`. It separates observed facts,
approved rule references and advisory claims. Approval binds a rule's exact
fact ID. Distinct facts retain their own paths, blob identities and spans even
when two symbols share a name. The reader uses the producer's pinned
extractor contract for graph semantics and does not build or import a second
index.

The reader accounts for each required file and existing edit target, and
checks absence for new targets. A mandatory fact outside the selection, a
hint or an unapproved rule returns `context_index_required_fact` with remediation.
An incomplete projection can be previewed, while selected-mode projection
requires complete snapshot coverage. Withdraw a path by updating the grant and
its scope pin. A replacement snapshot needs a separately trusted digest.

Rollback for new tasks is the existing [full-source staged
workflow](staged-workflow.md). An explicitly opted-in request returns a
structured refusal if its snapshot is unavailable or incompatible. The staged
CLI integration and provider admission remain separate.

## Offline verification

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python -B -m unittest discover -s tests -p test_context_index.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python -B -m unittest discover -s tests -p 'test_staged*.py'
```

The synthetic cases verify native source identity after a dirty checkout and
after a rename, rule approval, required recursive reads, restricted edits and
redacted refusals for changed grants, stale facts, binary content and symlinks.
The fixture tests require only the Code Sensei package and local Git.

## Inspect a snapshot from the CLI

Use owner-only files and a private directory for the snapshot, trusted grant,
and checkout-root map. Status can use that artifact on a read-only checkout.

```sh
code-sensei context index status --no-cache --json \
  --snapshot "$snapshot" --grant "$grant" --roots "$roots"
```

The report includes the verified snapshot and scope digests, repository and
path counts, coverage, and age based on the observed file modification time.
Age is informational. Omitting the snapshot and grant reports standalone mode.
`code_sensei.api.context_index_status` also accepts a capability-checked local
client. Each lookup rechecks the current grant, and a cache miss requires a
separately requested build. Use an explicit owner-private, physical cache
parent separate from repositories, workspace runs, native State and exported
evidence. Assign a distinct trust domain for each isolation boundary.

Preview a scoped build with `code-sensei context index build --dry-run` and the
same grant and roots. Add `--no-cache` for an in-memory build or specify
`--cache-parent` and `--trust-domain` together. The Python API
`context_index_maintenance("build", ...)` can delegate an explicit build to a
compatible local adapter. Apply maintenance in the owning Core CLI:

- `sensei-core knowledge index --repo "$repo" --commit "$commit" --tree "$tree" --trust-domain "$tenant" --repository-id "$repo_id" --policy-digest "$policy" --cache-parent "$cache" --allow "$path"` builds the exact scope. Repeat `--allow` for each authorized file.
- `sensei-core knowledge refresh` takes the same scope plus `--base-commit` and `--base-tree` for a different pinned revision.
- `sensei-core knowledge prune --cache-parent "$cache"` previews eligible derived entries. After reviewing the preview, Core accepts `--apply`. Keep all run receipts and immutable exports in their own protected locations.

A damaged cache, unavailable client or mismatched artifact returns a typed
refusal. Roll back new tasks to the standalone full-source mode. For an
explicit new snapshot, Core's `knowledge export` builds in memory when the
cache arguments are omitted.

## Refresh a selection at a new pin

Keep the admitted request and manifest as immutable inputs. Supply a new
request and the verified W1 artifact for the current pin and grant. An optional
local adapter advertises `context.index.impact.v1` and implements
`impact(query: ImpactQuery) -> IndexImpact`. Give it the exact current
authorized paths at both revisions. Map Core's changed and affected paths,
caller and test leads, policy fact identifiers, unresolved paths, and syntax
hit count. An unresolved edge without a path sets `has_unscoped_gap`.

Set `IndexImpact.base_snapshot_digest` and `IndexImpact.target_snapshot_digest`
from the snapshots actually compared. Code checks these against
`query.base_grant["snapshot_digest"]` and
`query.access.grant["snapshot_digest"]`, respectively, in addition to the
Git revision pins. An absent or mismatched report digest yields
`impact_snapshot_mismatch` and requires cold selection.

```python
from code_sensei.api import refresh_context_selection

result = refresh_context_selection(
    current_request,
    previous_request=admitted_request,
    previous_manifest=admitted_manifest,
    previous_grant=admitted_grant,
    raw=snapshot_bytes,
    grant=current_grant,
    root=checkout_root,
    client=local_impact_client,
    cache=private_index_cache,
    select=choose_evidence_rows,
)
print(result.redacted())
```

Pass the trusted grant for the admitted request as `previous_grant` when the
Git commit, tree or snapshot digest changes. This includes a new snapshot at
the same commit and tree. Code checks the grants against their respective
requests before opening the previous tree or calling the impact adapter. An
absent or invalid prior grant requires cold selection under the current
grant. Code can use the current grant for both when all three pins match.

The product independently compares pinned Git objects within the grant. It
uses available impact as guidance to the chooser, then reopens selected blobs
and validates a fresh manifest. The chooser applies the same rules when
`impact=None` invokes a cold selection. A renamed, moved, or deleted file is
handled by its exact before and after path pins. A branch switch compares the
verified commit and tree pairs, so switching a branch name alone needs no new
parse. Reusing the identical request still revalidates the snapshot and native
source against the current grant.

When the policy, read or edit scope, role, budget or selection inputs change,
Code selects cold under the current grant. Unavailable pins, incompatible
adapters, mismatched impact and unresolved links also require cold selection.
Omit the chooser to ask only whether recomputation is required. An incomplete
snapshot leaves the pending selection on hold and calls for a complete fresh
projection. Any new ready manifest applies to the supplied request. The
admitted plan continues to use its original immutable manifest.

The redacted view reports reasons, required-read counts and syntax hits.
These diagnostics sit outside the manifest digest. Removed required-read paths
appear only as a count, and narrowed grants admit only current evidence. The
offline cases compare normalized cold and refreshed plans for moves, deletions,
caller and import changes, ADR changes, tighter budgets and a newly available
peer. Roll back future requests by selecting standalone full-source mode.
