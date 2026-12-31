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
