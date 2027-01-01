# Context role profiles

New work defaults to full-source mode. A local host can explicitly select
ranking and supply a ranker implementing `sensei.core.rank/1`. Code maps
bug, feature, refactor, regression, architecture and performance tasks to K4.
The planner, coder and self-reviewer use the planning, implementation and
review roles. An explicit advisory role can use test design.

Call `select_snapshot_context(request, snapshot, signals=signals,
graph_identity=graph_identity, ranker=ranker)` with the verified snapshot
reader result, authorized task signals and pinned graph identity. The adapter's
`rank` method receives a `RankInput` with K4 candidate IDs, Git blob IDs,
source digests, accepted criteria, qualified symbols and native diagnostic
anchors. A local K4 shim can project its candidate, task signal, rank budget
and policy records, use only the supplied graph identity and allowed IDs, and
return K4's `Ranking.to_dict()`. The ranker receives no original file bodies
through this interface. Optional text hints stay inside the candidate set.

Explicit reads, existing write targets and approved governing evidence reserve
required slots independently of scoring. A create target remains a separate
absence marker. Candidate IDs and source digests are derived from native bytes.
Code checks the echoed graph, ordered ranks, scores, reason codes, exclusions
and provenance against those pins. A relevance claim can never authorize a
path or approve a governing rule. Code reads approved rules from the verified
snapshot channel. A caller still enforces native coverage, wire capacity and
ordinary stage admission before using the plan.

```sh
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p test_context_selection.py
```

The synthetic caption fixture verifies that the caller and contract remain
required, the linked test outranks the helper, and the same-name example is
excluded. The redacted plan exposes counts and bounded gap codes. Missing native
authority holds before ranking. A missing or incompatible explicitly selected
adapter produces a typed refusal. To roll back for new tasks, submit a full-mode
request without index or candidate narrowing. The fixture only qualifies the
local contract. It performs zero inference calls and supplies no installed
Core or provider evidence.

## Optional reviewed aliases

A host can pass one precomputed Core architecture overlay to
`prioritize_optional`. Supply an explicit `OverlayReader` that reads the
reviewed K7 record and an `OverlayBinding` from the verified local preview
and reviewed record. Keep the Core key, snapshot digest, annotation digest,
overlay digest, source policy and scope digests, and generating route pin
together. Supply the currently approved generating route digest separately.
Code verifies the canonical record and compares the cited identities, whole
source hashes and inclusive spans with its current native snapshot.

```python
from code_sensei.context_enrichment import prioritize_optional, verify_reviewed_overlay

choice = prioritize_optional(
    request, normal_selection, native_snapshot, task=task_text,
    binding=reviewed_binding, allowed_route_digest=approved_route_digest,
    reader=local_reader,
)
request, selection = choice.request, choice.plan


def verify_original_overlay(expected_digest):
    return verify_reviewed_overlay(
        request, native_snapshot, binding=reviewed_binding,
        allowed_route_digest=approved_route_digest, reader=local_reader,
        frozen_digest=expected_digest,
    ) is not None
```

When a reviewed alias changes the order, the returned request pins the
overlay under `advisory.overlay`. Pass its digest as
`ContextAuthority.overlay_digest` and supply the local verifier as
`ContextCheckpoint.verify_overlay`. The native runner requires the
same overlay for an interrupted attempt. A terminal historical replay
uses the stored receipts. Neither case requests enrichment.

Alias matching can promote only an item already present in the optional
ranking. Required evidence, source grants, edit boundaries and acceptance
remain governed by the native task. Generated summaries and relationship
claims stay out of the packet and cannot supply approved rules. Only a
digest and a fixed reason enter the selection result. Existing per-call
privacy checks continue to apply to the final outbound stage payload.

A missing optional reader gives a fresh task an `unavailable` result and
the original plan. An incompatible reader or a conflicting policy holds.
The synthetic conformance case moves the cited display service ahead of
another optional file while retaining the original required evidence.
These offline checks do not qualify a live route or an installed Core
release. For new tasks, omit the optional binding to roll back the
experiment. Retain the original reviewed record while an admitted attempt
still needs it.
