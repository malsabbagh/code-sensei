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
