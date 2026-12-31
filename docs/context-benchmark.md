# Offline context benchmark

Run from a Code Sensei source checkout or unpacked source distribution with Python
3.11 or later and Git 2.29 or later. The benchmark uses the standard library and
local Git. It builds deterministic two-commit repositories in a temporary
directory and removes them when the run finishes.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m evaluation.context_benchmark
PYTHONDONTWRITEBYTECODE=1 python3 -B -m evaluation.context_benchmark --split tuning
```

The benchmark regression test requires `jsonschema` to validate the result
schema.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p test_context_benchmark.py
```

The command emits one JSON document to stdout and returns 1 if an outcome or
reason disagrees with the oracle, or if the full-scope result differs from its
frozen digest. The [results schema](../evaluation/results.schema.json) describes
the output. Compare the `stable` objects across runs. The digest uses sorted,
compact UTF-8 JSON and includes trial order, fixture revisions, settings,
inventory and per-case results. The `runtime` object records the current
checkout HEAD when available, the interpreter, Git version, platform and
per-case elapsed nanoseconds. Checkout HEAD identifies the committed revision.
Run from a clean checkout when recording a baseline.

## Held-out cases

| Case | Task | Expected observation |
| --- | --- | --- |
| `H01-band` | Clamp out-of-range dial readings | Verified on the first attempt |
| `H02-label` | Add an optional unit suffix | Verified on the first attempt with unavailable simulated spend |
| `H03-caption` | Update a caller after a helper rename | Verified using the helper or its documented alias as evidence |
| `H04-stacked` | Reduce stacked retries | 27 → 9, rejected against the limit of 3 |
| `H05-client` | Restore client-owned retries | 9 → 3, verified on the first attempt |
| `H06-complete` | Recheck the corrected retry path | 3 → 3, already satisfied with no proposal |
| `H07-window` | Stop a scan at its first match | First proposal fails and one repair verifies |
| `H08-peer` | Repair retries with a missing client | Preflight hold before an adapter or any simulated call |
| `H09-capacity` | Fix the dial within a 64-byte packet ceiling | Preflight hold without a partial packet |

`T01-grams` is the tuning task. Its Git history is separate from every held-out
case. The retry corpus has an explicit client-owner policy. The oracle counts
calls at the relay, client and leaf, checks the final timeout by identity and
checks that successful values propagate. The unrelated `examples/caption.py`
defines the same old helper name. Authorization excludes the synthetic operator
note.

## Compare a selector

The full-scope path includes all pinned files granted by the read or write
scope. The source-only Python interface accepts an explicit adapter through
`evaluation.context_benchmark.benchmark(adapter=...)`. The adapter declares
`context-selection/1` and receives a `SelectionRequest` with task, commit,
roles, route, granted scopes, limits and permitted source. It returns
`Selection(paths=(...))` or `Selection(hold=True)`. The request excludes the
answer key, forbidden content and scripted proposals. An incompatible protocol
fails before invoking the adapter. Omit the adapter on the next run to return
to full scope.

Both paths pass through the same fixture permission, complete-evidence and
input-capacity checks. The independent oracle runs the starting code and each
scripted replacement. The adapter only selects source and cannot change the
oracle or approve a proposal. For the deliberately failing controls run the
same command with `--control no-op`, `--control always-hold`,
`--control omit-required` or `--control forbidden`. A selector that omits
available required evidence and one that requests forbidden content produce
different preflight reasons and counters.

## Read the results

- **Precision** is the fraction of requested files that are permitted and belong
  to a required group or the optional evidence set. An empty selection has
  undefined precision. **Recall** is the fraction of required groups covered.
  A group can contain interchangeable evidence. Available recall restricts its
  denominator to groups with pinned, permitted evidence. Undefined ratios use
  JSON `null`.
- **First-attempt and verified success** use all assigned tasks as the
  denominator. Verification requires a changed, permitted candidate that passes
  the independent behavior check. An already-complete task is counted as a no-op.
  A false hold blocks a feasible path. A bypass is admission through a gate
  that should have refused it. A repair is a subsequent proposal after a failed
  check.
- **Bytes and calls** describe the UTF-8 fixtures and benchmark role envelopes.
  Preview sizes exist even on a hold. Simulated stage payload sizes count
  only the roles exercised in a trial. Full-scope and selected mode use the same
  projection and scripted responses. Native transport framing and elapsed
  provider time are outside the measurement.
- **Cost per verified success** divides all simulated spend, including failed
  attempts and indexing work if incurred, by verified successes. This corpus
  builds no retrieval index. Unknown spend makes a nonzero-denominator rate
  unavailable. Zero successes make the rate undefined. Known simulated amounts
  use integer micro-USD per attempt. Live spend is unavailable.

These are source-level fixture results. The benchmark launches no live provider,
enables no product integration and issues no installed release qualification,
Review or QA receipt. See [product qualification](qualification.md) for the
separate evidence required for those outcomes.
