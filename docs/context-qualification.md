# Compare installed context selection offline

Use this source-distribution tool to assess a Code Sensei wheel against the
[frozen full-scope benchmark](context-benchmark.md). The standalone lane installs
Code without Core. The opt-in lane installs the same Code wheel and a separate
pinned Core wheel. Each lane runs in a fresh temporary environment outside the
checkout and uses only explicit local wheel inputs.

## Run the comparison

Use Python 3.11–3.14, Git and uv. Stage compatible local wheels for Code's
dependencies, including PyYAML and jsonschema, in a dependency wheelhouse.
Keep the product wheel digests and the associated source revisions from the
build record.

```sh
PYTHONDONTWRITEBYTECODE=1 python -B -m evaluation.context_qualification \
  --code-wheel "$CODE_WHEEL" --code-sha256 "$CODE_SHA256" \
  --core-wheel "$CORE_WHEEL" --core-sha256 "$CORE_SHA256" \
  --wheelhouse "$DEPENDENCY_WHEELHOUSE"
```

Pass `--code-revision` and `--core-revision` with the 40-character revisions
from the wheel producer if available. Code compares the supplied wheel hashes
to the exact installed inputs. A source revision is caller-supplied build
provenance. Omit both Core flags to measure standalone behavior only. The
runner validates the installed CLI version, ignores ambient Python paths and
prohibits inference, network and foreign child processes in the trial child.
Input repositories, native preparation stores, derived caches and wheel
environments are disposable.

## What the report measures

The frozen nine-case held-out corpus remains the denominator. Independent
behavior checks use the same task, source commit, write scope, scripted
responses and budgets in both modes. Selected mode calls the installed Core
ranker and Code's native selector and planner preflight. Code finalizes the
exact measured local planner packet. The fixture driver independently scores
the selected inventory and its scripted candidates. Native ranker refusals
remain holds, with no simulated send or full-scope fallback.

The report includes frozen baseline integrity, per-case input fingerprints,
wire and source bytes, cache work and elapsed time, first-attempt and verified
outcomes, correct and false holds, omissions, and simulated repair and usage
counts. Simulated spend includes failed attempts. An unavailable charge makes
the aggregate cost unavailable. Live cost remains unmeasured. Planner wire
bytes are final offline render sizes. Simulated stage bytes come from the frozen
fixture envelope. Compare each measure within its own pair.

The runner reports pinned snapshot readback, changed source pins, narrowed
scope, privacy screening, cold/warm and no-cache parity, derived-cache pruning
and standalone rollback. Recovery that depends on native receipts and actual
configured-stage dispatch remains a separate qualification step. A ranking
compatibility failure appears with its fixed refusal code and known graph
diagnostics. Keep the corresponding opt-in path held.

| Evidence | Operator use |
| --- | --- |
| Frozen full-scope corpus and installed no-Core lane | Check legacy denominators and the baseline digest. |
| Installed Core ranking and native planner projection | Check permitted evidence, whole-file coverage, framing and cold/warm parity. |
| Snapshot controls and independent tuning case | Check the narrow installed integration even when held-out trials expose compatibility gaps. |
| API providers and configured native clients | Require the owning product's route, workspace isolation, replay and settlement evidence. |
| W3 migration and Linux qualification | Supply the required platform runs and the final product qualification proof separately. |

A report exits 0 for a clean assessment of the exercised subset, 1 for an
observed regression, and 2 when the trial could not complete. The report's
migration decision remains `hold` until independent product gates are
qualified. Compare changes with both native admission and the frozen oracles.
A byte reduction accompanied by a false hold is a regression.

## Rollback and recovery

Return new tasks to full-mode native selection. Keep admitted work's original
selection manifests, immutable evidence, receipts and pending usage reservations
under [checkpoint recovery](checkpoint-workspace.md). Prune derived caches
only through the authorized maintenance boundary. Re-run the standalone lane
on the same wheel and verify baseline parity after rollback. The comparison
produces W3 partial observations. Final W3 installed proof requires the
product's actual route, recovery and platform observations.
