# Compare installed context selection offline

Use this source-distribution tool to assess a Code Sensei wheel against the
[frozen full-scope benchmark](context-benchmark.md). The standalone lane installs
Code without Core. The opt-in lane installs the same Code wheel and a separate
pinned Core wheel. Each lane runs in a fresh temporary environment outside the
checkout and uses only explicit local wheel inputs.

## Run the comparison

The **Installed Core qualification (Linux)** job builds each Code pull request
head with the public Core commit pinned in
`.github/workflows/installed-core-linux.yml`. It checks both revisions,
stages hash-locked build dependencies and runs Core's paired-wheel script
without network access on Ubuntu 24.04 and Python 3.14.10. The job rebuilds
the Code lock from exact numeric package pins and SHA-256 hashes before
downloading wheels. Only the existing Windows platform marker is supported.
This validation also applies to changes in the lock. Network isolation starts
before the installed version probe and both Python trial processes. The job summary
records both revisions and wheel hashes. Update the Core pin when changing
the reference integration. The reciprocal Core job can retain its own fixed
Code reference while the two pull requests advance independently.

The Linux result covers this nine-case offline comparison. The product
matrix still needs separate route and platform evidence.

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
runner invokes `code-sensei --version` through the trial environment's installed
launcher and checks it against the wheel's version. The trial ignores ambient
Python paths.
Use trusted product and dependency wheels and a trusted Git executable.
The trial exercises local fixture planning with zero model calls. A best-effort
Python audit hook rejects socket activity and unexpected subprocesses after
the child starts. Python site initialization runs before the hook is installed,
and the hook does not provide operating-system isolation for installed code.
Input repositories, native preparation stores, derived caches and wheel
environments are disposable.

## What the report measures

The frozen nine-case held-out corpus remains the denominator. Independent
behavior checks use the same task, source commit, write scope, scripted
responses and budgets in both modes. Selected mode calls the installed Core
ranker and Code's native selector and planner preflight. Code finalizes the
exact measured local planner packet. The fixture driver independently scores
the selected inventory and its scripted candidates. Native ranker refusals
remain holds, with no simulated send or full-scope fallback. The native
planner must report missing evidence for H08 and capacity for H09. A hold
with the wrong reason is a regression even if the scripted outcome matches.
Every ready full-mode native packet must include all authorized pinned files.

The report includes frozen baseline integrity, per-case input fingerprints,
wire and source bytes, cache work and elapsed time, first-attempt and verified
outcomes, correct and false holds, omissions, and simulated repair and usage
counts. The comparison checks simulated call counts and spend independently.
Simulated spend includes failed attempts. An unavailable charge makes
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


## Native packet budget repair

The original installed comparison recorded H04–H06 full-mode capacity
holds at 4,401, 4,400 and 4,370 bytes against 4,096. The legacy encoder
repeats the identical projected SHA-256 for unchanged files.
The new encoder preserves all complete source pieces and derives that
redundant hash from the pinned source hash. Every changed projection
retains its explicit hash.

A source-based replay using the frozen fixtures and a local Core checkout
measured the following complete native planner packets. Full mode retained
all seven files in these cases, and selected mode retained five. The route
framing and byte limits stayed the same.

| Case | Original full bytes | Compact full bytes | Compact selected bytes |
| --- | ---: | ---: | ---: |
| H04 stacked retry | 4,401 | 3,841 | 3,241 |
| H05 client ownership | 4,400 | 3,840 | 3,240 |
| H06 already aligned | 4,370 | 3,810 | 3,210 |

H08 still held on missing required evidence and H09 still held at 64 bytes
in both modes. Native packet fit grants no edit authority. Repeat the
installed comparison from the corrected artifacts before considering any
change to the opt-in default.
