# Plan and check context offline

Use `context plan` to preview a stage before ordinary admission. The context
actions use the supplied Git commit, task, and optional local snapshot. They
need no provider credentials or workspace service. `context explain` reads
only the saved manifest. `context validate` checks the exact saved selection
against the current task, grant and checkout. It performs no ranking or
cache lookup.

A task JSON document supplies `repository`, `goal`, `acceptance` and
`read_scopes`. Use literal repository-relative paths and a trailing slash for a
directory. `required_reads` defaults to the original read scopes. An
`edit_targets` entry identifies a concrete `path` and an `operation` of
`modify`, `delete` or `create`. Existing edits require a pinned source
baseline, and create targets require absence. Operator-approved instructions
belong in `approved_instructions`. Narrative and index hints grant no access.

The default is the full permitted source inventory with an offline route.
The optional `budget` object accepts `max_source_bytes`, `max_input_bytes`
and `max_evidence_items`. The optional `route` can specify a supported staged
API provider and model for an offline request-size projection. Output shows
the route name and model digest. Provider admission, credentials and charges
are outside this preview.

Use `--output` to save a plan, including a structured hold, to a fresh private
file outside the repository. The parent must be an existing owner-private
directory. Keep that manifest private. It records exact source paths, source
digests and permissions. It contains no source bodies or task prose. Text
and `--json` stdout use a redacted report with stable digests, effective
scope counts, reasons, omissions and stage budgets. A saved digest detects
changes to the document. Revalidation checks the current native inputs
before treating those claims as current.

## Run the synthetic example

Set `source` to the path of this checkout or unpacked source distribution.
Run with the installed `code-sensei` and its Python interpreter on `PATH`.

```sh
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
PYTHONDONTWRITEBYTECODE=1 python3 -B "$source/tests/context_cli_fixture.py" "$scratch"
cd "$scratch"
base=$(cat base)

code-sensei context plan --task full.json --repo repo --base "$base" \
  --stage ImplementationPlanner --output full.plan.json --json
code-sensei context explain --manifest full.plan.json --json
code-sensei context validate --manifest full.plan.json --task full.json \
  --repo repo --base "$base" --json
```

The three commands agree on the plan and selection digests and report five
authorized files. The example narrative mentions a path outside that scope.
Only the separate approved instructions contribute to the instructions count.

The snapshot example opts in and uses a request-bound, local K4 response from
the synthetic fixture. A producer or trusted local adapter can provide that
data separately. Its JSON contains `request_digest` and the corresponding
`ranking` record. Retain the grant as a separate trusted document.

```sh
code-sensei context plan --task selected.json --repo repo --base "$base" \
  --stage ImplementationPlanner --snapshot snapshot.json --grant grant.json \
  --ranking ranking.json --no-cache --output selected.plan.json --json
code-sensei context explain --manifest selected.plan.json --json
code-sensei context validate --manifest selected.plan.json --task selected.json \
  --repo repo --base "$base" --snapshot snapshot.json --grant grant.json --no-cache --json
```

The selected plan keeps the caller, helper, related test and approved contract.
The unrelated same-name example is excluded. The advisory fact stays
advisory. Run a new task in full mode to roll back. An explicitly selected
snapshot or ranker that cannot be verified produces a typed refusal.

```sh
code-sensei context plan --task hold.json --repo repo --base "$base" \
  --stage ImplementationPlanner --output hold.plan.json --json
code-sensei context explain --manifest hold.plan.json --json
code-sensei context validate --manifest full.plan.json --task changed-policy.json \
  --repo repo --base "$base" --json
```

The missing policy produces exit 3. Its saved explanation is readable offline.
The changed task policy produces exit 4. These are deliberate example failures.

## CLI status and preview limits

| Exit | Error | Meaning |
| --- | --- | --- |
| 0 | | Ready or provisional preview, readable explanation, or valid saved plan |
| 2 | `invalid_cli`, `context_task_invalid`, `context_base_invalid`, `context_manifest_invalid`, `context_ranking_invalid` | Invalid syntax, task, commit, manifest or saved ranking |
| 3 | `context_insufficient`, `context_over_budget`, `context_index_unavailable` | Missing evidence, insufficient local capacity, or unavailable opt-in snapshot |
| 4 | `context_manifest_stale` | Current task, grant, base, selected checkout bytes or exact preview wire differs |

The planner uses the native version 2 stage projection. Coder and SelfReviewer
report provisional source previews while their plan, diagnostics or candidate
diff are still pending. Each selected working file must be readable and match
the supplied pinned commit. Opt-in planning uses the snapshot reader's
native candidate and source limits before packing. A selected candidate set
that cannot be read within that bound holds early. Use the subsequent native
stage admission path for a final send decision.

Python callers can use `ContextTask`, `ContextPlanManifest`, `context_plan`,
`context_explain` and `context_validate` from `code_sensei.api`. Supply
`artifact`, `grant` and an explicit local ranker for selected mode. An
explicit index client and its private cache may supply the artifact to the
planner. `no_cache=True` bypasses that client. Validate always uses the
supplied snapshot. Index maintenance remains under
[`context index`](context-snapshots.md).

```sh
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p test_context_cli.py
```

The synthetic example verifies local CLI and API behavior with zero model
calls. Installed Core interoperability and live provider qualification
require separate evidence.
