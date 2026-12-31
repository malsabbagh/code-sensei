# Configured experimental providers

Status: proposed.

Code Sensei implements a configured experimental route for `codex`, `antigravity`,
and `claude-code`. Claude Code has explicit `anthropic` and `ollama` backends.
Local operator configuration enables this route; there is no additional permanent
activation gate. The route produces proposals for human review and manual
application. Existing production admission and refusal rules remain unchanged.
These interfaces and native flags are experimental; this document does not claim
release qualification or native Anthropic live qualification.

The shared owner checks configuration and source identity, reserves a submission,
owns the local process, streams private capture, decodes observations, and validates
the proposed artifact. Adapters only project fixed invocations and decode their
native protocols. Codex continues through the existing `CodexCLI.run` handoff.
The implementation currently supports macOS and Linux for the shared route.

Codex runs in a fresh controller-owned Git workspace containing only the task's
declared read snapshots and existing writable-file snapshots. Newly declared
files remain absent. The snapshot has its own HEAD/tree, recorded separately
from the original source base; the source repository and its Git configuration
are unchanged. No `--skip-git-repo-check`, global trust setting, remotes, source
hooks or inherited Git configuration are added. The existing system Git is
fingerprinted, runs fixed local plumbing commands with filters/hooks disabled,
and has a 120-second aggregate setup budget with at most 15 seconds per command.
This bounds those subprocesses rather than imposing an OS disk or memory quota.

Preparation and verification precede the provider submission claim. A partial
or expired setup fails without a provider dispatch and is retained for inspection.
The selected-file, Git metadata and control-receipt identities are checked again
at the native gate. Files are private/read-only; these observations do not prove
isolation from another process running as the operator. Whether a particular
native Codex build accepts the resulting repository remains a live qualification
observation, not a bypass of native trust checks.

## Supported choices

| Provider | Adapter format | Backend | Context choices | Proposal formats |
| --- | --- | --- | --- | --- |
| `codex` | `codex-local/1` | Native client | `include`, partial `native-only` | `file-replacements/1`, `unified-diff/1` |
| `antigravity` | `antigravity-native/1` | Native client | `include` | `file-replacements/1`, `unified-diff/1` |
| `claude-code` | `claude-local/1` | `anthropic` or `ollama` | `include`, partial `native-only` | `file-replacements/1` |
| `claude-code` | `claude-local/2` | Pinned Ollama Cloud formatter described below | partial `native-only` | `file-replacements/1` |

Use `include` as the normal policy: preserve the client's existing account and
preconfigured native context. Codex and Antigravity configurations require the
context field explicitly; Claude configuration defaults it to `include`.
Full `exclude` is unsupported and fails explicitly. `native-only`, where available,
requests partial reduction using native options; managed policy and other native
context may remain. It is not a context-isolation guarantee. Antigravity currently
refuses `native-only` as well.

Codex requests read-only sandboxing and noninteractive approval behavior;
Antigravity requests its native sandbox; Claude requests an empty tool inventory,
noninteractive permissions, and empty MCP configuration. Those flags and reported
tool inventories do not establish OS containment or qualify the installed client.
Requested model and effort remain distinct from reported model, effective effort,
and authenticated inference origin. Native internal retries, remote cancellation,
remote usage settlement, and complete descendant cessation can remain unknown.
Hard token and cost caps are unsupported.

## Configuration documents

The closed outer object is `configured-provider-profile/1`, with exactly `format`,
`provider`, `adapter_configuration`, and `limits`. Executable descriptors contain
exactly `path`, `version`, and lowercase 64-character `sha256`. Configure uses
existing installations and checks file fingerprints; it does not install a client,
download a model, log in, or accept credentials or arbitrary command arguments.
Use the native account's existing authentication setup. The shared Anthropic
owner currently accepts only `auth_mode: existing-account`; `api-key` fails before
claiming a submission because selected key-source handling is not implemented.
No ambient Anthropic key is forwarded to the Ollama route.

For Codex with an existing custom `CODEX_HOME`, select
`format: configured-provider-profile/3` and add the required outer field
`native_roots: {"CODEX_HOME": "/absolute/existing/native-root"}`. Profile `/3`
is Codex-only; the map accepts only `CODEX_HOME`. Its value must be a bounded,
normalized absolute path to an existing operator-owned directory, without
user-controlled symlink components (standard OS-controlled macOS aliases remain
supported). No native configuration or authentication file is opened to validate
the root. The selected path becomes part of the configuration digest and is the
only native-root environment variable forwarded; an ambient `CODEX_HOME` never
overrides this explicit selection. API keys, tokens, proxies, and arbitrary
environment overrides are not forwarded.

Use `native_roots: {}` in profile `/3` for the normal HOME-based native discovery
when `CODEX_HOME` is absent. Profiles `/1` and `/2` retain their exact shape and
budget behavior. For any of these profiles without an explicit root, the presence
of ambient `CODEX_HOME`, including an empty or invalid value, causes a typed
`provider_native_root_unsupported` refusal before a submission claim; it never
silently selects HOME instead. No profile format is rewritten automatically.

Explicit configure records sealed directory identity observations and selects
the current observation for that configuration. Run binds a copy before claiming
a submission and rechecks the directory identity before claim and target release.
A missing, unsafe, or replaced directory refuses. After a legitimate replacement,
explicitly configure again: this selects a new observation while retaining all
old observations, run bindings, and consumed or uncertain submission claims.
Reconfiguration cannot redispatch an already claimed task. These checks establish
directory selection and metadata, not the actual native account, loaded context,
or runtime isolation. They do not change the existing Muse route.

The following Python builds JSON-compatible **synthetic examples only**. Every
path, version, model, and hash is a placeholder. They do not describe an observed
installation and must not be submitted as real runtime identity evidence.

```python
from copy import deepcopy

limits = {
    "attempt_seconds": 720,
    "max_output_bytes": 4194304,
    "max_protocol_records": 8192,
    "max_record_bytes": 1048576,
    "max_proposal_bytes": 65536,
    "max_controller_submissions": 1,
}


def descriptor(path, digit="a"):
    return {"path": path, "version": "synthetic-1", "sha256": digit * 64}


def profile(provider, inner):
    return {
        "format": "configured-provider-profile/1",
        "provider": provider,
        "adapter_configuration": inner,
        "limits": deepcopy(limits),
    }


codex = profile("codex", {
    "format": "codex-local/1",
    "executable": descriptor("/example/bin/codex"),
    "model": "synthetic-model",
    "effort": "high",
    "context": "include",
    "runtime_closure": {"kind": "native"},
})

antigravity = profile("antigravity", {
    "format": "antigravity-native/1",
    "executable": descriptor("/example/bin/agy"),
    "model": "synthetic-model",
    "effort": "high",
    "context": "include",
    "print_timeout_seconds": 720,
    "runtime_closure": {"kind": "native"},
})

claude_anthropic = profile("claude-code", {
    "format": "claude-local/1",
    "provider_id": "claude-code",
    "backend": "anthropic",
    "executable": descriptor("/example/bin/claude"),
    "model": "synthetic-model",
    "expected_reported_model": "synthetic-model",
    "effort": "high",
    "context": "include",
    "max_turns": 1,
    "backend_config": {
        "transport": "native",
        "endpoint": "https://api.anthropic.com",
        "auth_mode": "existing-account",
    },
    "runtime_closure": {"kind": "native"},
})

claude_ollama = deepcopy(claude_anthropic)
claude_ollama["adapter_configuration"].update({
    "backend": "ollama",
    "backend_config": {
        "transport": "ollama-launch",
        "endpoint": "http://127.0.0.1:11434",
        "inference": "local",
        "launcher": descriptor("/example/bin/ollama", "b"),
        "saved_model": "synthetic-model",
    },
    "runtime_closure": {
        "kind": "ollama-launch",
        "claude_on_path": descriptor("/example/bin/claude"),
        "path": "/example/bin",
        "settings_file": descriptor("/example/home/.ollama/config.json", "c"),
        "model_pointer": ["integrations", "claude", "models", 0],
    },
})

# A Node entrypoint requires the declared native binary too.
codex_node = deepcopy(codex)
codex_node["adapter_configuration"]["executable"] = descriptor("/example/codex/entry.js")
codex_node["adapter_configuration"]["runtime_closure"] = {
    "kind": "node",
    "node": descriptor("/example/bin/node", "d"),
    "entrypoint": descriptor("/example/codex/entry.js"),
    "native_binary": descriptor("/example/codex/native/codex", "e"),
}
```

Codex effort accepts `low`, `medium`, `high`, or `xhigh`; Antigravity also accepts
`max`. Claude accepts those five values or `null`. The shared Claude configuration
defaults `max_turns` to one; explicit supported values are 1–64. This turn setting
does not count or limit backend model requests. Antigravity's required finite
`print_timeout_seconds` is clamped to the remaining local attempt allowance.

For a Codex Node entrypoint, the owner fingerprints Node, the entrypoint, and the
declared native binary at configuration and release checks. Pinning declarations
does not independently authenticate every loader decision or native descendant.

Ollama uses the existing `ollama launch claude --model ... -- ...` transport.
Its closure must bind the effective `$HOME/.ollama/config.json`, the exact
`integrations.claude.models[0]` selection, the launcher, and the existing `claude`
resolved by the supplied PATH directory. The saved model must equal the selected
model; a known model change fails rather than altering saved preferences. The
owner rechecks settings bytes, HOME, and Claude path identity before release.
There is no `--yes`: setup or model pulls are not automatically approved.

Ollama's endpoint must be an explicit HTTP loopback endpoint with a port. A local
daemon may use local or cloud inference; `inference: "local"` and `"cloud"` are
explicit configuration intent. A model explicitly named with `:cloud` or `-cloud`
cannot be labeled local. Endpoint locality and reported model strings alone do
not prove local-only inference or billing behavior. No live native Anthropic
qualification is claimed by the synthetic configuration or protocol tests.

### Built-in response formatter (opt-in)

Keep `claude-local/1` for the empty-tool stream. For a **new** configured
Ollama Cloud task, select `adapter_configuration.format: "claude-local/2"` only
for the following combination:

- `backend: "ollama"`, `backend_config.inference: "cloud"`, `context: "native-only"`.
- Set `effort: "max"` and `max_turns: 64` explicitly. These were the settings
  used by the installed CLI. They are not evidence of effective effort or a
  count or limit on billed requests. Other effort/turn settings are not
  admitted by this formatter profile.
- `model`, `expected_reported_model` and the launcher's bound `saved_model` all
  equal `deepseek-v4.1-flash:cloud`.
- Both fingerprinted Claude descriptors have version `2.1.220 (Claude Code)`;
  the native init reports `2.1.220`. Keep the existing launcher, PATH and settings
  fingerprint checks. The outer profile and its finite limits are unchanged.

The invocation still sends an empty `--tools` argument plus `--json-schema`.
This build reports one built-in response formatter, `StructuredOutput`. It
does not grant shell, file, network, or agent tools. Code Sensei requires one
formatter input for the current bundle and writable paths, one matching success
acknowledgement, and the same proposal in both terminal result representations.
Only the assistant-message model field uses the exact separate spelling
`deepseek-v4.1-flash`; init and terminal model usage must identify the configured
`:cloud` model. The per-model wire record must include nonnegative input,
output and cache token counts, context/output limits and cost, an explicit
zero web-search count, and both native identity labels. These figures and
progress estimates never fill missing terminal usage or establish billing
settlement. An unexpected field
in the exchange, a denial, another tool/model, or a missing or inconsistent
result fails closed. Do not retry a consumed or uncertain task to change formats.

This compatibility check yields a proposal for manual review. It neither
authenticates the serving model/account nor proves cost, process cessation,
acceptance or production qualification.

## Task preparation and use

Codex, Antigravity, and Claude use the same repository request shape:

```json
{
  "repository": "/example/repository",
  "base_commit": "1111111111111111111111111111111111111111",
  "task": "Implement the declared synthetic module using the reference.",
  "read_paths": ["docs/reference.txt"],
  "writable_paths": ["src/new_module.py", "src/existing_module.py"],
  "artifact_format": "file-replacements/1"
}
```

The required keys are `repository`, `base_commit`, `task`, and `writable_paths`.
`read_paths` defaults to an empty list. `artifact_format` defaults to
`file-replacements/1`. Preparation observes an exact clean Git base and the
selected regular UTF-8 text files. The defaults allow 32 read-only references,
256 KiB per source file and 512 KiB combined snapshots. The native response
schema separately binds at most 32 writable paths. Read inputs must be
tracked. A new writable output must actually be absent and appears as `null` in
the prepared plan's `writable_outputs`. Read-only references never grant write
permission. Protected paths, traversal, symlinks, duplicate/case aliases, and
ancestor aliases are refused. Unselected repository files are not snapshots.

For a larger reference set or a required proposal allowance, add a `task_limits`
object to the request. Only set the fields the task needs.

```json
{
  "task_limits": {
    "max_read_paths": 80,
    "max_file_bytes": 400000,
    "max_snapshot_bytes": 700000,
    "min_proposal_bytes": 100000
  }
}
```

Each supplied integer must be positive. The JSON container limit is 4,096
references. Each byte setting is bounded by 1 MiB. The complete serialized
plan and the complete projected prompt must each fit within 1 MiB, including
metadata and JSON escaping. The selected provider's workspace limits also
apply. A limit on references does not change the writable paths. Preparation
fails on overflow, without shortening a file or omitting a selected reference.

For Codex, `capacity.workspace_entry_limit` is the existing 1,024-entry
workspace inventory limit. `capacity.required_workspace_entries` counts
each selected file that exists, each distinct parent directory and the
minimum Git metadata. This includes the repository directory, HEAD,
configuration, index, reference and object directories, a commit,
distinct projected trees (deduplicating identical subtrees), distinct
projected blobs and their loose object directories. Identical files share
a blob. A new output with no preimage adds no file during preparation.
Additional references and logs can increase the actual inventory at setup.

If the lower bound exceeds the inventory limit, `provider-budget`
returns 3 and preparation stops before creating a workspace. Raising
`max_read_paths` cannot change this limit. If the references alone
leave too little room for Git, the CLI returns `provider_capacity_insufficient`
before reading any blobs.

Preparation looks up the selected literal paths in groups and checks
each file size and their combined size before reading the blob contents.
It counts identical files separately toward the snapshot limit. Long path
lists use additional Git queries and retain every selected path.

`min_proposal_bytes` asks for local capacity for the canonical response. It
does not require the model to produce that much text or increase the configured
profile's allowance. For example, the request above needs an explicitly
configured [expanded profile](#one-mib-final-proposals). For a small edit to
a large existing file, Codex and Antigravity also support `unified-diff/1`.
The proposal minimum includes both path headers, a hunk and a changed
line. A shorter complete deletion can set the minimum for a long path.
This measures the smallest legal response. A useful change may need more.
There is no automatic change of model, profile or artifact format.

Without `task_limits`, existing `configured-provider-task-plan/1` documents
retain their original fields and digest. An explicit selection produces
`configured-provider-task-plan/2`, with those options covered by the plan
digest. Changing capacity alone preserves the logical task identity and
cannot create another submission.

The source API sequence is:

1. `RunService.configure_provider(provider, configuration)` records checked local configuration.
2. `prepare_provider_task(provider, request=request)` observes the task without dispatch.
3. `provider_budget(provider, request=request)` reports the prompt size, local limits, and plan identities without consuming a submission.
4. `run_provider(provider, request=request, output=output)` reobserves source and configuration, reserves one logical submission, and runs the owned experimental process.
5. `inspect(run_id)` and `result(run_id)` read retained state and artifacts. The CLI names these operations `status` and `result`.
6. `cancel(run_id, operation_key=key, expected_revision=revision)` requests cancellation of an active owned attempt. `reconcile(...)` with the same argument names observes retained evidence.

The corresponding CLI commands are `configure-provider`, `prepare-provider-task`,
`provider-budget`, `run --provider`, `status`, `result`, `cancel`, and `reconcile`.
Run `code-sensei --json provider-budget PROVIDER --request task.json` before
dispatch. The report shows the requested task options, effective values and
sources, source sizes, configured limits, profile ceilings, local deadline,
record and aggregate capture costs, and the independent patch limit.
`source.original` and `source.projected` each report `snapshot_bytes` and
`largest_snapshot_bytes` for the same selected files before and after task
sanitization. Both measurements must fit the source limits. Projection stops
at the first file that exceeds the shared total across both roles. The size report
does not include file contents. Preparation also measures the rendered
prompt, including the instructions, JSON wrapper and final newline. A plan
that fits on its own can still exceed the input packet limit. The runner
sends the exact prompt bytes measured during its fresh preparation.
If no response fits, `capacity.blocking_limits` names the shortfalls for
one candidate that meets the requested reservation. The planner selects
the candidate with the fewest shortfalls, preferring one within the
existing patch limit on ties. Other edits can have different requirements.
The CLI returns 3 for this hold. Preparation and submission
also refuse the task before a claim. The minimum includes required native
records and their line endings. Codex adds a separate result file. Claude
includes its session and result fields, and its optional schema formatter
requires four records and an escaped copy of the proposal. Antigravity echoes
the schema and workspace in its initialization record. The budget uses the
default output directory. A custom output path is measured before submission.
The reported minimum and ceiling use the response sizes each change can
actually occupy. A deletion and an empty string have fixed sizes. A larger
replacement must also fit its final LF and the escaping in its echoed copy.
If the requested reservation falls between legal sizes, the report shows
the next size that can satisfy it.
For `file-replacements/1` the planner also measures the generated Git
headers, all removed bytes, line prefixes and any missing-newline marker.
`capacity.required_patch_bytes` gives the patch size for the chosen
reservation, including any escaping needed to fit the patch and the
corresponding formatter echo cost. A tab occupies two bytes in canonical
JSON and one byte of patch content. When even the most compact replacement
would exceed `capacity.patch_limit_bytes`, that limit appears in
`blocking_limits` before submission. The planner considers each writable
path independently. A deletion has a fixed response size.
For `unified-diff/1` the estimate includes the normalized context around
the measured edit. When the first insertion cannot fit, the planner also
checks later positions. Hunk headings can grow without changing the
normalized patch. The validator checks the actual context and reconstructed
changes against the profile's patch limit.
Additional native events, framing, escaping and the actual response can
consume more. Model context and final fit remain unknown.

Use an independently chosen operation key and the currently observed revision for
each control operation. A repeated matching operation returns its retained receipt;
a stale revision or conflicting reuse fails. Interrupted cancellation publication
remains unknown and is not automatically replayed. Reconcile never launches,
resends the task, or signals a saved PID. Cancellation is a request consumed by the
current owner, not proof of remote cancellation or settled usage.

The subprocess workspace and control artifacts are private owner locations,
separate from the source repository. The prompt carries the selected snapshots.
A completed native stream is validated independently before `proposed.patch` and
`proposal.json` are staged. `proposal_ready` does not mean applied, tested,
independently accepted, or production qualified. Before manual application, verify
the actual repository/base again and review and test the proposed change.

### Select a narrower configured-provider task

Add `context_selection` to the existing task request to prepare
`configured-provider-task-plan/3`. The field is a closed object with three
keys:

- `format` is `configured-provider-selection/1`.
- `context_request` is a sealed `sensei.code.context-request/1` document.
- `selection_manifest` is its sealed `sensei.code.selection-manifest/1`
  document with complete selected coverage.

Use a first-attempt `selected` request at stage `proposal`. Set `repo` to the
local `repository_identity` from an ordinary prepared plan for that checkout,
and use its `base_commit` and `base_tree`. Set `task_digest` to the
[canonical digest](contracts.md) of `{"task": task_text}` and
`policy.scope_digest` to the canonical digest of the original
`{"read_paths": [...], "writable_paths": [...]}` with both lists sorted.
Declare mandatory reads as literal files. Every existing output needs its
complete original baseline and every new output needs a `create` target and
an absent baseline. A candidate can only narrow the request's existing read
and write authorization. Referenced stage inputs, directory-wide mandatory
reads, and partial coverage are held by this workflow.

Prepare and measure without launching inference:

```sh
code-sensei --state-dir /absolute/private/state --json prepare-provider-task codex   --existing-state --request /absolute/private/selected-task.json
code-sensei --state-dir /absolute/private/state --json provider-budget codex   --request /absolute/private/selected-task.json
```

The plan binds the approved manifest digest to the independently observed base
and selected snapshots. Excluded inputs are read authorizations only. Their
names and contents are absent from the plan, prompt, disposable files, Git
objects and proposal. A response must still target the exact declared writable
paths. If filtering would change a writable baseline or cause the prompt and
workspace bytes to disagree, the selected attempt holds. The assembled prompt
must fit both the selected input allowance and the native byte ceiling.

| Route and context policy | Plan /3 preparation | Plan /3 submission |
| --- | --- | --- |
| Codex with `include` | Offline validation and sizing | Held. Native tool visibility and configured context have not been independently bounded. |
| Codex with `native-only` | Offline validation and sizing | Native dispatch held. A keyed, digest-bound in-process fixture using the Codex profile /1 native descriptor can exercise one local exchange. |
| Antigravity with `include`, Claude Code with `include` or supported `native-only` | Offline validation and sizing | Held. Native tool visibility has not been independently bounded. |
| Any `exclude`, or Antigravity with `native-only` | Rejected by the existing native policy | Unavailable. |
| Muse, staged workflows, Manager handoffs and direct autofix | Outside this configured proposal contract | Unavailable. |

The Python `configured_selection.selection_fixture` context is an offline
conformance seam for trusted test code. It binds the exact prepared plan and
configuration digests. It supplies the callback with only the verified prompt
bytes and the response ceiling. Code Sensei independently stages and verifies
a private Git repository containing only the selected blobs, trees and fresh
root commit, with no source history, then removes the disposable repository.
There is no subprocess provider, tool inventory, or credential handoff. The
fixture result has its own `fixture_proposal_ready` state and retains the
manual file replacement or unified diff proposal. A retained key and both
original digests allow inspection without another exchange. Fixture evidence
does not qualify any installed provider or prove confinement of an arbitrary
process under the operator account.

The exchange runs synchronously in the caller's process. Fixture authors must
bound any local waits to the absolute Unix-millisecond cutoff returned by
`configured_selection.fixture_deadline_ms()` during the callback. The owner
checks that cutoff before and after the exchange and discards any late response.
After a return or ordinary exception, Code Sensei removes the disposable
repository and records the outcome. If the callback never returns, the caller
and disposable repository stay active. The retained one-use claim prevents
another exchange for that logical task, including under a new operation key.

For new jobs, omit `context_selection` to use the native task preparation
and dispatch rules. Existing plans /1 and /2 keep their format, identity,
defaults and rejection rules. An admitted selected job retains its original
selection and one-use claim.

### Require a prepared task and configuration

A keyed configured run can require both previously approved SHA-256
digests. Use the prepared task's `data.digest` from `prepare-provider-task`
and the profile's `data.configuration_digest` from `configure-provider`.
Keep the exact original request, output selection and key.

```sh
code-sensei run --provider codex --request "$request" --key "$key" \
  --expected-plan-digest "$plan_digest" \
  --expected-configuration-digest "$profile_digest" --json
```

This is an optional precondition for the existing configured owner. The
pair grants no authority by itself. Supplying only one value, a malformed
digest or a mismatch on a fresh key refuses before reservation. The owner
rechecks configuration and plan at its normal admission boundaries. Drift
after reservation preserves the original record. Inspect it with
`provider-operation`, the original request, key and approved pair. A
different or incomplete pair refuses that read without changing the
reservation. The reported `uncertain` applies to the earlier operation.
A failed lookup alone cannot establish that no work was sent.

The preconditions are separate from the key's request identity. For an
unbound key these flags remain optional on lookup and replay. Keep normal
approval, accounting, manual patch inspection and candidate checks in place.
Muse and unkeyed calls cannot use these flags.

### Bind a key to one Manager handoff

For the [synthetic Manager transfer](#installed-manager-handoff-synthetic-only)
a caller can also set `--handoff-digest` on the very first keyed `run`.
Use it with both approved digests above. Supply the identical three digests
on subsequent `run` and `provider-operation` commands. A new handoff
cannot adopt a previously unbound operation. A changed or missing binding
returns `provider_handoff_mismatch`. An `uncertain` response describes the
caller's knowledge of the original effect. It does not change the stored
operation. Restore the three original digests from the approved Manager
handoff and repeat `provider-operation` with the same State, key and inputs.
If the approved subject is unavailable, hold for reconciliation. Never
infer the caller's approval from the reservation being checked.

Manager can compute this value once the baseline QA receipt exists.
The subject uses `_PROPOSAL_FIELDS` from `manager_handoff.py` plus the fixed schema and task revision.

| Field | Required value |
| --- | --- |
| `schema`, `task_revision` | `sensei.manager.proposal/1.0` and integer `1` |
| `workflow_id`, `task_id`, `attempt_id`, `operation_id` | Original workflow, Code task, first attempt and reserved Manager handoff |
| `behavior_digest`, `approval_sha256` | Approved behavior digest and hash of the plan approvals |
| `baseline_sha256`, `admission_sha256` | Hashes of the passed baseline receipt and approved Code admission |
| `journal_sha256` | Original Manager journal identity from its public binding |

Hash the UTF-8 JSON object using SHA-256 with sorted keys, compact
separators and unescaped Unicode. Keep the later candidate and dispatch
digests separate. For a bound reservation the configured owner seals
`handoff_digest` with the key and request. At freeze and settlement the
importer recomputes the subject from the installed Manager exchange before
accepting the binding. The digest grants no authorization or acceptance.

Omit `proposal_owner` for the legacy operator path. Only absence selects
that path. Any presence requires a `sensei.manager.proposal-owner/1.0`
object, including a distinct command ID, the same handoff ID, the
`trusted_local_synthetic` destination, one allowed submission and the
installation, launcher, policy and identity digests. Null, partial and
unknown declarations fail with `manager_handoff_mismatch`.

At freeze and settlement Code checks the declaration and requires its
original reservation to contain the exact `handoff_digest` for this
subject. The installed Manager reader authenticates the owner and its
installation. The original subject seals `admission_sha256`, including
the complete owner record. Neither an unbound key nor a bound operator
key for an admission without an owner can acquire one later. Preserve
the original key and evidence on mismatch. Do not resubmit.

Existing reservations without `handoff_digest` keep their original
operator read and replay behavior. Older clients can refuse the extended reservation shape.
Keep the initiating version available. Do not edit State or manufacture
a replacement key to recover a pending operation.

### Inspect an existing configuration before reserving work

Use `--existing-state` to require a specific, already initialized store.

```sh
code-sensei --state-dir STATE providers --existing-state --json
code-sensei --state-dir STATE prepare-provider-task codex --request REQ --existing-state --json
```

Both commands use the existing read-only SQLite connection policy. They refuse
a missing explicit State path, an empty store or missing coordination locks.
SQLite can create transient shared-memory and write-ahead log files while
reading. The commands do not initialize a store, create a reservation, invoke
a provider or repair missing evidence. Treat a failed inspection as a hold.
Pin the observed configuration and plan digests at submission. A successful
inspection grants no authority and cannot prevent a later configuration change.

### Look up an existing configured operation

If the response to a keyed `run` was lost, use the original private State,
provider, request and key. Include `--output` only if the submission did,
with the same absolute selection. The lookup never prepares, reserves or
starts provider work. A new `run` can submit when no reservation exists.

```sh
code-sensei --state-dir STATE provider-operation --provider codex --request REQ --key KEY --json
```

`RunService.provider_operation(provider, request=request, operation_key=key,
output=output)` checks the same parsed request and output identity. The CLI
opens the existing database with SQLite read-only mode, including committed
WAL data. It cannot initialize an empty database or replace missing locks.
The configured Codex, Claude Code and Antigravity routes support this lookup.
Muse uses separate history. The result uses the normal command envelope.
Treat its native proposal and output paths as private.

For a Manager-bound submission, ask the owner to return the original
reservation alongside the unchanged event. Supply the same approval and
handoff digests used by `run`. For example, with no output selection

```sh
code-sensei --state-dir STATE provider-operation --provider codex --request REQ --key KEY \
  --expected-plan-digest PLAN --expected-configuration-digest CONFIG \
  --handoff-digest SUBJECT --include-reservation --json
```

`extensions["code-sensei:reservation-v1"]` is the verified State record.
It binds `operation_key`, `payload_digest`, `run_id`, `configuration_digest`,
`plan_digest`, `deadline_ms` and `handoff_digest` under its `digest`.
Compare that digest with `reservation_sha256` on the frozen implementation.
The Python lookup with `include_reservation=True` returns the same pair
as `(result, reservation)`. Omitting the option preserves the normal result.
An unresolved run can have a reservation even when no event is available.
Keep that hold. A missing, mismatched or unbound reservation returns an
error without this extension. The record confers no retry or approval authority.

- `proposal_ready` returns the verified original event. Preserve the run ID.
  Continue to manual review and application. Independent acceptance is pending.
- A missing State or absent key returns `provider_operation_unobserved`
  (exit 4). No run ID can be inferred. An interrupted reservation can
  instead name its run with `provider_operation_unresolved` (exit 5).
  Preserve both cases as uncertain. Neither authorizes another submission.
- A different provider, request or output for that key conflicts (exit 3).
  Unreadable or conflicting evidence cannot stand in for a proposal.
  Keep the original State and staged files together for investigation.
  For example, a changed proposal can return `artifact_file_invalid` with
  uncertain effects. This says nothing about whether the provider ran.

### Configured proposal to frozen candidate (offline example)

The [addition checkpoint](../tests/fixtures/code-handoff/frozen.json) is a **proposed
projection** shared with [Manager](https://github.com/malsabbagh/manager-sensei/issues/9),
not a native CLI response, an accepted result or a dispatch grant. The
[producer test](../tests/test_frozen_handoff.py) exercises a local synthetic
Codex-compatible executable through the real configured owner in a disposable
Git repository. Run it with the installed wheel:

```sh
python -m unittest discover -s tests -p test_frozen_handoff.py -v
```

| Boundary | Native evidence | What Manager can infer |
| --- | --- | --- |
| Keyed submission | `run --provider codex --request REQ --key KEY --json` returns `data.state: proposal_ready`. Retain the original key, run ID, configuration digest, request (plan) digest and proposal digest. | Await manual inspection, application and developer checks (`awaiting_candidate_freeze`), **not** acceptance. |
| Missing response | Use [`provider-operation`](#look-up-an-existing-configured-operation) with the original inputs. A different payload conflicts. | `provider_operation_unresolved` with uncertain effects is a hold, not a normal freeze wait. Do not change the key, reset State or infer completion. |
| Inspected application | After committing the exact change and passing developer checks, obtain the complete `sensei.candidate/1.0` from `qa-sensei candidate`. Run `candidate-receipt --repository REPO --candidate FILE --run-id ORIGINAL_RUN --json`. | `candidate_observed` with `independently_accepted: false` identifies the subject for independent inspection only. |
| Independent decisions | The proposed route has one Manager-owned Review obligation. | Failed, partial or missing Review cannot pass Code. A verified import and native Code gate would still require independent QA, continuity and current-source checks. Hosted approval is separate. |

The producer verifies the original proposal against the Git base, changed
paths, modes and postimages. `implementation.patch_sha256` hashes the retained
provider patch (full blob IDs and whole-file replacement here).
`candidate.diff_sha256` hashes the separate Git diff (abbreviated IDs and
context here). Do **not** compare these hashes to each other. A different
implementation passes the same sum test but fails the native receipt check.

The proposed `proposal_sha256` names the first hash. The draft task and ordered
developer checks use compact, sorted UTF-8 JSON without a trailing newline.
A later decision references the exact original `frozen.json` bytes, final LF
included. The native `data.receipt.sha256` instead covers canonical `data`
without the `receipt` member. Keep these originals separate.

The example IDs, path and check inputs are illustrative, not substitutions
for live evidence. Its `effects: confirmed` concerns the synthetic local
observation only. Native usage and retries may remain unknown. The test
supplies a candidate locally, not a QA verdict. These files do not grant
[Review import](https://github.com/malsabbagh/code-sensei/issues/74) or
[final settlement](https://github.com/malsabbagh/code-sensei/issues/83).
Ordinary standalone review and Muse's separate history are unchanged.

### Check the settlement reader before any provider call

Run `code-sensei manager-handoff-policy --json` in the intended installation.
This reports the declared identities and limits of the keyed reader, including the
Code provider and requested model, Review wheel and payload digests, policy,
configuration, stage, receipt schemas and interaction counts. It opens no
State, journal or checkout, starts no provider and works without either peer.
It does not inspect a handoff, journal binding, original operation or frozen
candidate. Those checks still run on the specific evidence during freeze and
settlement. Reading the policy cannot establish the installed peer identities,
actual routing, remaining budget or acceptance of any candidate. It grants
no dispatch authority.

For a real implementation, run
`code-sensei manager-handoff-policy --require-live --json` first.
This release refuses with exit 3, `manager_live_handoff_unsupported`
and `not_sent`. Stop before dispatch. A local model, a configuration
digest or an ordinary Review result cannot qualify this transfer.
An older CLI that lacks the command provides no evidence of eligibility.

### Installed Manager handoff: synthetic only

A separate, opt-in route tests the transition on an actual configured
Codex **fixture** (`synthetic-model`). It does not enable real providers.
Use a private disposable environment, not production State. Install Code,
Manager with its public `manager_sensei.review_exchange.read_handoff_v1`,
QA and the [published ReviewSensei 0.9.5 core](qualification.md#standalone-reviewer-boundary)
in **one** POSIX virtual environment. No editable installs. Use the same
wheel by path for standalone review and Manager's typed fixture so pip
retains its origin. The prior 0.9.4 release and the separately built
development wheel are ineligible. The shared archive does not authorize
a real provider or let ordinary review output replace the typed capture.

Before executing the fixture, approve a Manager plan with Code profile
`cli:code-sensei:keyed-typed:fixture` and Review profile
`cli:review-sensei:typed-v1:fixture`. Pin the command ID, planned request,
configuration, expected file hashes per criterion and Review fixture in the
approved task. Run the baseline QA control. Submit the keyed fixture once,
inspect and manually apply the exact patch, run the developer checks, commit
and obtain the candidate manifest. Manager drives this protocol:

1. `code-sensei --state-dir STATE --json manager-handoff freeze --run-id RUN --journal DB --operation-id OP`
   reopens the native proposal and committed files for this original Code
   operation. Code verifies the preapproved regular-file postimages, not a
   caller-provided pass flag. These checks establish content, not behavior.
   The result is `candidate_observed` with `independently_accepted: false`.
2. Manager runs the independent Review once on that frozen subject. With an
   eligible capture, `manager-handoff settle` with the same handles reads
   the original Review admission, three original terminal documents and
   **observed** exit through Manager's installed API. No arbitrary receipt
   paths, exit flags or imports from an unauthenticated report. A missing,
   partial or substituted result, finding, uncertain decision, changed
   checkout or different operation stays held. No fallback reviewer.
3. `code-sensei --state-dir STATE --json manager-handoff read --run-id RUN`
   returns the last durable state for reconciliation without any peer,
   checkout or model invocation. The synthetic `accepted` receipt links to
   the immutable freeze via `frozen_sha256`. A lost response can be recovered
   under the same operation. Preserve both private stores; do not allocate
   a new key. Conflicting identities cannot overwrite a committed receipt.

This is a local, trusted-operator protocol. It detects inconsistent evidence,
not wholesale replacement of both installations and databases by their
owner. It adds only private content-addressed blobs and per-run immutable
links in existing State. The raw provider event stays `proposal_ready` with
`acceptance_allowed: false`; the separate linked receipt is not a standalone
TaskRun, authority to publish or evidence of live provider behavior. All
receipts retain `publication: null` and hosted approval is not observed.
Manager still requires separate QA, continuity and current-source validation.

### Qualified `#772` Review import, Protocol v1 projections, and live-profile handoff

The default `manager-handoff-policy` and `manager-handoff` commands keep the
synthetic fixture contract unchanged. Three additive, opt-in surfaces expose
offline-verifiable contracts for Code `#74`, `#75`, and `#83`:

- **Review envelope import (`#74`):** `code-sensei review-envelope-import`
  validates `#772` `sensei.review.request/1.0` and `sensei.review/1.0` envelopes
  against the pinned ReviewSensei `0.9.5` wheel/payload digests,
  `diff_inventory_v1` capability, canonical physical Git diff inventory
  (additions, modifications, whole-file text deletion, U+2028, spaces, and
  Unicode filenames), exact raw `result.json`/`outcome.json` byte digests,
  ordered path and hunk coverage, findings/verdict/obligations, effect
  certainty, and recovery state. Import and replay run zero inference and zero
  review subprocesses. `--import-key` stores the receipt and original request,
  result envelope, diff and both native report files privately under one
  immutable link. Reformatting either envelope is a different byte capture.
  An import validates data, not who produced it. Historical projection-only
  imports remain readable; they cannot establish original bytes later.
- **Protocol v1 projections (`#75`):** `code-sensei protocol-projection`
  projects a keyed provider operation into closed Draft 2020-12
  `sensei.task/1.0` and `sensei.result/1.0` records paired with an explicit
  `checkpoint_status` (`awaiting_candidate_freeze`, `candidate_observed`,
  `accepted`, `execution_unknown`, or `blocked`), keeping `publication: null`
  and `qa_required_for_delivery: true`. Explicit `--route-mode fixture|live`
  selects a qualified configured route and refuses unavailable, excluded, or
  unqualified routes without substitution.
- **Live-profile handoff (`#83`):** `code-sensei manager-handoff-policy
  --live-profile FILE` and `code-sensei manager-handoff-live
  freeze|settle|read` separate candidate freeze (`candidate_observed`,
  `independently_accepted: false`) from settlement verified strictly by an
  independent Review `0.9.5` envelope. Freeze/settle/read preserve the original
  checkpoint, verify checkout freshness, support lost-ack readback and identical
  replay, reject partial/held/swapped/conflicting evidence, and keep
  `publication: null` and `qa_required_for_delivery: true`. No live provider is
  enabled by default.

The embedded closed Draft 2020-12 schemas live under
`src/code_sensei/resources/schemas/v2.13/`.

## Bounds and retained evidence

The default shared profile uses a 720-second local attempt,
4 MiB combined output capture, 8,192 protocol records, 1 MiB per protocol record,
64 KiB canonical decoded proposal, and one reserved controller submission.
Codex's separate result file is also one protocol record: its raw JSON may use
more than 64 KiB, while remaining within the 1 MiB record and combined capture
limits. The decoded canonical object has its own 64 KiB limit.
For a new longer task, select `format: configured-provider-profile/2` and set
`limits.attempt_seconds` explicitly, through **1440 seconds (24 minutes)**.
Version `/3` permits the same 1440-second ceiling for Codex with explicit native
roots. Version `/1` retains its 720-second ceiling. All versions retain the 720-second
default and preserve explicit shorter values. No capture, record or proposal
limit grows with the deadline. For Antigravity also set its explicit
`adapter_configuration.print_timeout_seconds`; the lower of that value and the
remaining shared deadline applies. Codex and Claude use the shared owner deadline.
Smaller supported finite limits may be selected. Capture checkpoint capacity is
also finite. The stdin packet is capped at 1 MiB. The generated patch has a separate
1 MiB bound for profiles `/1` through `/3` and a 4 MiB bound for `/4` and `/5`.
A small unified diff can edit a preimage larger than 64 KiB without
returning the whole file; the independent validator checks exact hunk positions,
counts, context, and reconstructed hashes, then emits ordinary Git-compatible
context. Claude currently refuses `unified-diff/1` before a submission claim.

These are local bounds. Cleanup and evidence finalization may extend briefly
beyond the attempt deadline. One controller reservation does not imply one native
model request, a cost cap, or remote settlement. Changing transport format or
budget does not create a fresh logical task claim. Failures, overflow, malformed
streams, and uncertain cancellation retain evidence and do not authorize retry.
There is no automatic fallback, apply, acceptance, or retry.

Private capture retains stdout, stderr, and any separate result stream with
bounded raw bytes and immutable integrity checkpoints as output arrives. Closure
reports retained versus observed bytes; truncated or conflicting evidence cannot
be presented as a complete successful proposal. Root exit, group observations,
complete descendant cessation, native terminal status, and remote usage remain
separate facts. Status/result records can include private local paths: review
them locally rather than publishing them as public artifacts.

## Muse compatibility

`muse` retains its existing configured experimental route and legacy request or
prepared-bundle format. It does not accept the generic repository request above.
It now streams through durable private capture and shares cancellation/reconcile
controls through the same `RunService` facade. Native process ownership remains
in its existing macOS route. Default context remains `include`; full exclusion
fails and `native-only` remains partial.

For a **new** longer Muse task, `capture_profile: large-task` selects the new
`local-muse-provider/5` configuration. Set `attempt_seconds: 1440` (or a shorter
finite value). Explicit `max_output_bytes`, `max_proposal_bytes` and
`max_protocol_records` remain separate; for example 1048576, 12288 and 2048
preserve a 1 MiB / 12 KiB / 2048-record packet. This profile caps those values at
4 MiB / 64 KiB / 8192 records. Existing configurations and stored claims are not
rewritten: fixed `implementation` profile `/4` remains exactly 720 seconds, and
older timeout/capture successor cohorts do not gain a longer retry. Choosing a
longer profile never authorizes redispatch of an already consumed task.

Muse's explicitly selected `implementation` capture profile is fixed at
720 seconds, 4 MiB, 8,192 protocol records, and a 64 KiB proposal; legacy profiles
retain their original limits and identities. Its previously defined finite,
explicit successor workflow remains separate from the shared owner. Ordinary
`run` never repeats a consumed claim or schedules a retry. See proposed
[ADR0023](adr/0023-finite-manual-muse-successors.md) and
[ADR0024](adr/0024-bounded-implementation-capture.md).

The authoritative closed configuration and behavior contracts are
[local_provider_adapters.py](../src/code_sensei/local_provider_adapters.py),
[local_provider_contract.py](../src/code_sensei/local_provider_contract.py),
[local_provider_runtime.py](../src/code_sensei/local_provider_runtime.py), and
[claude_local_config.py](../src/code_sensei/executors/claude_local_config.py).
The proposed ownership decision is [ADR0026](adr/0026-configured-provider-owner.md).

## One-MiB final proposals

A larger final proposal is an explicit, versioned choice. Existing profiles,
receipts, claims and defaults keep their previous bounds. The time limit remains
independent: select at most 1440 seconds, with 720 seconds still the default.
A failed prior task does not acquire another submission by changing these limits.

For Codex, Antigravity and Claude Code, use `configured-provider-profile/4` and
provide the complete `limits` object. The recommended expanded limits are:

```json
{
  "attempt_seconds": 1440,
  "max_output_bytes": 67108864,
  "max_protocol_records": 131072,
  "max_record_bytes": 16777216,
  "max_proposal_bytes": 1048576,
  "max_controller_submissions": 1
}
```

Profile `/4` also requires `native_roots`: use an empty object for Antigravity or
Claude Code; Codex may explicitly bind `CODEX_HOME` as in profile `/3`. Smaller
positive limits remain selectable. The final limit counts the canonical UTF-8
JSON proposal, including its binding fields and JSON escapes; actual patch or
replacement text can therefore be smaller than one MiB. The separate Codex
response file is limited to 4 MiB of wire JSON before canonical validation.

For Muse, configure `capture_profile: "megabyte-proposal"`. This creates
`local-muse-provider/6` with exactly 64 MiB combined raw capture and 131,072
protocol records. Set `max_proposal_bytes` between 1024 and 1048576 and
`attempt_seconds` between 1 and 1440. The defaults for this new profile are
1048576 and 720 respectively. Its protocol frame limit is 16 MiB and extracted
response-wire limit is 4 MiB. The existing account, model, effort and context
choices remain explicit; selecting a larger output profile does not change them.
After a completed `/6` stream, the identity observer separately reads at most
64 MiB of the selected native session journal, with the same record/frame
ceilings. It retains only the configured-request count and final small identity
fields, checks the held file and directory identities, and compares two streamed
hashes. This is an observation read bound, not a quota on native journal growth.
The legacy 4 MiB startup-context reader remains unchanged.

Raw capture includes prompts echoed by a provider, progress, deltas, terminal
records, stderr and the separately read Codex response. It is much larger than
the final result. Streaming overhead depends on native fragment sizes and
repetition. These finite limits admit representative large streams; they do not
guarantee that every one-MiB proposal will fit. Overflow, excessive records,
malformed frames, missing completion or uncertain cleanup remain failures. There
is no automatic cap growth, retry, fallback, patch application or acceptance.

The new profiles stream original bytes to private capture files instead of
retaining duplicate full-transcript process buffers. Final responses are stored
separately from small, hash-bound references in receipts. Authority documents
retain their original one-MiB ceiling. Independent capture checkpoints retain a
separate ceiling of 8192 records, at most 16 KiB each; this is not the protocol
record count. Reconstruction and normalized review patches have independent
limits (4 MiB generated patch, at most 2 MiB per reconstructed file, and a
source-plus-selected-proposal aggregate bound in the shared validator). Muse's
replacement-only route additionally keeps its selected one-MiB aggregate output
bound. All proposals still require human review and independent tests before
manual application.

## Explicit replacement of an interrupted Muse attempt

An interrupted original Muse `/6` run has a separate successor decision:

```text
code-sensei --state-dir EXISTING_STATE --json provider-successor-plan muse --predecessor INTERRUPTED_RUN --reason interrupted
```

This is an observation, not a submission. It validates the original claim,
configuration, invocation, task, event history, incomplete private capture and
stable native journal. Two conservative zero-signal probes must find the recorded
owner PID and process group absent, with the evidence checked again between
observations. This establishes current absence of that recorded PID/group only.
It does not manufacture a missing original cleanup receipt, prove escaped
descendants stopped, or settle accepted remote work. Completion, a committed
response, contradictory evidence, a live/unknown owner, or a torn native frame
prevents a replacement. A complete result requires its own recovery decision.

An eligible plan can reserve one explicitly requested replacement using the same
State, task, account, context and finite configuration:

```text
code-sensei --state-dir EXISTING_STATE --json provider-successor muse --predecessor INTERRUPTED_RUN --reason interrupted --key REPLACEMENT_KEY --plan-digest PLAN_DIGEST --output FRESH_OUTPUT
```

The versioned `/4` lineage retains the old consumed claim and observations. Its
shared exclusive anchor fences result recovery, concurrent calls, and copied or
restored State. Reservation consumes the single replacement slot before native
preflight; a failed or uncertain replacement is not permission for another call.
The old run and its deadlines are never rewritten.

This replacement observes native model-task lifecycle frames online and requests
local shutdown on the first recognized model failure, timeout or cancellation,
or a second recognized model task. Queued frames remain captured and counted.
The actual owner result is saved independently before capture finalization.
This is a local stop control, not an enforceable provider-internal retry cap:
another request may already have been accepted before its event arrives. Native
task counts are lower-bound observations, not paid-call counts. Remote usage,
remote cancellation and complete descendant cessation remain unknown.

These are controller byte and object bounds, not an OS disk quota or a measured
RSS guarantee. Native subprocess memory, native result files while being written,
account journals and remote usage remain outside them. Existing uncertainty about
provider-internal retries, effective effort, remote cancellation and descendants
is preserved. Offline boundary tests establish parser and lifecycle behavior;
they do not qualify an account or prove a live provider will complete the task.


### One explicit High correction after an interrupted Max attempt

Use `provider-successor-plan muse --predecessor RUN --reason interrupted-high`
for the narrow Max-to-High correction. It requires the unchanged original `/6`
configuration, task, consumed claim and interrupted history. It supports only
this effort change, with the same model, account, context, tools, source files,
1440-second ceiling and selected capture/proposal bounds. Changing the global
configuration or editing the sealed original request is unnecessary and refused
by this route.

The model-free `/5` plan binds both original and derived configuration/bundle
digests and the `muse-effort-amendment/1` document. Review its requested High
value, then use `provider-successor` with the same predecessor, reason, plan
digest, key and an unoccupied output. This uses the original exclusive anchor
and its one unspent slot; it is not another ladder or a budget refund. A prior
reservation or a prior High submission under either accepted model spelling
prevents another allocation.

At reservation, Code Sensei stores a detached High configuration image and a
claim alias pointing to that same successor run. The active global configuration
and every original Max record, invocation, request, capture and claim remain
unchanged. Only this authenticated successor selects the derived image. Its new
prompt/request and native `--reasoning-effort` argument request High. A repeated
key only observes; preflight failure still consumes the slot. Ordinary High
request replay, including after a State restore, is fenced by the retained
original evidence. An ordinary High request matching an interrupted Max task
is refused even before a successor anchor exists; use the explicit linked
correction. This check is repeated when allocating the submission claim.
No automatic retry, fallback or patch application occurs.

High is a requested setting, not proof of effective provider effort or price.
Historical remote usage, internal native retries and escaped descendants remain
unknown. This correction does not authorize Max dispatch or relax any context,
process-absence, evidence-stability or result-veto check.


## Explicit recovery after a limited capture

Changing capture limits does not release a consumed task claim. The newer
`manual-muse-successor-plan/3` path is a separate, model-free decision for an
original failed `local-muse-provider/5` large-task run and an explicitly selected
`/6` configuration. It preserves the original deadline, task, binary, account,
model, effort and context. Only the declared capture/proposal envelope changes.
The earlier timeout ladder and `/3` to `/4` capture path remain unchanged.

Request a decision with the existing command:

```text
code-sensei --state-dir EXISTING_STATE --json provider-successor-plan muse --predecessor FAILED_RUN --reason capture
```

Eligibility requires independently checked limited-capture hashes and counters,
unchanged run/event/process/invocation/bundle/submission evidence, observed root
exit and owned-group termination without tracking/protocol errors, and a full
stable native journal proving one bound empty-tools/reminders model request and
one conclusive cancellation during that model step. The versioned proof inspects at most 64 owner events and 16 MiB of owner-event
history, separately from the capture checkpoint and native journal bounds. These
observations do not settle remote usage or prove that all descendants ceased.

A complete JSON value assembled from nonterminal output fragments remains an
unsealed candidate. It is never staged or accepted by this path. A completed,
conflicting or ambiguous native terminal, any terminal-bearing torn prefix, or
an existing staged response/proposal blocks a new attempt and requires result
reconciliation. A visible `run.terminal.completed` prefix cut inside its text is
such a stop; treating that text as discardable metadata would be incorrect.

An eligible decision grants no invocation. A separately authorized explicit
`provider-successor` command, using the exact plan digest, operation key and
fresh output directory, can reserve at most one final successor. Reservation
precedes preflight; denial, setup failure or a crash consumes the slot. Repeating
the same operation only observes retained state. Another key, copied State,
restored database or changed scope cannot silently create a new slot. Original
claims, failed evidence and unknown prior exposure remain retained.

The successor path does not recover complete results. When terminal
completion is possible, the owner must first observe the exact bound session's
full native journal or another sealed complete response, with its source,
identity, hashes, completeness and original proposal limits checked. A full
journal showing completion cannot be reused as cancellation proof. Missing or
contradictory evidence is reported; raising a cap or approving another call does
not manufacture the missing facts. No fresh State or cosmetic request change is
a supported recovery mechanism.

## Recovering a sealed result after capture failure

A completed native terminal is a result-reconciliation case, not permission to
submit another attempt. The separate complete-result recovery route observes
the original failed Muse `/5` run and its pinned configuration without invoking
the provider or requiring a newly selected output profile. It does not change
the original run's failed status, capture, events, submission claim or unknown
usage and descendant observations.

The model-free plan requires a full, stable, bound native journal containing one
recognized configured request, one committed assistant response and one completed
terminal, in that order. The retained stream and any torn terminal text must
agree with that sealed response. Fragments alone are insufficient. Provider and
model observations must match the original configuration, and the response must
pass the original task's proposal, source, schema and sensitive-data checks.
An empty declared toolset does not prove absence of all unknown native activity.

A bound durable `session.end` event may close the journal after completion. It
must use the native session-end wrapper and carry only bounded passive metadata;
foreign identities, hidden model/tool/result activity, duplicate closure and any
record after closure are refused. Session closure does not establish remote
settlement, account provenance or complete descendant cessation.

Journal observation has separate local read ceilings of 64 MiB, 131,072 records
and 16 MiB per frame. Committed response wire text is capped at 4 MiB, while its
canonical proposal must still fit the original `/5` limit of at most 64 KiB.
These read bounds do not enlarge the failed submission's capture or proposal
allowance. Plans expose hashes, sizes and provenance rather than response text.

Inspect the decision without staging:

```text
code-sensei --state-dir EXISTING_STATE --json provider-result-recovery-plan muse --run-id FAILED_RUN
```

If the exact plan is eligible, an explicit local recovery operation can reserve
one separately recorded result observation and stage its proposed patch:

```text
code-sensei --state-dir EXISTING_STATE --json provider-result-recover muse --run-id FAILED_RUN --key RECOVERY_KEY --plan-digest PLAN_DIGEST --output FRESH_OUTPUT
```

This operation makes no inference request. It retains a private response and a
new bound snapshot for proposal validation; the copied original submission marker
prevents the snapshot from becoming a fresh provider task. Its exclusive anchor
also fences cancellation successors and copied or restored State. The same key
observes the existing recovery; another key cannot restage after a crash or
uncertain local outcome. Missing, changed, conflicting or incomplete evidence
refuses recovery. No automatic retry, application, acceptance or usage settlement
is performed. The proposed patch still needs independent review and tests before
manual application.


### Completed High successor with failed closing-metadata validation

A separate `muse-result-recovery-plan/2` dialect supports a failed `/2` run
created by the authenticated `interrupted-high` successor. It requires the
original Max record, claim, configuration, exclusive ladder and reservation,
the derived High configuration and task, and the consumed High claim. It never
changes either run's failure, cancellation flag, native invocation or accounting.

This narrow path requires root exit zero, observed group cleanup, a closed
byte-complete capture, and the historical guard failure at a `stream_succeeded`
status. The complete stream is replayed with the validated passive-success
facet schema; both capture and durable journal must show one completed model
task, with one configured request, one committed response, and a matching
completed terminal. Unknown schemas, extra tasks, conflicting identities,
malformed statuses, truncation and changed evidence refuse recovery. These
local observations do not prove remote settlement or escaped-descendant cessation.

Use the same `provider-result-recovery-plan` and `provider-result-recover`
commands above on the High run ID, in the same original State. Recovery stages
only a proposed patch, using the unchanged `/6` task's finite proposal cap (at
most one MiB). The retained raw capture remains bounded by its original 64 MiB,
131,072-record and 16 MiB-frame profile; journal read bounds are unchanged.
Recovery may hold two bounded capture images during stability checks, plus a
bounded parsed frame and response; these are not whole-process RSS guarantees.
No provider installation, binary execution, credential lookup, PID probe,
new controller submission, automatic patch application or acceptance is performed.
A repeated key observes the retained recovery; another key cannot restage it.
Outputs must remain outside both original Max and High evidence directories.


### Explicit Codex endpoint selection

Codex profile `configured-provider-profile/5` preserves profile `/4` limits and
requires `native_roots` plus a closed `route` object. Legacy profiles keep their
existing native routing; adding a route to them is rejected. Profile `/5` is
currently supported only for the pinned Codex CLI `0.163.0` (including its
fingerprinted Node launcher/native-binary closure).

For the existing ChatGPT account route, use:

```json
{
  "format": "codex-route/1",
  "backend": "native-chatgpt",
  "base_url": "https://chatgpt.com/backend-api/codex",
  "auth_mode": "existing-native-account"
}
```

For an already-configured Ollama Codex proxy, select backend
`existing-ollama-proxy` and its explicit canonical loopback URL, such as
`http://127.0.0.1:11434/api/codex/v1`. Only literal `127.0.0.1`, a port from 1 to
65535 and that exact path are supported. Credentials, aliases, query strings and
additional options are refused. This does not start, install or authenticate a
proxy. Select the existing proxy's model separately; endpoint selection does not
substitute a model.

The invocation sets per-run `model_provider="openai"` and `openai_base_url`.
The native route also sets the ancillary `chatgpt_base_url`. These are command
arguments, with no global settings writes, forced login, authentication commands,
new credentials or `--oss` substitution. Existing local context remains included;
`CODEX_HOME` may be explicitly bound through `native_roots`. The normal read-only
sandbox, approval policy and owned snapshot Git workspace remain in force.

The route digest is sealed into dispatch preparation, and the run records
`requested_route`. This records a requested endpoint, not verified account,
inference-origin, model, effective effort or account-wide spending proof. The
`existing-native-account` label is descriptive. Native refresh or ancillary
service traffic is not fully controlled by these overrides. New runtime versions
need their configuration semantics qualified before admission. Changing routes,
profiles or limits cannot refund a consumed task intent or replay a failed call.
Live qualification is separate from the offline route projection tests.

### Opt-in native schema transport

Muse configuration may explicitly add
`"response_contract": "json-schema-file-changes/1"` alongside the
`megabyte-proposal` capture profile. This creates configuration version
`local-muse-provider/7`; omitting the option preserves existing configuration
versions and their prompt, argv and response contracts. The finite deadline,
raw capture, record, frame and proposal limits do not grow with this option.

Version 7 passes a private, immutable `--output-schema` file to Meta. Its closed
response envelope contains `bundle_digest` and a `changes` array of objects with
`path` and `content` (text or null). Paths come from the selected task snapshot;
that selection does not distinguish read-only references from write targets.
The runner binds the schema and actual projected prompt hashes to its invocation
and run, rechecks the schema before gate release and after execution, and checks
both the native envelope and the normalized response against the same canonical
UTF-8 proposal limit. Array normalization changes only the container; it never
unescapes twice, repairs source text, or applies a patch. All ordinary proposal
validation and manual review remain required. A schema request is not evidence
that the provider honored it; success requires an observed, valid result.

New schema runs also stop locally when the observed lifecycle reports a model
failure, another model task, or a native retry. Observation and local termination
do not impose a hard provider-internal request cap or settle remote usage.

### Explicit retry after a malformed completed response

An operator can request a model-free plan with:

```sh
code-sensei --state-dir STATE provider-successor-plan muse \
  --predecessor FAILED_RUN --reason malformed-response
```

Use the returned digest with the corresponding `provider-successor` command and
an explicit operation key and new output directory. This is a single linked
submission, not result recovery or automatic retry. It is eligible only for an
original version-6 run that failed strict response parsing after a complete,
successfully closed local process. The retained full lifecycle must show one
completed model task without observed retries; delta text, completed terminal
text and the committed native journal response must agree. Only otherwise
complete JSON with invalid string escapes or literal control characters is
eligible. Usable JSON, truncated/conflicting output, unknown process closure,
changed evidence, previous results and previously reserved successors refuse.

The replacement keeps the original task, model, effort, account, context and all
finite budgets. Its only configuration amendment is opt-in schema transport;
the original configuration pointer, failed claim and evidence remain unchanged.
An exclusive retained anchor reserves the one slot before preflight. Repeating
its command observes the existing operation, including setup failures; copying
or restoring State cannot create another slot. The original completed terminal
is not cancellation proof. Native retries, escaped descendants and remote usage
remain observations or unknowns, and neither failed submission is refunded.
This path does not admit split tasks, oversized proposals or unrelated failures.

The malformed-response proof also decodes the known first-line native
`session_permission_transaction` frame. It verifies the raw-child checksum and
the definition, enforcement and resulting-snapshot content fingerprints using
the versioned native encodings. Both closed durable permission children join
the same consecutive sequence and unique-ID checks as the flat journal events.
Only the observed built-in read-only startup policy is supported; unknown frame
versions, later permission changes, embedded records, altered policy, incorrect
fingerprints and non-durable records refuse. These content hashes establish
record consistency, not vendor signatures or proof of OS containment. Legacy
result-recovery cohorts keep their original journal interpretation.

### Explicit retry after an oversized completed proposal

`provider-successor-plan muse --predecessor FAILED_RUN --reason proposal-limit`
plans one linked replacement of an original schema-transport `/7` run that
failed with `provider_proposal_too_large`. This version admits exactly a
32,768 to 131,072-byte canonical proposal amendment. It preserves the original
request, binary, account, model, effort, context, deadline, raw capture and record
limits. Keep the active original configuration unchanged; the successor stores
its derived configuration separately. The plan digest binds the original
configuration, amendment, rejected output hash and all retained evidence.

Admission requires complete closed raw capture, observed zero root exit and
group termination, one completed native model attempt without observed retries,
and matching delta, terminal and committed journal text. The original response
must be valid, scoped schema output above 32 KiB and within 128 KiB; it is only
inspected as evidence and is never staged or accepted by this operation. Partial,
malformed, oversized-beyond-target, conflicting, unknown-cleanup, already-staged
and successor results refuse. Original failed events, claims, usage uncertainty
and descendant uncertainty remain unchanged.

Explicitly execute the reviewed plan using the same State:

```sh
code-sensei --state-dir STATE provider-successor muse --reason proposal-limit \
  --predecessor FAILED_RUN --plan-digest EXACT_DIGEST --key UNIQUE_KEY \
  --output NEW_PRIVATE_OUTPUT
```

The exclusive anchor and reservation consume one slot before any preflight.
The same key only observes; another key, crash, copied State or further failure
cannot allocate another replacement. No automatic retry, cap growth, result
salvage, patch application or remote settlement is implied. Older clients reject
the new reason/reservation version; existing recovery cohorts retain their
original rules. A completed native terminal is completion evidence, not a remote
cancellation or account-usage guarantee.

### Muse transport prevention

Before a new Muse submission consumes its claim, Code Sensei performs one
unauthenticated HTTPS HEAD against the pinned Meta responses endpoint using the
same scrubbed environment as native execution. It sends no prompt or credentials,
follows no redirects, disables curl configuration, performs no retries and keeps
TLS verification enabled with a TLS 1.2 minimum. The macOS runtime uses the fixed
system executable `/usr/bin/curl`, with no PATH fallback. A missing or unstartable
probe blocks dispatch. The probe has a five-second network limit and a six-second
subprocess communication timeout. On timeout Python kills and waits for the direct
child. Process creation and reaping are not an absolute six-second wall-clock
guarantee, and this is not whole-process-group or descendant-cessation evidence.
A failed probe records a blocked, not-sent run with zero controller submissions
and no provider claim.

This is only a reachability check, not proof of authentication, model availability,
quota, or future inference success. Even HTTP 200 does not validate response body
content or prove that an authenticated POST will work; bodies are discarded.
Local context inspection remains network-free.
Previously consumed claims and unknown usage/descendant effects remain unchanged;
this check does not authorize replay or add a transport-failure successor.

The probe retains a bounded `connectivity.json` receipt for success and failure;
blocked transport events retain the same observation. Local launch failures,
timeouts, connection failures and unsupported HTTP responses have distinct codes.
If the receipt cannot be written, `provider_transport_evidence_unavailable` blocks
dispatch and carries the sanitized observation with `evidence_retained: false`
into the blocked event when storage permits. It preserves the observed transport
outcome without exposing filesystem error text; it cannot promise durable evidence
when all storage writes fail.
Only HTTP 200, 401 and 405 pass the conservative endpoint check. Other responses,
including 403 and 429, retain their status and block without claiming that the
network is unreachable. This may conservatively reject a route whose authenticated
POST would work; no response is permission to bypass the existing route or guards.
