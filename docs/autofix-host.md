# Exercise preview recovery across two job processes

`autofix-host` is an installed, synthetic qualification command. Live hosted
execution is disabled. The normal [local proposal](autofix.md) and
[independent checks](autofix-verification.md) retain their existing setup.

## Trusted boundary

Keep one operator-owned controller on local storage. Only the controller
opens its dedicated SQLite State, private receipt directory and enrolled
service. A real runner must never receive those directories or a shell as
that account. Here separate local client processes stand in for two job
deliveries at this boundary. They exercise recovery without provisioning
infrastructure, establishing GitHub identity or using live credentials.

Source and oracle checks run before reserving State. Registration then
takes an immediate SQLite write transaction and checks the dedicated
State and enrolled runtime again before it creates either directory.
If another client already registered or wrote unrelated settings, the
later client leaves the original State and controller intact.

| Evidence | Supported fixture |
| --- | --- |
| Controller | Single operator on Darwin or Linux, private local storage, fresh lease per registration |
| Installation | Installed CodeSensei package version and hash of its checked payload, recorded Python version and platform |
| Generation | Byte-pinned [synthetic process](../tests/fixtures/autofix/host_provider.py), configured `codex` protocol, `synthetic-model`, high effort, `native-only` |
| Destination | Local inert process with no home or credential source and no model or remote API |
| Verification | Frozen JSON scalar check plus a regression check, disposable Git tree, no PR or model-selected executable |
| Publication | Unavailable. A passing check conveys no acceptance, approval, signature, DCO or publishing authority |

Use an installed virtual environment with its own Python and sibling
`code-sensei` launcher. The qualification tests use that exact pair and
never search the caller's PATH for a different installed CLI.

The process environment contains the system executable path and C locale.
At enrollment and immediately before generation the controller starts the
same isolated Python interpreter with those settings. The probe resolves one
package directory without importing CodeSensei. It compares the paths and
SHA-256 hashes of `__init__.py`, `__main__.py`, `cli.py` and `autofix_host.py`
with the files the controller verified against the installed wheel. Missing
files, a different installation or a changed entry point stop the operation.
The trusted operator must keep the interpreter and installation stable from
the check through execution. No activation variables are forwarded.
The test plants unusable canaries for provider, GitHub, OIDC, home and cache
variables and requires the inert process to observe none. This demonstrates
the environment boundary of the fixture. No OS containment or egress guarantee
for arbitrary code follows. An unrecognized binary, missing data-only oracle
or unsupported route refuses. Do not copy an operator's home, session,
catalog or credentials to a runner.

## Enroll one frozen case

Start with a fresh private temporary directory and the installed CLI.
The [fixture helper](../tests/fixtures/autofix/host_fixture.py) exposes
`prepare(root, cli)`. It builds a synthetic Git repository, configures the
inert executable in dedicated State, and returns paths for the following
commands. The fixture declares mode `100644` for `rules.json`. A file created
as `0600` under a restrictive creation mask fails the exact mode check before
generation. Keep the private directory and State permissions intact.
The [installed tests](../tests/test_autofix_host.py) show the
full invocation and verification. Run them from the matching source checkout
using the interpreter of the installed wheel.

```sh
python -m unittest discover -s tests -p test_autofix_host.py -v
```

The trusted operator supplies absolute paths and a dedicated State with
only the pinned provider configuration. The controller and Review
service directories must be absent under existing private parents outside
State and the source repository. The case is a
[`sensei.autofix-request/1` document](../tests/fixtures/autofix/request.json)
with `source_id`, `source_sha256` and `operation_key` omitted. Keep
`source_kind`, the actor and every other field frozen. Use `expires_at` as
the maximum authorized expiry. The event can shorten this interval.

```sh
code-sensei --state-dir "$STATE" autofix-host register --fixture \
  --controller "$CONTROLLER" --review-service "$SERVICE" \
  --case "$CASE" --repository "$CHECKOUT" --oracle "$ORACLE" --json
code-sensei --state-dir "$STATE" autofix-host capabilities \
  --controller "$CONTROLLER" --json
```

Registration generates an owner-only controller key and a distinct
domain-separated Review key for this fixture. Store both locally. Only
the trusted co-located Review service, after its own admission checks, may
authorize an actual event. Never expose this command or its key directory
to an untrusted job. Keep the request and admission proof private.

```sh
code-sensei --state-dir "$STATE" autofix-host authorize \
  --controller "$CONTROLLER" --review-service "$SERVICE" \
  --request "$REQUEST" --admission-output "$ADMISSION" --json
```

The controller acquires the State write transaction before staging the first
request. It checks the expiry, lease, keys and competing reservations after
the wait. It reopens the staged request and checks both authorities before
committing the binding. Only a matching pair of committed witnesses can
authorize proof export. A lost copy does not release the case.
When both stores confirm the binding, repeat the exact request with the
original expiry and an absent private output path. Another event or a
changed expiry cannot replace that request. If the staged request lacks
either witness, preserve it and investigate without retrying.
Expired, unsigned, altered, fork or mismatched subjects stop before generation.

## Dispatch and recover

The controller uses this fixed command with its own trusted paths. A job
provides an authenticated delivery. No caller-supplied command, executable
or output location travels inside the request.

```sh
preview_step() {
  code-sensei --state-dir "$STATE" autofix-host "$1" \
    --controller "$CONTROLLER" --request "$REQUEST" --admission "$ADMISSION" --json
}
preview_step baseline
# Continue only for reproduced with matched evidence.
preview_step propose
# From another process, including after a lost acknowledgement.
preview_step read
# Continue only after observing proposal_ready for the same operation.
preview_step verify
```

Use `--read-only` with baseline or verify to require a prior observation.
Both prerequisites of verification are always read-only. After resolving
each intent, the controller checks the lease and the original request
binding again before observing the native operation. It repeats these
checks after waiting to record a receipt and before returning evidence,
including historical reads. Each job presents
the original request and admission, including for `read`. That command
returns only the signed observation. Exporting private patch bytes also
requires the enrolled Review service and an explicit output path.

The controller holds its exclusive lease through generation and records
the proposal intent before starting the child. A concurrent read
returns `autofix_host_busy` while the controller owns that lease.
Immediately before launch the controller checks the enrolled runtime
again. A mismatch leaves the intent in place and starts no child.
The child reserves the native operation and its direct subject in one
SQLite transaction. This fixture admits only `configured-provider-profile/1`.
Its controller timeout adds 120 seconds for startup and cleanup to the
profile's attempt limit. A later profile needs separate timing qualification.
A nonzero exit or a timeout alone cannot release an intent.
If the child disappears at either boundary, a later delivery can only
observe the original operation. Never clear the intent to retry.

Each successful command returns the original versioned `data` and an
authenticated `extensions["code-sensei:autofix-host-v1"]` reference.
The envelope can describe a hold or failed verification. Check its status.
An unobserved submission remains held. On contention or cancellation inspect
the existing native operation. Use the original revision-bound cancellation
procedure in [configured providers](configured-providers.md). Never change
keys, workspaces, State, accounts or models to obtain another submission.

The enrolled Review service compares the expected controller UUID, phase,
operation key, complete request SHA-256 and SHA-256 of the entire canonical
`data` object including its digest. Verify the lowercase HMAC-SHA256 in
`mac_sha256` with the 32-byte private `admission.key` using the ASCII prefix
`code-sensei:autofix-host-response/1`, a single NUL byte, then the canonical
reference omitting only `mac_sha256`. Require `qualification=synthetic`,
`live_enabled=false`, `accepted=false` and `workspace_reusable=false`.
A digest alone is insufficient. Never forward this key to generation,
verification, a runner or a publisher.

Only the co-located trusted Review service can request a private patch copy.
Select an absent file in an existing private directory outside the source,
controller, service and State. The controller reopens the native evidence
and original checkout before creating the 0400 file. No bytes are printed.

```sh
code-sensei --state-dir "$STATE" autofix-host read \
  --controller "$CONTROLLER" --request "$REQUEST" --admission "$ADMISSION" \
  --review-service "$SERVICE" --patch-output "$PRIVATE_PATCH" --json
```

The trusted controller can reopen the baseline, native proposal and tested
tree with `autofix_host.verified_evidence`. A separate publisher would need
its own authenticated handoff, live approval, current head and independently
qualified route. This experiment grants no such authority.

## Revoke and preserve evidence

Stop new deliveries. If a job owns the controller, observe it and use its
native cancellation procedure when authorized. Then revoke access.

```sh
code-sensei --state-dir "$STATE" autofix-host revoke --controller "$CONTROLLER" --json
```

Revocation and expiry stop new work and exports. Repeating a confirmed
revocation on the original controller is safe. A missing registered
controller leaves revocation unconfirmed. Preserve both stores,
locks, original package, native captures, charge records and check receipts.
A stale lease, one-sided restore, missing record, changed artifact or missing
State is an incident. Stop the caller, restrict access and investigate the
original owner. Never recreate a missing half, reset an intent or substitute
an Actions artifact. Remove disposable job copies after inspection under
operator retention policy. Retain unresolved charges indefinitely, including
after expiry. Never reuse the generation workspace. Unknown process
cessation or remote settlement remains unknown. See
[ADR0030](adr/0030-autofix-host.md) for rollback and the remaining hosted gates.
