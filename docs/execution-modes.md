# Execution Modes and Session Sharing

Implements the runtime contracts and verification suite for
[ADR 0027](adr/0027-execution-modes-and-session-sharing.md) and
[issue #30](https://github.com/malsabbagh/code-sensei/issues/30).

## Backends and Defaults

| Capability | Module | Default | Support tier |
| --- | --- | --- | --- |
| Direct local CLI | `code_sensei.execution_modes` | On (`direct-local`) | Experimental default |
| Local Docker | `code_sensei.docker_backend` | Off (`local-docker`) | Experimental opt-in |
| Remote Docker | `code_sensei.remote_backend` | Off (`remote-docker`) | Contract and isolated multi-job harness |
| Session sharing | `code_sensei.session_sharing` | Off | Explicit grant + hash/revocation ledger |

Read-only capability inspection is available via:

```sh
code-sensei --json execution-modes
```

Every emitted receipt preserves `delivery_authorized: false`,
`publication: null`, and `fabricated_passes: 0`. Automatic fallback between
backends, CLIs, models, accounts, or billing routes is disabled.

## Lifecycle Guarantees

`LifecycleOutcome` keeps four facts strictly distinct:

- `direct_child_exit` (`exited_zero`, `exited_nonzero`, `signaled`,
  `not_started`, `unknown`)
- `process_group_cessation` (`confirmed`, `unconfirmed`, `not_applicable`,
  `unknown`)
- `descendant_cessation` (`confirmed`, `unconfirmed`, `not_applicable`,
  `unknown`)
- `remote_provider_settlement` (`settled`, `unsettled`, `not_applicable`,
  `unknown`)

On **Linux**, `code_sensei._linux_lifetime` enables `PR_SET_CHILD_SUBREAPER`
and `PR_SET_DUMPABLE=0`, reaps exited descendants, and uses `ECHILD` as the
kernel cessation proof. Surviving adopted descendants honestly return
`descendants_stopped: false` (exit code `125`) and hold the workspace lease.

On **Darwin**, XNU `kqueue` reports `NOTE_FORK` without child PIDs and rejects
`NOTE_TRACK`. When a direct local CLI forks, `descendant_cessation` is honestly
reported as `"unknown"`, `lease_held` is `true`, `workspace_reusable` is
`false`, and `replay_allowed` is `false`. Subsequent attempts to reuse the
held `WorkspaceLease` refuse pre-launch with `execution_cessation_unknown`.

## Typed Pre-Effect Refusals

- `execution_backend_invalid`: unknown backend, mutable image tag, or bad input
  manifest / digest mismatch.
- `execution_cli_incompatible`: unrecognized or out-of-range CLI version.
- `execution_native_continuation_unsupported`: cross-CLI or mismatched-version
  native continuation, or `native_session` payload inside a sanitized handoff.
- `execution_auth_missing`: missing, expired, revoked, wrong-scope,
  wrong-image, or host-copying container/remote auth grant.
- `execution_destination_unapproved`: missing or unapproved remote host or
  sharing destination.
- `execution_isolation_unavailable`: unavailable Docker daemon, forbidden host
  home / credential / socket mount, concurrent session ownership collision, or
  cross-job / controller-state access attempt.
- `execution_cessation_unknown`: attempt to replay or reuse a workspace whose
  prior descendant cessation is unknown.
- `execution_sharing_unauthorized`: session sharing disabled by default,
  missing/expired/revoked grant, owner mismatch, unrequested payload, or
  attempts to grant `credential_sharing`, `tool_approval`, or
  `publication_authority`.
- `execution_silent_fallback_refused`: requested automatic backend fallback.
- `execution_secret_detected`: forbidden host credential env binding or
  sensitive material detected in command/content.

## Verification Evidence

### Local test suite (Darwin arm64, Python 3.14.6)

Command run (with real local Docker enabled):

```sh
PYTHONPATH=src CODESENSEI_TEST_REAL_DOCKER=1 python3 -m unittest \
  tests.test_execution_modes \
  tests.test_docker_backend \
  tests.test_session_sharing \
  tests.test_remote_backend -v
```

Result: **25/25 tests passed** (`0.998s`).

### Real Docker `29.6.2 linux/arm64` (`linux/aarch64`)

- Engine: Docker Engine `29.6.2` (`linux/arm64`, Docker Desktop `4.85.0`).
- Pinned image digest:
  `python@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704`.
- Hardened run (`--rm --init --network none --cap-drop ALL --security-opt
  no-new-privileges --read-only --pids-limit 64`, allowlisted staging only, no
  host home/credentials/sockets): exited `0`, `cleanup_confirmed: true`,
  `host_credentials_copied: false`, `delivery_authorized: false`.
- Real Linux `PR_SET_CHILD_SUBREAPER` proof inside the container via
  `src/code_sensei/_linux_lifetime.py`:
  - Surviving forked grandchild (`os.fork()`, parent exits immediately, child
    sleeps `0.25s`): `dispatch_state: "started"`, `root_exit_code: 0`,
    `descendants_stopped: false`, wrapper exit `125`.
  - Exited/reaped forked grandchild (`os.fork()`, waited before root exit):
    `dispatch_state: "started"`, `root_exit_code: 0`,
    `descendants_stopped: true`, wrapper exit `0`.
- Live Docker tests are gated behind `CODESENSEI_TEST_REAL_DOCKER=1` so hosted
  CI runners without Docker remain green without false failures.

### Honest Remaining Gaps

- **Darwin native-fork lifecycle gap:** direct macOS processes that fork
  cannot yet be proven ceased under `darwin-kqueue-no-fork`; they remain
  explicitly quarantined with `descendant_cessation: "unknown"`.
- **Live remote Docker host:** issue #30 does not authorize remote
  infrastructure deployment or remote credential grants; `remote_backend.py`
  implements the admission contract and parallel multi-job isolation harness
  only (`live_remote_deployment: false`).
- **Session sharing revocation:** revocation blocks subsequent authorized
  access via the hash/revocation ledger and explicitly discloses that it does
  not retract copies already delivered to an authorized destination.
