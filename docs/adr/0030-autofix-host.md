# Keep one durable owner across preview jobs

Status: proposed. Live hosted admission is disabled.

## Context

The [direct operation](0028-autofix-operation.md) and
[independent checks](0029-autofix-verification.md) rely on private local
State. A second runner cannot determine whether the first submitted work
from an empty directory, an Actions cache, a comment or a patch digest.
The [execution modes](../execution-modes.md) also distinguish process exit,
owned descendant cessation, remote settlement and permission to reuse a
workspace.

## Decision

Exercise a dedicated controller on one trusted OS account with local storage.
Separate job processes deliver a request to that owner. Each job can have a
different working directory, home and lifetime. They cannot select a model,
workspace, source, oracle or new State through their input. The controller
uses one explicitly registered case, a private local State, a separate
owner-only directory, a service enrollment for trusted Review and an
installed package. Both stores retain the same authenticated registration.
The physical identities of the controller, State directory, database and
lease, the State UUID and the lease's random content bind the enrollment.

The operator pins the repository and PR, actor, source kind, finding,
original review, head, tree, file identities, behavior, oracle, profile,
policy revision and latest expiry before the actual event. The first
authenticated event fills in the source ID and digest and binds the entire
request and stable operation key. Overlapping clients encounter an exclusive
nonblocking lock. Before a baseline observation, generation or verification,
write a signed phase intent to both stores. The intent includes the digest
of the preceding evidence. A crash between the two writes leaves a conflict
requiring investigation. No timeout, missing acknowledgement, stale lease or
unobserved result grants another attempt.

Use the installed [configured provider owner](0026-configured-provider-owner.md)
in a child with an explicit minimal environment, no inherited home, credentials
or privileged handles. Only the pinned synthetic script is eligible. The
controller can recover its native proposal through a read-only lookup.
The verifier reconstructs a separate Git tree and checks data. It runs no
candidate code. No stage reuses the generation workspace, accepts a finding,
changes a PR or holds branch-writer authority.

## Consequences

The [operator procedure](../autofix-host.md) defines the private service,
receipt verification, revocation, retention and incident response. The
supported experiment is local, credential-free and synthetic. The backend
has no network listener and no authorization for untrusted users to run
commands as the controller account. Physical identities and local MACs
cannot defend against compromise of that account or a coordinated rollback
of the whole trusted machine. A real deployment needs a separately approved
authenticated runner-to-controller service, independent rollback protection,
qualified isolation, approved credential identity and destination, and
observations from separate real hosted jobs. Registration without the
fixture flag refuses.

Keep existing State formats and direct commands intact. The dedicated
fixture State must stay separate from personal or live State. Roll back by
revoking the controller and disabling its callers. Retain its original
private stores, admission and verification records, native artifacts and
consumed claims. Never copy a live SQLite file into a fresh job, use network
storage for SQLite, or rebuild a missing controller to retry an operation.
