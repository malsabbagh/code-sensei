# Bind one direct repair request to the configured provider owner

Status: proposed.

## Context

A review client needs to recover a single proposal after a crash or a lost
acknowledgement. Identical patch bytes can belong to different reviews, PRs,
actors, policies or independent checks. Manager handoffs have a separate
subject and a separate approval protocol. The unkeyed Muse path cannot
supply this recovery contract.

## Decision

Add a direct subject to the [configured provider owner](0026-configured-provider-owner.md).
The trusted host chooses an existing private State, the installed executable
and a clean checkout. ReviewSensei owns finding admission, policy and actor
checks. It passes one closed document to the installed CodeSensei CLI.
The two CLIs share a data format and can be installed independently. Neither
Manager nor ReviewSensei is imported to prepare or recover a proposal.

Bind the stable operation key to the original request digest, frozen plan,
configured profile, native payload, managed output and preallocated run UUID.
Insert the direct subject and native reservation in one SQLite transaction.
The private subject binds that reservation's digest, State UUID and original
source location. Its presence also fences a missing reservation. The native
claim still consumes one controller submission. Existing Manager and unbound
keys keep their original shape and cannot acquire a direct subject later.

Recheck the observed head, tree, merge base, diff, files and expiration before
launch. Keep all original provider supervision, cancellation, capture and
manual application rules. Recover using the keyed read operation and the
original profile, even if another profile is now selected. Revalidate the
private proposal bytes against native events, capture, claim, plan, response
and artifact identity. Deletion requires planning. The caller can request a
fresh private copy after validation. An expired request cannot export a patch.

## Consequences

The [operator procedure](../autofix.md) describes the wire format,
failure outcomes and data exposure. A proposal grants no check result,
application, review or publishing authority. The single-user local trust
boundary remains in force. A same-user attacker or replacement State cannot
be authenticated by content hashes alone. A separate host must establish
durable ownership and isolation before unattended use.

No SQL migration or legacy record rewrite is required. Older owners reject
the extra direct field during native lookup. To roll back, disable new direct
requests and keep a compatible reader with the original State, output,
credentials boundary and holds. Never remove an unresolved reservation or
recreate State to obtain another submission.
