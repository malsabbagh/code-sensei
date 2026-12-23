# Append one independently verified repair under exact branch authority

Status: proposed.

## Context

The configured provider owns a private proposal and the verifier observes
a candidate tree. Neither can authorize a branch update. An existing PR
branch can advance or disappear between an explicit confirmation and a
write. The draft-PR publisher has different targets and permissions.

## Decision

Keep a separate [publication interface](../autofix-publish.md), State,
credential and durable operation ledger. Bind the exact authenticated
preview and fresh approval to a single-repository role and signed current
grant. Obtain postimages from the evidence owner through a separate key.
Never pass a credential to the provider, checkout, candidate or reviewer.
Read the hosted viewer and PR permissions independently. Use an atomic
expected-parent mutation or an enrolled bare destination with a conditional
Git ref update. Local mirrors, force pushes and creating a branch or PR are
outside the operation.

The unique proposal-derived SQLite claim covers competing comments and CLI
deliveries. Store the signed intent and an exclusive external marker, then
the send reservation before any possible mutation. The receiver compares
the original head atomically. A timeout retains the reservation. A later
delivery may read the current head, the acknowledged commit or up to 64
history entries. Require the complete operation marker, exact message,
sole parent, tested tree, authenticated actor, author, committer, signature,
sign-off and co-author linkage. Recovery without an acknowledgement
requires GitHub-verified signing or a trusted local receiver reflog entry.
Ambiguous or unreachable history remains held. Never retry automatically.

Persist a separate signed immutable publication receipt. Report current
head currency independently. Keep post-write discrepancies in the audit
record. The reader of review and CI is a separate role. No schema change
to existing draft publication or conventional manual proposals is needed.

## Consequences

Only an independently trusted control installation can authorize use.
The OS owner, role keys and external create-once ledger must remain
protected and separate from the generation host. Losing both State and
the ledger is an incident requiring external reconciliation. A restored
cache or matching patch digest cannot replace them. Neither the synthetic
GitHub transport nor the disposable bare receiver qualifies a live route.
Disable the profile and revoke outstanding grants to roll back. Preserve
all reservations, readback and evidence until effects have been resolved.

## Proposed amendment for delegated PR repairs

[ReviewSensei #824](https://github.com/malsabbagh/review-sensei/issues/824)
proposes a distinct initial human delegation. It remains disabled without
a new role key, signed owner policy, accepted decision and prior qualified
explicit application. The grant owner authenticates the private policy
with the existing grant key under a separate policy domain. The new
delegation key authenticates the initial instruction and the delegated
authorization under two distinct domains. The independently sealed
proposal binds the original PR conversation comment, approved actor and
complete request. Check these bindings, permitted effects and qualified runtime.
Recompute the original delegation before sending. A delegated grant must
have a null inspection time. Keep the original explicit confirmation and
manual proposal rules unchanged.

Use the same proposal-based writer and receipt, including the original
authorization digest and a distinct delegated source. A change of mode
cannot create another writer. Retain the reader and role key while disabling
new delegations. Exercise synthetic policy withdrawal, receipt recovery,
source changes and cross-mode redelivery before any separate live decision.
