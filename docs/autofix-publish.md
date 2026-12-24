# Publish one verified repair to an existing branch

This command is separate from the draft-PR publisher and from ordinary
[manual proposals](autofix.md). It is disabled without an independently
provisioned publisher controller. The implementation has synthetic coverage
only. No hosted account, live deployment or signing environment is qualified
by these tests. There is no enrollment command or automatic credential search.

## Separate the roles

1. The review owner verifies the live finding, exact preview, actor and
   authorization policy. After inspection, a fresh human confirmation can
   authorize the exact proposal record and expected head. A raw patch hash,
   a proposed change or a request for review supplies no write authority.
2. The evidence owner calls `autofix_publish_evidence.export_verified` in
   the original Code environment. It reopens the
   [independent verifier](autofix-verification.md), proposal artifacts and
   tested tree. It signs only the changed file contents and their binding.
   It has no publisher credential. The hosted fixture exports synthetic
   evidence only. An unavailable or unqualified hosted owner cannot produce
   a live publication grant.
3. A dedicated controller owns the private publisher State, an independent
   create-once directory for operation records, build and policy pins, and
   fresh authorization observations. It has no provider configuration,
   checkout, PR-defined commands, tests, shared development home or App
   credential. The publishing process consumes data, never a checkout.
4. A separate read-only observer checks the current review, required CI,
   QA and push trigger. None of those gates is supplied by a publication
   receipt. The publisher cannot approve, dismiss, merge or resolve a thread.

## Operator handoff

Only an authorized operator who has inspected the exact proposal may use
the explicit apply interface. The publisher must have separate authority
already. Use the original private files and an existing, absolute State
path. No secret or path to a credential belongs on this command line.

```sh
code-sensei --state-dir "$PUBLISHER_STATE" autofix-publish apply --json \
  --authorization "$CONFIRMATION" --proposal "$SEALED_PREVIEW" --push
```

Use the following command after an interruption or lost response. It can
record a recovered receipt locally. It cannot submit a branch update.

```sh
code-sensei --state-dir "$PUBLISHER_STATE" autofix-publish read --json \
  --authorization "$CONFIRMATION" --proposal "$SEALED_PREVIEW"
```

Inspect the envelope and `data.status`. A confirmed receipt records one
verified commit. The separate `current` flag says whether the latest
observed head is still that commit. If the branch has moved, follow the
new head independently. A refused result means admission failed. A held
result means the operation or its effect could not be proved. A discrepant
result means a remote observation failed the commit checks. Preserve these
records, stop further writes and have the authorized owner reconcile the
branch. Do not force, amend, reset State or infer that a timeout failed.

The publisher checks for current provider profiles and retained provider
records when it opens State, reloads the profile or opens the receiver.
A detected change stops a pending send. Keep the State directory private
to the publisher and preserve any outstanding operation for reconciliation.

GitHub acknowledgements bind the returned commit ID to the operation's
client mutation ID. When an acknowledgement is lost, recovery requires
a unique, exact operation trailer in reachable history and a complete
commit match. A copied trailer without the sole expected parent leaves the
operation held. If the receiver acknowledged that specific commit ID,
a wrong parent is a recorded discrepancy. The local receiver also needs
the commit ID and the full operation key in the corresponding reflog
subject. Never shorten the key or retry a write after a missing response.
Changing the enrolled signer changes the publisher profile and blocks
unsettled recovery. A signature on an unrelated commit does not qualify
the operation. Preserve the original profile and evidence for readback.

## Private contract

Use compact, key-sorted UTF-8 JSON without ASCII escapes. Reject duplicate
keys, floats and unknown fields. The digest of a proposal is SHA-256 of
its complete `sensei.autofix-proposal/1` body. Verify its existing
`reviewsensei:autofix-proposal:v1` HMAC and independently issued evidence.
The confirmation is exactly `{body, mac_sha256}`. Its HMAC-SHA256 covers
`reviewsensei:autofix-publish:v1`, a zero byte and the canonical body.
Use independent raw 32–64 byte keys for the proposal, confirmation, Code
evidence, current grant and publisher receipt. Keep all key files out of
review, models, tests and PR artifacts.

The closed confirmation body carries `schema` equal to
`sensei.autofix-publish/1`, `operation_key`, `proposal_digest`,
`request_sha256`, `verification_digest`, `repository`, `repository_id`,
`pull_request`, `head_ref`, `expected_head_sha`, `tree_sha`, sorted
`changed_paths`, `policy_sha256`, `actor_id`, `source_kind`, `source_id`,
`source_sha256`, `confirmed_at`, `expires_at`, `route` and `push` equal to
true. Use Unix seconds. Explicit confirmation requires a new event digest.
CLI source IDs are null. Issue comments require the hosted route and a
positive ID distinct from the preview comment. Derive the publication key from the canonical object containing
only `schema` and `proposal_digest`. Another human, comment or invocation
cannot create a second operation for that proposal.

The private controller checks its State UUID and the approved build,
repository, role, policy and credential bindings. A separately authenticated
grant binds the exact confirmation digest and controller profile, current
permissions, unedited source, open same-repository PR, active finding,
branch restrictions, current base and original head. The hosted preflight
also compares the live base and default branch names with the grant, even
when the base commit is unchanged. The grant must be within both
its expiration and the enrolled observation age. Revoke by disabling the
profile, withdrawing the live grant or revoking the credential. Never delete
the external operation marker or any unresolved private evidence.

A `sensei.autofix-publication/1` receipt has a canonical body digest and
a separate HMAC over `codesensei:autofix-publication:v1`, a zero byte and
the body. It records the original and resulting identities, tested tree,
request, actor, publisher, author, committer, signature, DCO, any linked
co-author, Code's implementation role, qualification and observation time.
Never publish the private proposal, proof, raw responses or credentials.

## Route limitations

The GitHub.com path uses only the explicitly provisioned expiring
single-repository fine-grained PAT of an eligible author or maintainer.
The profile pins the credential digest, subject, Contents write, metadata
and pull-request read, scope, approval and expiry. It verifies the actual
account and reads current permissions and target restrictions before using
[createCommitOnBranch](https://docs.github.com/en/graphql/reference/commits#createcommitonbranch)
once with `expectedHeadOid`. All changed files travel in that one request.
Only existing regular mode 100644 files are eligible on this path.
[Fine-grained token limitations](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#fine-grained-personal-access-tokens-limitations)
include outside collaborators and the Checks API. Require independent
provisioning evidence for token type, scope and expiration. The transport
cannot establish those facts from the account endpoint. Never substitute
a classic token, workflow token or broader ReviewSensei App grant.

The local receiver path works only at the explicitly trusted **bare
destination** with independently current PR and access observations. It
uses the enrolled user's existing Git identity and a qualified signing
setup when required. A temporary index reconstructs the exact tested tree.
[Git update-ref](https://git-scm.com/docs/git-update-ref) compares the
nonzero original head at the destination under its ref lock. A missing or
moved branch cannot be recreated by this operation. An ordinary network Git
remote is unsupported. Updating a local mirror cannot establish a GitHub
write. Local co-author linkage is unavailable.

GitHub sets the author from the credential and controls the committer.
Recheck actual identities, sole parent, tree, message and signature. A
[commit sign-off](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/managing-the-commit-signoff-policy-for-your-repository)
is a separate certification. Only a separately authorized, exact sign-off
trailer bound to this confirmation may be included. Co-authorship requires
a verified account, an owner-approved exact trailer and confirmed account
linkage on readback. No identity or address is assumed. Preserve any
post-write discrepancy for the owner without rewriting history.

See [ADR0031](adr/0031-autofix-publish.md) for ownership and recovery.

## Proposed delegated mode

The [separate delegation decision](adr/0031-autofix-publish.md) is pending.
Ordinary explicit apply still requires inspection. Existing installations
do not acquire the new role. The operator must independently validate the
accepted design, exact owner consent and prior explicit-apply qualification
for the enrolled publisher and builds. A test receipt carries no live grant.

The delegated handoff uses schema `sensei.autofix-publish-delegated/1` and
the domain `reviewsensei:autofix-publish-delegated:v1` followed by a zero
byte. It adds `delegation_sha256` and `qualification_sha256`. Its source is
`delegated_issue_comment` with the same actor, comment ID and event digest
as the original request. Its operation key still uses the explicit schema
and proposal digest. Both modes share one durable publication claim.

In addition to the ordinary independent controls, require a private
`delegation.key` distinct from all existing role keys and a private
`delegation.json`. The grant owner uses the existing `grant.key` with
the domain `codesensei:autofix-delegation-policy:v1` and a zero byte.
Its body includes the following exact fields.

- `schema` is `sensei.autofix-delegation-policy/1`. Require `enabled` true,
  numeric `actor_id`, Unix `expires_at` and the current `profile_sha256`.
- `owner_opt_in_sha256`, `accepted_design_sha256` and
  `qualification_sha256` select three separate approved records.
  `executable_sha256` pins the authorized launcher.

Use `delegation.key` for the initial instruction and delegated authorization
under their separate domains. Independently authenticate the proposal with
`proposal.key` and match the request's actor, source ID and event digest
to the delegated authorization. Reconstruct the initial instruction using
that complete request and the installed controller profile. Match all
approvals, permitted effects and the delegation digest before reading the
current grant. The grant binds the new authorization and rechecked human
permission.
Its `previewed_at` must be null for delegated publication. Never invent a
manual inspection, sign-off or verified attribution. Withdrawing delegation
stops pending writes. Preserve the original role key and private ledger to
read back an already attempted operation. Recovery checks the authenticated
intent, send record and any existing receipt. It never reopens a replacement
grant to qualify an earlier send or to permit a second one.
