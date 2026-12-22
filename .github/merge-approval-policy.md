# Pull-request approval policy

The intended policy separates two independent decisions on the exact commit currently proposed for `main`:

| GitHub PR author | Required approvals |
| --- | --- |
| `@malsabbagh` | Native ReviewSensei App approval. No self-review. |
| Anyone else, including bots | Native ReviewSensei App approval **and** a native approval from `@malsabbagh`. |

Passing all required CI is a separate condition in both rows. New commits need fresh evidence. A comment, review request, approval on an older commit, another collaborator’s approval, or a green check without the App’s native approval does not stand in for either required reviewer.

## Read back a candidate

From a trusted checkout, run `python3 tools/verify_merge_approvals.py --repo malsabbagh/code-sensei --pr NUMBER --head FULL_SHA` using a read-only GitHub identity. Use the pull-request head SHA, not a merge preview or base SHA. Run the fixture suite with `python -I -m unittest discover -s tools -p test_verify_merge_approvals.py -v`.

A successful read considers each required reviewer separately. Conflicting decisions from the same reviewer at the latest submission timestamp are ambiguous and hold until a later decision. Missing, unreadable or malformed GitHub evidence also yields `HOLD` (exit 1); this is not an approval. The command makes up to four sequential `gh api` invocations, each with a 45-second timeout (including pagination).

This command is a point-in-time preflight: it re-reads the PR's open/draft, base, head and author fields before returning, but GitHub does not lock reviews while the CLI reads them. Later reviews and dismissals require a new evaluation; do not cache or use its success to authorize a merge. Its exit status **is not** a hosted merge gate. A green fixture CI job proves the checker’s behavior on those cases, not approvals on the candidate. The [CODEOWNERS file](../CODEOWNERS) requests the human owner's review; it is not conditional merge enforcement on its own.

## Requirements before enabling enforcement

The repository must require an exact-head result from a trusted producer outside the candidate’s control, in addition to ordinary CI. Verify the owner- and contributor-authored cases separately, including after a new push and after review dismissal. A source change, a skipped event job, an arbitrary approving-review count, or an admin-only merge is not proof that the policy is enforced. The [owner-authored reference PR](https://github.com/malsabbagh/review-sensei/pull/784) merged under the source rules with just the App’s approval; a [Dependabot reference PR](https://github.com/malsabbagh/review-sensei/pull/766) had both approvals. Verify both paths on real PRs in this repository without bypass before treating the policy as enforced. Forks without a supported native ReviewSensei review stay blocked; there is no fork-execution or token-policy change here.
