# Independently verify one retained repair against a frozen check

Status: proposed.

## Context

The [direct adapter](0028-autofix-operation.md) can authenticate one configured
owner's proposal. A proposal says nothing about the observed defect, whether
a regression remains or which tree an independent check examined. The ordinary
committed candidate record assumes an existing commit. A preview must leave the
user's checkout untouched and grant no new authority.

## Decision

Add [baseline and candidate verification](../autofix-verification.md) to the
trusted local facade. Record a unique intent in private SQLite State before
each observation. Check for an existing provider reservation or direct
subject both when claiming a baseline and when storing its result, under the
same writer transaction as each respective insert. A concurrent reservation
blocks the result. Candidate verification requires the completed, reproduced
baseline. One receipt binds the previous receipt digest, immutable request,
operator oracle, environment, repository identity and native proposal through
the private observation. Keep full observations, oracle bytes and candidate
diff in private content-addressed storage. A reader reopens those originals
and derives the public receipt again. Never take a receipt from the worker.

Revalidate the clean checkout, selected file bytes and modes and retained
provider artifacts. Materialize the original and candidate as trees in a
disposable Git repository with its own index and object writes. The original
object store supplies read-only inputs. Disable external hooks, lazy fetching,
user configuration and diff tools. Match exact postimages and the entire
changed path set against the validated native proposal. Temporary data is
removed when the operation exits normally. An interrupted process can leave
private scratch data for operator cleanup. No commit or source ref is written.

Use a bounded, data-only check for a single JSON scalar repair plus required
regressions. The only equivalent procedure is the pinned complete offline
historical observation on its exact original tree. It cannot qualify a new
candidate. No interpreter, test, hook or shell chosen by a PR or model runs.
Executable checks remain unavailable pending independent isolation of
credentials, network, caches, filesystems and control State. Never fall back
to a host subprocess to run candidate code.

Limit the operator file to 64 KiB and 32 checks. The configured owner limits
selected files to 256 KiB each and 512 KiB combined. Apply those bounds again
to postimages. Limit canonical response and patch reconstruction to one and
four MiB respectively, subject to the owner's original tighter allowance.
Temporary Git commands have a 15-second deadline per invocation and reject
outputs over eight MiB. Preserve the separate native package and provider
record. Bind the independent check implementation, Python version and Git
version to the proof.

## Consequences

The OS owner and private State remain trusted. A digest supplies integrity
within that boundary and cannot authenticate an arbitrary replacement State.
The procedure accepts a narrow class of equivalent checks and leaves broader
repairs for independent planning or a qualified sandbox. A passing record
confers no reviewer, publisher or acceptance privileges.

No SQL migration or change to ordinary proposals is required. To roll back,
disable the optional verification path and retain the matching reader, State,
source and frozen checks. Keep all unresolved intents and native reservations.
Never reset them to obtain another attempt.
