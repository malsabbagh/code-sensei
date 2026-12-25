# ADR 0032: Per-Call Local Model-Context Sanitization

- **Status:** Accepted
- **Date:** 2026-12-25
- **Refs:** Issue #136

## Context

Outbound model calls assemble context from multiple sources across a task:
persona instructions, selected AGENTS/skill guidance, approved story context,
source excerpts, diffs, test outputs, retry diagnostics, tool results, fetched
evidence, disposable harness workspace files, autofix prompts, and cross-CLI
handoff payloads.

Prior screening rejected recognizable credentials only at selected intake
boundaries via `screen_sensitive(...)`, which did not provide:

1. Per-call local sanitization across subsequent stages and retries.
2. Relationship-preserving pseudonymization (task-scoped opaque placeholders)
   that allows execution to continue without introducing a review hold.
3. Whole-field/whole-section replacement for unisolatable secrets such as PEM
   blocks, sensitive object keys, or dense secret blocks.
4. A pluggable offline backend protocol composable with independently applied
   local security restrictions (such as Daybreak).

## Decision

1. Add `code_sensei.sanitization` providing `SanitizationSession`,
   `SanitizerBackend`, `sanitize_outbound_call`, `sanitize_context_payload`,
   and `validate_sanitization_report`.
2. Add the closed Draft 2020-12 report schema at
   `src/code_sensei/resources/schemas/v2.14/local-sanitization.schema.json`
   (`sensei.local-sanitization/1.0`, `sanitizer_version`
   `code-sensei.local-sanitizer/1.0`).
3. Keep the default implementation strictly local and offline with zero new
   external runtime dependencies. Candidate evaluators (Presidio,
   detect-secrets, Gitleaks) remain under evaluation pending separate
   qualification rather than preapproved runtime dependencies.
4. Preserve backward compatibility for clean inputs and existing
   `sanitization_mode="reject"` callers while enabling explicit
   `sanitization_mode="sanitize-and-continue"` in task planning, disposable
   workspace staging, configured provider runs, autofix repair context, and
   cross-CLI `sanitized-handoff` exports.
5. Keep placeholder-to-original mappings strictly in memory on the session.
   Never serialize mappings in model payloads, `repr`/`str`, logs, diagnostics,
   or exported receipts.
6. Fail closed on sanitizer errors or invalid backend output with
   `sanitization_unavailable` (`exit_code=3`, `effect_outcome="not_sent"`),
   never falling back to unsanitized outbound text.
7. Compose with optional external local security restriction hooks (e.g.
   Daybreak) so the stricter action always wins and external restrictions
   cannot be bypassed.

## Consequences

- Outbound model contexts and disposable harness workspaces receive sanitized
  bytes while original source repositories remain untouched.
- Existing clean-input contracts (including closed `sensei.autofix-result/1`
  and frozen `v1..v2.13` schemas) remain intact.
- Non-sensitive sanitization reports record coverage, counters, categories, and
  explicit limitations without claiming zero false negatives or qualifying live
  vendor harness egress boundaries.
