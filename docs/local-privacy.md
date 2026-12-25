# Local model-input projection

Tracked by [Code #136](https://github.com/malsabbagh/code-sensei/issues/136).

The configured experimental task renderer projects the explicit stdin prompt
with `sensei-local-sanitizer/1` after source verification and before adapter
invocation. Original task and Git snapshot identity remain local. One in-process
session gives repeated recognized values the same opaque label; ambiguous
sensitive fields are removed. The implementation adds no runtime dependency.

The native Codex, Antigravity and Claude clients also read the owned workspace
and may load native account context. The current workspace still contains
original selected snapshots, and the native clients' final remote requests are
not observable through the stdin adapter. Muse and execution/repair routes have
additional context paths. None of those routes is privacy qualified by prompt
projection alone. The existing sensitive-input refusal and operation gates
remain in force until a source-bound sanitized workspace projection and exact
outgoing boundary test can replace them safely. A detected credential may still
cause the existing refusal; this is a remaining acceptance gap, not a new
privacy hold.

The comparative synthetic evaluation is recorded in ReviewSensei's
`docs/privacy-library-evaluation.md`. Its 13/13 fixture result does not prove
coverage of arbitrary code, personal data or provider-managed context.

For the broader per-call outbound `SanitizationSession` contract across
configured providers, workspaces, autofix, staged workflows, and cross-CLI
handoffs, see [sanitization.md](sanitization.md). When a caller supplies an
explicit `SanitizationSession`, `render_prompt()` delegates to that session
without double-projecting; `adapt_local_sanitizer(LocalSanitizer())` bridges
`sensei-local-sanitizer/1` into `SanitizationSession` without duplicating or
bypassing external restrictions.
