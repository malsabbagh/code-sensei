# Agent Skills for Code Sensei

Code Sensei ships three standalone, portable agent skills under `.agents/skills/`. Each skill works from an installed core `code-sensei` package (no `review` extra and no source checkout required) plus its single copied folder.

| Skill | Folder | Responsibility | Does not do |
| --- | --- | --- | --- |
| `code-sensei-prepare` | [`.agents/skills/code-sensei-prepare/SKILL.md`](../.agents/skills/code-sensei-prepare/SKILL.md) | Inspect configuration, capability boundaries, execution modes, and story routing policy; prepare scoped tasks; persist an authorized route selection | Does not dispatch work, run attempts, freeze candidates, or qualify live providers |
| `code-sensei-run` | [`.agents/skills/code-sensei-run/SKILL.md`](../.agents/skills/code-sensei-run/SKILL.md) | Execute one bounded, authorized implementation attempt; inspect retained outcomes; safely reconcile or cancel after timeout or interruption | Does not perform initial route selection, blind retries, silent fallback, or state reset |
| `code-sensei-handoff` | [`.agents/skills/code-sensei-handoff/SKILL.md`](../.agents/skills/code-sensei-handoff/SKILL.md) | Freeze an actual committed Git candidate for independent review, bind candidate receipts, and record/verify build-receipt source lineage | Does not preselect hashes, fabricate independent review acceptance, or approve PRs/releases |

## Installing a skill

Extract only the single skill folder you need from an immutable reviewed commit SHA of `malsabbagh/code-sensei` (via `git archive` into a staging directory, verifying `SKILL.md` and absence of symlinks, diffing against any existing copy, swapping with backup on update, and reading back to confirm) into your target project's `.agents/skills/<skill-name>/` directory. Each skill folder includes a `references/install.md` with plain-`/bin/sh` install, backup-swap update, and baseline-checked removal instructions that preserve custom copies and leave global settings untouched.

## Offline verification

Each skill bundles a self-contained Python stdlib example runner under `scripts/` that exercises positive, refusal, and restart/replay cases without live providers or credentials:

```sh
python3 .agents/skills/code-sensei-prepare/scripts/run_prepare_examples.py
python3 .agents/skills/code-sensei-run/scripts/run_run_examples.py
python3 .agents/skills/code-sensei-handoff/scripts/run_handoff_examples.py
```
