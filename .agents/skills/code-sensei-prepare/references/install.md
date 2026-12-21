# Install, update, and remove `code-sensei-prepare`

Copy only this single folder from a reviewed revision of `code-sensei`. Do not perform a global install and do not modify agent or editor settings.

## 1. Pick and record a reviewed commit SHA

In a separate checkout or archive of `malsabbagh/code-sensei`, inspect and record the exact commit SHA you reviewed:

```sh
REVIEWED_SHA=$(git -C /path/to/code-sensei rev-parse HEAD)
echo "$REVIEWED_SHA"
```

## 2. Install into a target project (preserve custom copies)

Target path inside your project: `.agents/skills/code-sensei-prepare/`.

Before copying, check whether the destination already exists:

```sh
TARGET=".agents/skills/code-sensei-prepare"
if [ -e "$TARGET" ]; then
  echo "Destination exists; compare before updating and do not overwrite custom copies."
  diff -ru "$TARGET" "/path/to/code-sensei/.agents/skills/code-sensei-prepare"
else
  mkdir -p .agents/skills
  cp -R "/path/to/code-sensei/.agents/skills/code-sensei-prepare" "$TARGET"
fi
```

Record the source repository, `$REVIEWED_SHA`, and the installed `code-sensei --version` in your project's notes or change description.

## 3. Update

1. Inspect the diff between your project's `.agents/skills/code-sensei-prepare` and the new reviewed commit SHA:
   ```sh
   diff -ru .agents/skills/code-sensei-prepare /path/to/code-sensei/.agents/skills/code-sensei-prepare
   ```
2. If you have local customizations, merge changes manually rather than overwriting the folder.
3. Re-run the bundled verification script against your installed `code-sensei`:
   ```sh
   python3 .agents/skills/code-sensei-prepare/scripts/run_prepare_examples.py
   ```

## 4. Remove

1. Check for local customizations first (for example via `git status` or `diff -ru` against the recorded `$REVIEWED_SHA`).
2. If no custom files need preservation, remove only this folder:
   ```sh
   rm -rf .agents/skills/code-sensei-prepare
   ```
3. Leave other skill folders and all private `--state-dir` stores untouched.
