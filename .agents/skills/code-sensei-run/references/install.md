# Install, update, and remove `code-sensei-run`

Copy only this single folder from a reviewed revision of `code-sensei`. Do not perform a global install and do not modify agent or editor settings.

## 1. Pick and record a reviewed commit SHA

```sh
REVIEWED_SHA=$(git -C /path/to/code-sensei rev-parse HEAD)
echo "$REVIEWED_SHA"
```

## 2. Install into a target project (preserve custom copies)

Target path inside your project: `.agents/skills/code-sensei-run/`.

```sh
TARGET=".agents/skills/code-sensei-run"
if [ -e "$TARGET" ]; then
  echo "Destination exists; compare before updating and do not overwrite custom copies."
  diff -ru "$TARGET" "/path/to/code-sensei/.agents/skills/code-sensei-run"
else
  mkdir -p .agents/skills
  cp -R "/path/to/code-sensei/.agents/skills/code-sensei-run" "$TARGET"
fi
```

## 3. Update

1. Inspect the diff against the new reviewed commit SHA:
   ```sh
   diff -ru .agents/skills/code-sensei-run /path/to/code-sensei/.agents/skills/code-sensei-run
   ```
2. Merge any local customizations manually.
3. Re-run the bundled verification script against your installed `code-sensei`:
   ```sh
   python3 .agents/skills/code-sensei-run/scripts/run_run_examples.py
   ```

## 4. Remove

1. Check for local customizations first.
2. Remove only this folder:
   ```sh
   rm -rf .agents/skills/code-sensei-run
   ```
3. Leave other skill folders and all private `--state-dir` stores untouched.
