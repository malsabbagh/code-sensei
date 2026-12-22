# Install, update, and remove `code-sensei-handoff`

Copy only this single folder from an immutable reviewed commit SHA of `code-sensei`. Do not perform a global install and do not modify agent or editor settings.

## 1. Pick and record a reviewed commit SHA

In a separate checkout of `malsabbagh/code-sensei`, record the immutable commit SHA you reviewed:

```sh
SRC="/path/to/code-sensei"
REVIEWED_SHA=$(git -C "$SRC" rev-parse --verify "HEAD^{commit}")
echo "$REVIEWED_SHA"
```

## 2. Install from an immutable revision (plain `/bin/sh`)

Target path inside your project: `.agents/skills/code-sensei-handoff/`. Extract from `git archive` into a staging directory, verify `SKILL.md` and absence of symlinks, refuse to overwrite an existing custom copy, swap atomically with backup, and verify readback:

```sh
set -eu
SKILL="code-sensei-handoff"
SRC="/path/to/code-sensei"
COMMIT=$(git -C "$SRC" rev-parse --verify "${REVIEWED_SHA}^{commit}")
TARGET=".agents/skills/$SKILL"
if [ -L "$TARGET" ]; then
  echo "Refusing to modify symlink target: $TARGET" >&2
  exit 1
fi
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
git -C "$SRC" archive --format=tar "$COMMIT" -- ".agents/skills/$SKILL" | tar -xf - -C "$STAGE"
STAGED="$STAGE/.agents/skills/$SKILL"
test -f "$STAGED/SKILL.md"
if find "$STAGED" -type l | grep -q .; then
  echo "Refusing skill archive containing symlinks" >&2
  exit 1
fi
if [ -e "$TARGET" ]; then
  if ! diff -ru "$TARGET" "$STAGED"; then
    echo "Destination differs from $COMMIT; merge manually before updating." >&2
    exit 1
  fi
  echo "Already matches $COMMIT."
else
  mkdir -p .agents/skills "$STAGE/verify"
  mv "$STAGED" "$TARGET"
  git -C "$SRC" archive --format=tar "$COMMIT" -- ".agents/skills/$SKILL" | tar -xf - -C "$STAGE/verify"
  diff -ru "$TARGET" "$STAGE/verify/.agents/skills/$SKILL"
fi
```

Record the source repository, `$COMMIT`, and the installed `code-sensei --version` in your project's notes or change description.

## 3. Update (backup swap + readback)

1. Extract the new reviewed commit `$NEW_SHA` to `$STAGE` as above and diff against your installed `$TARGET`:
   ```sh
   diff -ru ".agents/skills/$SKILL" "$STAGED"
   ```
2. If you have local customizations compared with your recorded `$OLD_SHA` baseline, merge manually rather than overwriting.
3. Once ready to swap cleanly:
   ```sh
   set -eu
   SKILL="code-sensei-handoff"
   TARGET=".agents/skills/$SKILL"
   BACKUP=".agents/skills/.${SKILL}.bak.$$"
   test ! -L "$TARGET" && test -d "$STAGED" && test -f "$STAGED/SKILL.md"
   mv "$TARGET" "$BACKUP"
   if ! mv "$STAGED" "$TARGET"; then
     mv "$BACKUP" "$TARGET"
     exit 1
   fi
   git -C "$SRC" archive --format=tar "$NEW_COMMIT" -- ".agents/skills/$SKILL" | tar -xf - -C "$STAGE/verify"
   diff -ru "$TARGET" "$STAGE/verify/.agents/skills/$SKILL"
   rm -rf "$BACKUP"
   ```
4. Re-run the bundled verification script against your installed `code-sensei`:
   ```sh
   python3 .agents/skills/code-sensei-handoff/scripts/run_handoff_examples.py
   ```

## 4. Remove

1. Compare against the recorded `$REVIEWED_SHA` extracted into a temp directory (`diff -ru .agents/skills/code-sensei-handoff "$STAGE/.agents/skills/code-sensei-handoff"`). If custom edits exist, stop and preserve them first.
2. Confirm `$TARGET` is not a symlink, then remove only this folder:
   ```sh
   test ! -L .agents/skills/code-sensei-handoff && rm -rf .agents/skills/code-sensei-handoff
   ```
3. Leave other skill folders and all private `--state-dir` stores untouched.
