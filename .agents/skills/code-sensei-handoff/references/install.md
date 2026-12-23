# Manage one copy of `code-sensei-handoff`

Use a reviewed local checkout of `malsabbagh/code-sensei`, Git, tar and
plain `/bin/sh`. Run from the destination project root with exclusive access
to this skill folder. The CLI is installed separately. No global configuration
or private state is needed.

Save the shell block below outside the project as `manage-skill.sh`. Set
`SRC` to the absolute checkout path. Use the full reviewed commit IDs.
`OLD_SHA` is the recorded installed revision. `NEW_SHA` is the revision
you want to install. Export the variables before running the script.

- Install or compare an identical copy with `sh manage-skill.sh install`.
  This needs `SRC` and `NEW_SHA`.
- Upgrade with `sh manage-skill.sh update`. This needs all three variables.
  Review the old and new revisions before running the command.
- Remove only an unchanged copy with `sh manage-skill.sh remove`.
  This needs `SRC` and `OLD_SHA`. Leave neighboring folders, settings
  and any `--state-dir` stores alone.

```sh
set -eu
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
export GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL='' GIT_OPTIONAL_LOCKS=0
operation="${1:-update}"
SKILL="code-sensei-handoff"
TARGET=".agents/skills/$SKILL"
fail() { echo "$*" >&2; exit 1; }
case "$operation" in
  install|update|remove) ;;
  *) fail "Expected install, update or remove" ;;
esac
: "${SRC:?Set SRC to the reviewed checkout}"
case "$SRC" in /*) ;; *) fail "Use an absolute SRC path" ;; esac
for path in .agents .agents/skills "$TARGET"; do
  if [ -L "$path" ]; then fail "Refusing symlink $path"; fi
done
if [ "$operation" != install ] && [ ! -d "$TARGET" ]; then
  fail "Missing installed copy $TARGET"
fi
mkdir -p .agents/skills
stage=$(mktemp -d ".agents/.$SKILL.XXXXXXXX")
BACKUP="$stage/backup"
swapping=no
finish() {
  rc=$?
  trap - EXIT
  trap '' HUP INT TERM
  if [ "$rc" -ne 0 ]; then
    # A signal may arrive after rename but before readback. Keep both trees.
    if [ "$swapping" = yes ] && [ ! -e "$stage/replacement" ] && [ -d "$TARGET" ]; then
      mv "$TARGET" "$stage/unverified" || echo "Check the unverified target" >&2
    fi
    if [ -d "$BACKUP" ] && [ ! -e "$TARGET" ] && [ ! -L "$TARGET" ]; then
      mv "$BACKUP" "$TARGET" || echo "Restore failed. Inspect $BACKUP" >&2
    fi
    if [ -e "$BACKUP" ] || [ -e "$stage/unverified" ]; then
      echo "Preserved recovery files in $stage. Inspect them and $TARGET before retrying." >&2
      exit "$rc"
    fi
  fi
  rm -rf "$stage"
  exit "$rc"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM

check_tree() {
  [ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/SKILL.md" ] || fail "Invalid skill folder $1"
  special=$(find "$1" ! -type d ! -type f -print)
  [ -z "$special" ] || fail "Refusing links or special files in $1"
}
extract() {
  commit=$(git -C "$SRC" rev-parse --verify --end-of-options "$1^{commit}")
  [ "$commit" = "$1" ] || fail "Use the full reviewed commit ID"
  mkdir "$stage/$2"
  git -C "$SRC" archive --format=tar "$commit" -- "$TARGET" > "$stage/$2.tar"
  tar -xf "$stage/$2.tar" -C "$stage/$2"
  check_tree "$stage/$2/$TARGET"
}

if [ "$operation" != remove ]; then
  extract "${NEW_SHA:?Set NEW_SHA}" new
  expected="$stage/new/$TARGET"
  cp -R "$expected" "$stage/replacement"
  diff -r "$expected" "$stage/replacement"
fi
if [ "$operation" = install ]; then
  if [ -e "$TARGET" ]; then
    check_tree "$TARGET"
    diff -r "$expected" "$TARGET" || fail "Preserving existing copy. Inspect local changes."
    exit 0
  fi
else
  extract "${OLD_SHA:?Set OLD_SHA}" old
  check_tree "$TARGET"
  diff -r "$stage/old/$TARGET" "$TARGET" || fail "Preserving locally modified copy"
  mv "$TARGET" "$BACKUP"
  check_tree "$BACKUP"
  diff -r "$stage/old/$TARGET" "$BACKUP" || fail "Concurrent change detected"
  if [ "$operation" = remove ]; then exit 0; fi
fi
if [ -e "$TARGET" ] || [ -L "$TARGET" ]; then fail "Destination changed during staging"; fi
swapping=yes
mv "$stage/replacement" "$TARGET"
check_tree "$TARGET"
diff -r "$expected" "$TARGET" || fail "Readback failed"
swapping=no
```

On failure, preserve any reported recovery directory. If a concurrent writer
created another destination, compare it with the reported directory's
`backup` folder. Once the destination is clear and the backup is checked,
move only that backup back to `.agents/skills/code-sensei-handoff`. If readback failed, check that the original copy is active. Never
discard local edits. After success, record the installed commit and
`code-sensei --version`. Check the installed example with
`python3 .agents/skills/code-sensei-handoff/scripts/run_handoff_examples.py` in a disposable
project.
