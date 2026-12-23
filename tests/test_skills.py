"""Isolation, contract, and safe-install tests for standalone agent skills under .agents/skills/."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
SKILLS_ROOT = REPO_ROOT / ".agents" / "skills"
SKILL_RUNNERS = {
    "code-sensei-prepare": "scripts/run_prepare_examples.py",
    "code-sensei-run": "scripts/run_run_examples.py",
    "code-sensei-handoff": "scripts/run_handoff_examples.py",
}
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _resolve_cli() -> str:
    standalone = os.environ.get("CODE_SENSEI_STANDALONE_BIN")
    if standalone:
        path = Path(standalone)
        if path.is_dir():
            return str(path / ("code-sensei.exe" if os.name == "nt" else "code-sensei"))
        return str(path)
    found = shutil.which("code-sensei")
    if found:
        return found
    candidate = Path(sys.executable).resolve().parent / ("code-sensei.exe" if os.name == "nt" else "code-sensei")
    if candidate.exists():
        return str(candidate)
    return ""


def _minimal_env(home_dir: Path, cli_path: str) -> dict[str, str]:
    path_parts = [str(Path(sys.executable).resolve().parent)]
    cli_parent = str(Path(cli_path).resolve().parent) if os.path.sep in cli_path else ""
    if cli_parent and cli_parent not in path_parts:
        path_parts.insert(0, cli_parent)
    if os.environ.get("PATH"):
        path_parts.append(os.environ["PATH"])
    return {
        "HOME": str(home_dir),
        "PATH": os.pathsep.join(path_parts),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "TMPDIR": str(home_dir / "tmp"),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
    }


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True, check=True)
    return proc.stdout.strip()


class StandaloneSkillsTests(unittest.TestCase):
    def setUp(self) -> None:
        if not SKILLS_ROOT.is_dir():
            self.fail(
                f"Standalone .agents/skills/ tree is missing at {SKILLS_ROOT}. "
                "Run test_skills.py from a checkout containing .agents/skills/ or copy it from the tested revision."
            )

    def test_frontmatter_links_and_file_modes(self) -> None:
        for skill_name in SKILL_RUNNERS:
            skill_dir = SKILLS_ROOT / skill_name
            self.assertTrue(skill_dir.is_dir(), f"Missing skill directory: {skill_dir}")
            skill_md = skill_dir / "SKILL.md"
            self.assertTrue(skill_md.is_file(), f"Missing SKILL.md in {skill_dir}")

            text = skill_md.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), f"{skill_md} missing YAML frontmatter")
            end = text.find("\n---\n", 4)
            self.assertGreater(end, 0, f"{skill_md} unterminated YAML frontmatter")
            frontmatter = text[4:end]
            self.assertRegex(frontmatter, rf"(?m)^name:\s*{re.escape(skill_name)}\s*$")
            self.assertRegex(frontmatter, r"(?m)^description:\s*\S+")

            for item in skill_dir.rglob("*"):
                if item.is_file():
                    self.assertEqual(
                        item.stat().st_mode & 0o111,
                        0,
                        f"Skill file must not have executable bits: {item}",
                    )
                if item.suffix == ".md":
                    content = item.read_text(encoding="utf-8")
                    for target in LINK_RE.findall(content):
                        if target.startswith(("http://", "https://", "mailto:", "#")):
                            continue
                        rel_target = target.split("#", 1)[0]
                        if not rel_target:
                            continue
                        resolved = (item.parent / rel_target).resolve()
                        self.assertTrue(
                            resolved.is_relative_to(skill_dir.resolve()),
                            f"Link {target!r} in {item} escapes {skill_dir}",
                        )
                        self.assertTrue(resolved.exists(), f"Broken link {target!r} in {item}")

    def test_missing_cli_fails_visibly_without_writes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="missing-cli-") as tmp:
            tmp_root = Path(tmp).resolve()
            work_dir = tmp_root / "work"
            missing_cli = tmp_root / "nonexistent-code-sensei"
            runner = SKILLS_ROOT / "code-sensei-prepare" / "scripts" / "run_prepare_examples.py"
            proc = subprocess.run(
                [sys.executable, str(runner), "--work-dir", str(work_dir), "--cli", str(missing_cli)],
                cwd=tmp_root,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, "Missing CLI must fail visibly")
            self.assertFalse((work_dir / "absent-state").exists())
            self.assertFalse((work_dir / "state").exists())
            self.assertFalse((work_dir / "routing-state").exists())

    def test_resolve_cli_accepts_directory_or_binary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="resolve-cli-") as tmp:
            tmp_root = Path(tmp).resolve()
            fake_bin = tmp_root / ("code-sensei.exe" if os.name == "nt" else "code-sensei")
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            prev = os.environ.get("CODE_SENSEI_STANDALONE_BIN")
            try:
                os.environ["CODE_SENSEI_STANDALONE_BIN"] = str(tmp_root)
                self.assertEqual(_resolve_cli(), str(fake_bin))
                os.environ["CODE_SENSEI_STANDALONE_BIN"] = str(fake_bin)
                self.assertEqual(_resolve_cli(), str(fake_bin))
            finally:
                if prev is None:
                    os.environ.pop("CODE_SENSEI_STANDALONE_BIN", None)
                else:
                    os.environ["CODE_SENSEI_STANDALONE_BIN"] = prev

    def test_isolated_copied_skills_run_without_source_checkout(self) -> None:
        cli_path = _resolve_cli()
        if not cli_path or not Path(cli_path).is_file():
            self.fail(
                f"Installed code-sensei CLI not found (resolved: {cli_path!r}). "
                "Set CODE_SENSEI_STANDALONE_BIN to the code-sensei binary or its bin directory."
            )

        summaries: dict[str, dict] = {}
        for skill_name, runner_rel in SKILL_RUNNERS.items():
            with self.subTest(skill=skill_name):
                with tempfile.TemporaryDirectory(prefix=f"isolated-{skill_name}-") as tmp:
                    tmp_root = Path(tmp).resolve()
                    home_dir = tmp_root / "home"
                    (home_dir / "tmp").mkdir(parents=True)
                    project_dir = tmp_root / "project"
                    copied_skill = project_dir / ".agents" / "skills" / skill_name
                    shutil.copytree(SKILLS_ROOT / skill_name, copied_skill)

                    runner = copied_skill / runner_rel
                    work_dir = tmp_root / "work"
                    proc = subprocess.run(
                        [sys.executable, str(runner), "--work-dir", str(work_dir), "--cli", cli_path],
                        cwd=project_dir,
                        env=_minimal_env(home_dir, cli_path),
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, f"{skill_name} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
                    summary = json.loads(proc.stdout)
                    self.assertIsInstance(summary, dict)
                    summaries[skill_name] = summary

        # code-sensei-prepare exact assertions
        prep = summaries["code-sensei-prepare"]
        self.assertEqual(prep["absent_store_exit"], 4)
        self.assertEqual(prep["provider_calls"], 0)
        self.assertEqual(prep["simple_selected"], "fast-local")
        self.assertEqual(prep["complex_selected"], "deep-local")
        self.assertEqual(prep["overbudget_exit"], 3)
        self.assertEqual(prep["overbudget_dispatches"], 0)
        self.assertIs(prep["replay_same_digest"], True)
        self.assertEqual(prep["unconfigured_exit"], 3)
        self.assertEqual(prep["unsupported_exit"], 3)
        self.assertIs(prep["production_dispatch_qualified"], False)
        self.assertEqual(prep["conflict_exit"], 3)

        # code-sensei-run exact assertions (Controls 3a and 3b + core lifecycle)
        run = summaries["code-sensei-run"]
        self.assertEqual(run["ok_state"], "proposal_ready")
        self.assertEqual(run["ok_double_calls"], 1)
        self.assertIs(run["repo_clean"], True)
        self.assertEqual(run["conflict_exit"], 3)
        self.assertEqual(run["conflict_code"], "operation_key_conflict")
        self.assertEqual(run["invalid_exit"], 1)
        self.assertEqual(run["invalid_double_calls"], 1)
        self.assertEqual(run["timeout_3a_exit"], 1)
        self.assertEqual(run["timeout_3a_calls"], 1)
        self.assertIs(run["timeout_3a_process_receipt_present"], True)
        self.assertEqual(run["reconcile_3a_exit"], 0)
        self.assertEqual(run["reconcile_3a_status"], "observed")
        self.assertEqual(run["cancel_3a_exit"], 0)
        self.assertEqual(run["cancel_3a_status"], "observation_only")
        self.assertEqual(run["reconcile_3b_exit"], 4)
        self.assertEqual(run["reconcile_3b_repeat_exit"], 4)
        self.assertEqual(run["reconcile_3b_code"], "provider_control_process_conflict")
        self.assertEqual(run["reconcile_3b_effect_outcome"], "uncertain")
        self.assertIs(run["reconcile_3b_evidence_unchanged"], True)
        self.assertEqual(run["reconcile_3b_double_calls"], 0)
        self.assertEqual(run["review_preflight_refusal_exit"], 3)
        self.assertEqual(run["review_preflight_refusal_code"], "review_executable_missing")
        self.assertNotIn("required_review_missing", run["core_fail_blockers"])
        self.assertEqual(run["core_repair_state"], "blocked")
        self.assertIn("required_review_missing", run["core_repair_blockers"])

        # code-sensei-handoff exact assertions
        ho = summaries["code-sensei-handoff"]
        self.assertIs(ho["policy_preselected_hashes"], False)
        self.assertIn(ho["preselected_refusal_exit"], (2, 3))
        self.assertEqual(ho["frozen_state"], "candidate_observed")
        self.assertIs(ho["proposal_diff_distinct"], True)
        self.assertEqual(ho["candidate_receipt_exit"], 3)
        self.assertEqual(ho["candidate_receipt_state"], "blocked")
        self.assertIs(ho["candidate_receipt_independently_accepted"], False)
        self.assertEqual(ho["feature_review_refusal_code"], "review_scope_mismatch")
        self.assertEqual(ho["substituted_review_refusal_code"], "review_import_unobserved")
        self.assertEqual(ho["stale_head_refusal_code"], "requirement_handoff_conflict")
        self.assertEqual(ho["failed_check_refusal_exit"], 3)
        self.assertEqual(ho["failed_check_submissions_consumed"], 1)
        self.assertEqual(ho["second_freeze_refusal_code"], "submission_limit_exceeded")
        self.assertEqual(ho["oob_refusal_exit"], 3)
        self.assertEqual(ho["verify_ok_exit"], 0)
        self.assertEqual(ho["verify_unverified_exit"], 3)
        self.assertEqual(ho["verify_mismatch_exit"], 3)
        self.assertEqual(ho["verify_scope_mismatch_exit"], 3)
        self.assertNotEqual(ho["verify_scope_mismatch_status"], "verified")
        self.assertEqual(ho["verify_kind_mismatch_exit"], 3)
        self.assertNotEqual(ho["verify_kind_mismatch_status"], "verified")
        self.assertEqual(ho["verify_lineage_mismatch_exit"], 3)
        self.assertEqual(ho["verify_lineage_mismatch_status"], "mismatch")
        self.assertFalse(ho["verify_lineage_mismatch_qualified"])

    def test_plain_sh_immutable_install_update_remove(self) -> None:
        """Run the shipped instructions, never a separately maintained shell program."""
        with tempfile.TemporaryDirectory(prefix="skill-install-") as tmp:
            root = Path(tmp).resolve()
            src = root / "reviewed source"
            src.mkdir()
            _git(src, "init", "-b", "main")
            _git(src, "config", "user.email", "test@example.invalid")
            _git(src, "config", "user.name", "Test")
            _git(src, "commit", "--allow-empty", "-m", "no skill yet")
            absent = _git(src, "rev-parse", "HEAD")
            revisions = []
            for version in ("v1", "v2"):
                for name in SKILL_RUNNERS:
                    folder = src / ".agents" / "skills" / name
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / "SKILL.md").write_text(version)
                    (folder / "extra.txt").write_text(version + " content")
                _git(src, "add", ".")
                _git(src, "commit", "-m", version)
                revisions.append(_git(src, "rev-parse", "HEAD"))
            old, new = revisions
            for name in SKILL_RUNNERS:
                (src / ".agents" / "skills" / name / "unsafe").symlink_to("extra.txt")
            _git(src, "add", ".")
            _git(src, "commit", "-m", "symlink")
            unsafe = _git(src, "rev-parse", "HEAD")

            for name in SKILL_RUNNERS:
                doc = (SKILLS_ROOT / name / "references/install.md").read_text()
                script = next(b for b in re.findall(r"```sh\n(.*?)\n[ \t]*```", doc, re.S) if "BACKUP=" in b)
                for mode in ("-c", "-euc"):
                    with self.subTest(skill=name, mode=mode):
                        project = root / (name + mode)
                        skills = project / ".agents" / "skills"
                        sibling = skills / "other-skill" / "SKILL.md"
                        sibling.parent.mkdir(parents=True)
                        sibling.write_text("preserve")
                        state = project / "private-state" / "journal"
                        state.parent.mkdir()
                        state.write_text("untouched")
                        target = skills / name
                        marker = target / "SKILL.md"
                        extra = target / "extra.txt"
                        env = _minimal_env(root, "")
                        env.update(SRC=str(src), OLD_SHA=old, NEW_SHA=new)

                        def run(action, *, ok=False, **inputs):
                            result = subprocess.run(
                                ["/bin/sh", mode, script, "sh", action], cwd=project,
                                env={**env, **inputs}, capture_output=True, text=True, timeout=15,
                            )
                            self.assertEqual(result.returncode == 0, ok, (action, result.stderr))
                            self.assertEqual(sibling.read_text(), "preserve")
                            self.assertEqual(state.read_text(), "untouched")
                            return result

                        run("install", NEW_SHA="0" * 40)
                        run("install", NEW_SHA=unsafe)
                        self.assertFalse(target.exists())
                        run("install", NEW_SHA=old, ok=True)
                        run("install", NEW_SHA=old, ok=True)
                        run("install")
                        run("update", OLD_SHA="1" * 40)
                        run("update", OLD_SHA=absent)
                        run("update", NEW_SHA=absent)
                        run("update", NEW_SHA=unsafe)
                        self.assertEqual(marker.read_text(), "v1")
                        extra.write_text("local")
                        run("update")
                        run("remove")
                        self.assertEqual(extra.read_text(), "local")
                        extra.write_text("v1 content")
                        link = target / "link"
                        link.symlink_to(extra)
                        run("update")
                        run("remove")
                        self.assertTrue(link.is_symlink())
                        link.unlink()

                        # Fail the installed readback after the replacement is visible.
                        fake = project / "tools"
                        fake.mkdir()
                        diff = fake / "diff"
                        diff.write_text(
                            '#!/bin/sh\nif [ "$(cat "$MARKER" 2>/dev/null)" = v2 ]; then\n'
                            '  echo interrupted > "$SEEN"\n  exit 2\nfi\nexec /usr/bin/diff "$@"\n'
                        )
                        diff.chmod(0o700)
                        seen = project / "seen"
                        run("update", PATH=str(fake) + ":" + env["PATH"], MARKER=str(marker), SEEN=str(seen))
                        self.assertTrue(seen.exists())
                        self.assertEqual(marker.read_text(), "v1")
                        self.assertEqual(extra.read_text(), "v1 content")
                        # A signal just after the second rename must also restore the old tree.
                        move = fake / "mv"
                        move.write_text(
                            '#!/bin/sh\n/bin/mv "$@" || exit 1\n'
                            'case "$1" in */replacement) kill -TERM "$PPID" ;; esac\n'
                        )
                        move.chmod(0o700)
                        diff.unlink()
                        run("update", PATH=str(fake) + ":" + env["PATH"])
                        self.assertEqual(marker.read_text(), "v1")
                        self.assertEqual(extra.read_text(), "v1 content")
                        # A concurrent edit during the first move must survive rollback.
                        move.write_text(
                            '#!/bin/sh\n/bin/mv "$@" || exit 1\n'
                            'case "$2" in */backup) echo edited > "$2/extra.txt" ;; esac\n'
                        )
                        run("update", PATH=str(fake) + ":" + env["PATH"])
                        self.assertEqual(marker.read_text(), "v1")
                        self.assertEqual(extra.read_text(), "edited\n")
                        extra.write_text("v1 content")
                        # Leave an independently recreated destination alone and retain the backup.
                        move.write_text(
                            '#!/bin/sh\n/bin/mv "$@" || exit 1\n'
                            'case "$2" in */backup) mkdir "$1" && echo peer > "$1/SKILL.md" ;; esac\n'
                        )
                        conflict = run("update", PATH=str(fake) + ":" + env["PATH"])
                        self.assertEqual(marker.read_text(), "peer\n")
                        backups = list((project / ".agents").glob(f".{name}.*/backup"))
                        self.assertEqual(len(backups), 1)
                        self.assertIn(str(backups[0].parent.relative_to(project)), conflict.stderr)
                        target.rename(project / "peer")
                        backups[0].rename(target)
                        self.assertEqual(marker.read_text(), "v1")
                        move.write_text(
                            '#!/bin/sh\ncase "$1" in */replacement) exit 2 ;; esac\n'
                            'exec /bin/mv "$@"\n'
                        )
                        run("update", PATH=str(fake) + ":" + env["PATH"])
                        self.assertEqual(marker.read_text(), "v1")
                        move.unlink()
                        run("update", ok=True)
                        self.assertEqual(marker.read_text(), "v2")
                        self.assertEqual(extra.read_text(), "v2 content")
                        run("remove", OLD_SHA=new, ok=True)
                        self.assertFalse(target.exists())
                        self.assertEqual(sorted(x.name for x in skills.iterdir()), ["other-skill"])
                        target.symlink_to(sibling.parent, target_is_directory=True)
                        run("install")
                        run("update")
                        run("remove")
                        self.assertTrue(target.is_symlink())
                        target.unlink()
                        actual_parent = skills.with_name("relocated")
                        skills.rename(actual_parent)
                        skills.symlink_to(actual_parent, target_is_directory=True)
                        run("install")
                        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
