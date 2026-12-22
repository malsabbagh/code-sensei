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
        install_script = (
            "set -eu\n"
            "SRC=\"$1\"; REV=\"$2\"; SKILL=\"$3\"; TARGET=\".agents/skills/$SKILL\"\n"
            "COMMIT=$(git -C \"$SRC\" rev-parse --verify \"${REV}^{commit}\")\n"
            "if [ -L \"$TARGET\" ]; then exit 1; fi\n"
            "STAGE=$(mktemp -d)\n"
            "trap 'rm -rf \"$STAGE\"' EXIT\n"
            "git -C \"$SRC\" archive --format=tar \"$COMMIT\" -- \".agents/skills/$SKILL\" | tar -xf - -C \"$STAGE\"\n"
            "STAGED=\"$STAGE/.agents/skills/$SKILL\"\n"
            "test -f \"$STAGED/SKILL.md\"\n"
            "if find \"$STAGED\" -type l | grep -q .; then exit 1; fi\n"
            "if [ -e \"$TARGET\" ]; then\n"
            "  diff -ru \"$TARGET\" \"$STAGED\" >/dev/null\n"
            "else\n"
            "  mkdir -p .agents/skills \"$STAGE/verify\"\n"
            "  mv \"$STAGED\" \"$TARGET\"\n"
            "  git -C \"$SRC\" archive --format=tar \"$COMMIT\" -- \".agents/skills/$SKILL\" | tar -xf - -C \"$STAGE/verify\"\n"
            "  diff -ru \"$TARGET\" \"$STAGE/verify/.agents/skills/$SKILL\"\n"
            "fi\n"
        )
        update_script = (
            "set -eu\n"
            "SRC=\"$1\"; OLD_REV=\"$2\"; NEW_REV=\"$3\"; SKILL=\"$4\"; TARGET=\".agents/skills/$SKILL\"\n"
            "OLD_COMMIT=$(git -C \"$SRC\" rev-parse --verify \"${OLD_REV}^{commit}\")\n"
            "NEW_COMMIT=$(git -C \"$SRC\" rev-parse --verify \"${NEW_REV}^{commit}\")\n"
            "STAGE=$(mktemp -d)\n"
            "trap 'rm -rf \"$STAGE\"' EXIT\n"
            "mkdir -p \"$STAGE/old\" \"$STAGE/new\" \"$STAGE/verify\"\n"
            "git -C \"$SRC\" archive --format=tar \"$OLD_COMMIT\" -- \".agents/skills/$SKILL\" | tar -xf - -C \"$STAGE/old\"\n"
            "diff -ru \"$TARGET\" \"$STAGE/old/.agents/skills/$SKILL\" >/dev/null\n"
            "git -C \"$SRC\" archive --format=tar \"$NEW_COMMIT\" -- \".agents/skills/$SKILL\" | tar -xf - -C \"$STAGE/new\"\n"
            "test -f \"$STAGE/new/.agents/skills/$SKILL/SKILL.md\"\n"
            "BACKUP=\".agents/skills/.${SKILL}.bak.$$\"\n"
            "test ! -L \"$TARGET\"\n"
            "mv \"$TARGET\" \"$BACKUP\"\n"
            "if ! mv \"$STAGE/new/.agents/skills/$SKILL\" \"$TARGET\"; then mv \"$BACKUP\" \"$TARGET\"; exit 1; fi\n"
            "git -C \"$SRC\" archive --format=tar \"$NEW_COMMIT\" -- \".agents/skills/$SKILL\" | tar -xf - -C \"$STAGE/verify\"\n"
            "diff -ru \"$TARGET\" \"$STAGE/verify/.agents/skills/$SKILL\"\n"
            "rm -rf \"$BACKUP\"\n"
        )
        remove_script = (
            "set -eu\n"
            "SRC=\"$1\"; REV=\"$2\"; SKILL=\"$3\"; TARGET=\".agents/skills/$SKILL\"\n"
            "COMMIT=$(git -C \"$SRC\" rev-parse --verify \"${REV}^{commit}\")\n"
            "STAGE=$(mktemp -d)\n"
            "trap 'rm -rf \"$STAGE\"' EXIT\n"
            "git -C \"$SRC\" archive --format=tar \"$COMMIT\" -- \".agents/skills/$SKILL\" | tar -xf - -C \"$STAGE\"\n"
            "diff -ru \"$TARGET\" \"$STAGE/.agents/skills/$SKILL\" >/dev/null\n"
            "test ! -L \"$TARGET\" && rm -rf \"$TARGET\"\n"
        )

        with tempfile.TemporaryDirectory(prefix="skill-install-") as tmp:
            root = Path(tmp).resolve()
            src = root / "src"
            proj = root / "proj"
            proj.mkdir()
            (src / ".agents" / "skills" / "code-sensei-run").mkdir(parents=True)
            (src / ".agents" / "skills" / "other-skill").mkdir(parents=True)
            _git(src, "init", "-b", "main")
            _git(src, "config", "user.email", "test@example.invalid")
            _git(src, "config", "user.name", "Test")
            (src / ".agents" / "skills" / "code-sensei-run" / "SKILL.md").write_text("---\nname: code-sensei-run\ndescription: v1\n---\n", encoding="utf-8")
            (src / ".agents" / "skills" / "other-skill" / "SKILL.md").write_text("---\nname: other-skill\ndescription: keep\n---\n", encoding="utf-8")
            _git(src, "add", ".")
            _git(src, "commit", "-m", "v1")
            rev1 = _git(src, "rev-parse", "HEAD")

            (src / ".agents" / "skills" / "code-sensei-run" / "SKILL.md").write_text("---\nname: code-sensei-run\ndescription: v2\n---\n", encoding="utf-8")
            _git(src, "add", ".")
            _git(src, "commit", "-m", "v2")
            rev2 = _git(src, "rev-parse", "HEAD")

            # Bad revision fails cleanly without creating target.
            r_bad = subprocess.run(["/bin/sh", "-c", install_script, "sh", str(src), "0" * 40, "code-sensei-run"], cwd=proj, capture_output=True, text=True)
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertFalse((proj / ".agents" / "skills" / "code-sensei-run").exists())

            # Missing skill fails cleanly.
            r_miss = subprocess.run(["/bin/sh", "-c", install_script, "sh", str(src), rev1, "no-such-skill"], cwd=proj, capture_output=True, text=True)
            self.assertNotEqual(r_miss.returncode, 0)
            self.assertFalse((proj / ".agents" / "skills" / "no-such-skill").exists())

            # Clean install succeeds for both skills.
            r_ok = subprocess.run(["/bin/sh", "-c", install_script, "sh", str(src), rev1, "code-sensei-run"], cwd=proj, capture_output=True, text=True)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            r_other = subprocess.run(["/bin/sh", "-c", install_script, "sh", str(src), rev1, "other-skill"], cwd=proj, capture_output=True, text=True)
            self.assertEqual(r_other.returncode, 0, r_other.stderr)

            # Custom local edit blocks overwrite on update and blocks removal.
            skill_md = proj / ".agents" / "skills" / "code-sensei-run" / "SKILL.md"
            original = skill_md.read_text(encoding="utf-8")
            skill_md.write_text(original + "local custom edit\n", encoding="utf-8")
            r_upd_block = subprocess.run(["/bin/sh", "-c", update_script, "sh", str(src), rev1, rev2, "code-sensei-run"], cwd=proj, capture_output=True, text=True)
            self.assertNotEqual(r_upd_block.returncode, 0)
            self.assertIn("local custom edit", skill_md.read_text(encoding="utf-8"))
            r_rm_block = subprocess.run(["/bin/sh", "-c", remove_script, "sh", str(src), rev1, "code-sensei-run"], cwd=proj, capture_output=True, text=True)
            self.assertNotEqual(r_rm_block.returncode, 0)
            self.assertTrue(skill_md.exists())

            # Restore baseline -> clean update -> clean remove; other-skill remains untouched.
            skill_md.write_text(original, encoding="utf-8")
            r_upd = subprocess.run(["/bin/sh", "-c", update_script, "sh", str(src), rev1, rev2, "code-sensei-run"], cwd=proj, capture_output=True, text=True)
            self.assertEqual(r_upd.returncode, 0, r_upd.stderr)
            self.assertIn("description: v2", skill_md.read_text(encoding="utf-8"))
            r_rm = subprocess.run(["/bin/sh", "-c", remove_script, "sh", str(src), rev2, "code-sensei-run"], cwd=proj, capture_output=True, text=True)
            self.assertEqual(r_rm.returncode, 0, r_rm.stderr)
            self.assertFalse((proj / ".agents" / "skills" / "code-sensei-run").exists())
            self.assertTrue((proj / ".agents" / "skills" / "other-skill" / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
