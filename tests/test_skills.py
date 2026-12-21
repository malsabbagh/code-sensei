"""Isolation and contract tests for standalone agent skills under .agents/skills/."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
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
        return standalone
    found = shutil.which("code-sensei")
    if found:
        return found
    candidate = Path(sys.executable).resolve().parent / "code-sensei"
    if candidate.exists():
        return str(candidate)
    return "code-sensei"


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
    }


class StandaloneSkillsTests(unittest.TestCase):
    def setUp(self) -> None:
        if not SKILLS_ROOT.is_dir():
            self.skipTest("Standalone .agents/skills/ tree is not present in installed-tests harness.")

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

            # No executable bits on skill files and all relative links stay inside the skill folder.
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

    def test_isolated_copied_skills_run_without_source_checkout(self) -> None:
        cli_path = _resolve_cli()
        if os.path.sep not in cli_path and shutil.which(cli_path) is None:
            self.skipTest("Installed code-sensei CLI not found on PATH or CODE_SENSEI_STANDALONE_BIN.")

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
                    self.assertTrue(summary)


if __name__ == "__main__":
    unittest.main()
