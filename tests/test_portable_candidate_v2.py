"""Tests for additive portable sensei.candidate/2.0 projections (#79)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from code_sensei.errors import CodeSenseiError
from code_sensei.portable_candidate_v2 import (
    CANDIDATE_V2_SCHEMA,
    EMPTY_UNTRACKED_SHA256,
    EXECUTION_BINDING_SCHEMA,
    SOURCE_SUBJECT_SCHEMA,
    VERIFICATION_CONTRACT_SCHEMA,
    build_execution_binding,
    build_portable_candidate_v2,
    build_source_subject,
    build_verification_contract,
    canonical_json,
    canonical_sha256,
    compare_portable_candidates,
    portable_candidate_v2_policy,
    portable_identity_digest,
    project_from_v1_candidate,
    project_source_subject_from_git,
    validate_repository_id,
    verify_portable_candidate_v2,
    workspace_path_digest,
)
from code_sensei.validation import canonical_bytes, digest, loads, schema


ARCHIVE = Path(__file__).parent / "fixtures/cutover-history.json"
EXPECTED_ARCHIVE_SHA256 = "d322a24a0621f01d6aa7f0d0e43798cb4511a9226e9584572c864c0294a3ac56"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            "GIT_AUTHOR_NAME": "Synthetic Tester",
            "GIT_AUTHOR_EMAIL": "tester@example.invalid",
            "GIT_COMMITTER_NAME": "Synthetic Tester",
            "GIT_COMMITTER_EMAIL": "tester@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1",
            "PATH": "/usr/bin:/bin:/usr/local/bin",
        },
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "candidate")
    head = _git(repo, "rev-parse", "HEAD")
    return base, head


def _sample_verification_contract() -> dict:
    return build_verification_contract(
        policy_sha256="1" * 64,
        suite_id="code-sensei.slice8.v2",
        oracle_sha256="2" * 64,
        fixture_sha256="3" * 64,
        required_roles=["review", "code", "qa"],
    )


class PortableCandidateV2Tests(unittest.TestCase):
    def test_canonical_json_matches_shared_contract(self):
        payload = {"b": 2, "a": "café", "nested": {"z": True, "y": None}}
        expected = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertEqual(canonical_json(payload), expected)
        self.assertEqual(canonical_sha256(payload), hashlib.sha256(expected).hexdigest())

    def test_same_source_in_two_workspaces_shares_portable_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ws1 = root / "workspace-alpha"
            ws2 = root / "workspace-beta"
            base, head = _init_repo(ws1)
            shutil.copytree(ws1, ws2)

            vc = _sample_verification_contract()
            self.assertEqual(vc["schema"], VERIFICATION_CONTRACT_SCHEMA)
            self.assertEqual(vc["required_roles"], ["code", "qa", "review"])

            src1 = project_source_subject_from_git(
                repository=ws1,
                repository_id="malsabbagh/code-sensei",
                base_commit=base,
                commit=head,
            )
            src2 = project_source_subject_from_git(
                repository=ws2,
                repository_id="malsabbagh/code-sensei",
                base_commit=base,
                commit=head,
            )
            self.assertEqual(src1["schema"], SOURCE_SUBJECT_SCHEMA)
            self.assertEqual(src1["dirty"], False)
            self.assertEqual(src1["untracked_sha256"], EMPTY_UNTRACKED_SHA256)
            self.assertEqual(src1, src2)
            self.assertNotIn(str(ws1), json.dumps(src1))
            self.assertNotIn(str(ws2), json.dumps(src2))

            eb1 = build_execution_binding(
                component="code",
                execution_id="exec-alpha",
                workspace_digest=workspace_path_digest(ws1),
                environment_sha256="a" * 64,
                tool_version="0.1.0a1",
                generation_profile="codex-local/1",
            )
            eb2 = build_execution_binding(
                component="code",
                execution_id="exec-beta",
                workspace_digest=workspace_path_digest(ws2),
                environment_sha256="a" * 64,
                tool_version="0.1.0a1",
                generation_profile="codex-local/1",
            )
            self.assertEqual(eb1["schema"], EXECUTION_BINDING_SCHEMA)

            env1 = build_portable_candidate_v2(
                source_subject=src1,
                verification_contract=vc,
                execution_binding=eb1,
            )
            env2 = build_portable_candidate_v2(
                source_subject=src2,
                verification_contract=vc,
                execution_binding=eb2,
            )

            self.assertEqual(env1["schema"], CANDIDATE_V2_SCHEMA)
            self.assertEqual(env1["source_subject_sha256"], env2["source_subject_sha256"])
            self.assertEqual(env1["verification_contract_sha256"], env2["verification_contract_sha256"])
            self.assertEqual(env1["portable_identity_sha256"], env2["portable_identity_sha256"])
            self.assertEqual(
                env1["portable_identity_sha256"],
                portable_identity_digest(env1["source_subject_sha256"], env1["verification_contract_sha256"]),
            )
            self.assertNotEqual(env1["execution_binding_sha256"], env2["execution_binding_sha256"])
            self.assertIsNone(env1["v1_projection_sha256"])

            verified1 = verify_portable_candidate_v2(
                env1,
                expected_source_subject_sha256=env2["source_subject_sha256"],
                expected_verification_contract_sha256=env2["verification_contract_sha256"],
                expected_portable_identity_sha256=env2["portable_identity_sha256"],
                repository=ws1,
            )
            self.assertEqual(verified1, env1)

            comparison = compare_portable_candidates(env1, env2)
            self.assertTrue(comparison["same_source_subject"])
            self.assertTrue(comparison["same_verification_contract"])
            self.assertTrue(comparison["same_portable_identity"])
            self.assertFalse(comparison["same_execution_binding"])
            self.assertFalse(comparison["same_workspace_digest"])
            self.assertIs(comparison["delivery_authorized"], False)
            self.assertIsNone(comparison["publication"])
            self.assertEqual(comparison["fabricated_passes"], 0)

    def test_project_from_v1_preserves_v1_digest_and_hides_workspace_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ws = root / "checkout-v1"
            base, head = _init_repo(ws)
            tree = _git(ws, "rev-parse", f"{head}^{{tree}}")
            diff_bytes = subprocess.run(
                ["git", "-C", str(ws), "diff", "--no-ext-diff", "--no-textconv", "--binary", base, head, "--"],
                check=True,
                capture_output=True,
            ).stdout
            v1 = {
                "schema": "sensei.candidate/1.0",
                "repository": str(ws),
                "base_commit": base,
                "commit": head,
                "tree": tree,
                "diff_sha256": hashlib.sha256(diff_bytes).hexdigest(),
                "dirty": False,
                "untracked_sha256": EMPTY_UNTRACKED_SHA256,
                "fixture_sha256": "3" * 64,
                "environment_sha256": "4" * 64,
            }
            v1_before = canonical_json(v1)
            vc = _sample_verification_contract()
            env = project_from_v1_candidate(
                v1,
                repository_id="https://github.com/malsabbagh/code-sensei",
                merge_base_commit=base,
                verification_contract=vc,
                execution_id="exec-from-v1",
                tool_version="0.1.0a1",
                generation_profile="fixture-v1",
            )
            self.assertEqual(canonical_json(v1), v1_before)
            self.assertEqual(env["v1_projection_sha256"], hashlib.sha256(v1_before).hexdigest())
            self.assertEqual(
                env["execution_binding"]["workspace_digest"],
                hashlib.sha256(str(ws).encode("utf-8")).hexdigest(),
            )
            self.assertNotIn(str(ws), json.dumps(env))
            verify_portable_candidate_v2(
                env,
                expected_v1_projection_sha256=hashlib.sha256(v1_before).hexdigest(),
                repository=ws,
            )

            bad_vc = build_verification_contract(
                policy_sha256="1" * 64,
                suite_id="other",
                oracle_sha256="2" * 64,
                fixture_sha256="f" * 64,
                required_roles=["code"],
            )
            with self.assertRaises(CodeSenseiError) as ctx:
                project_from_v1_candidate(
                    v1,
                    repository_id="malsabbagh/code-sensei",
                    merge_base_commit=base,
                    verification_contract=bad_vc,
                    execution_id="exec-bad",
                    tool_version="0.1.0a1",
                    generation_profile="fixture-v1",
                )
            self.assertEqual(ctx.exception.code, "candidate_v2_verification_contract_mismatch")

    def test_rejects_changed_source_candidate_contract_dirty_and_local_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ws = root / "workspace"
            base, head = _init_repo(ws)
            src = project_source_subject_from_git(
                repository=ws,
                repository_id="malsabbagh/code-sensei",
                base_commit=base,
                commit=head,
            )
            vc = _sample_verification_contract()
            eb = build_execution_binding(
                component="code",
                execution_id="exec-1",
                workspace_digest=workspace_path_digest(ws),
                environment_sha256="a" * 64,
                tool_version="0.1.0a1",
                generation_profile="codex-local/1",
            )
            env = build_portable_candidate_v2(
                source_subject=src,
                verification_contract=vc,
                execution_binding=eb,
            )

            # Reject changed source / candidate / verification contract digests.
            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(env, expected_source_subject_sha256="0" * 64)
            self.assertEqual(ctx.exception.code, "candidate_v2_source_mismatch")

            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(env, expected_verification_contract_sha256="0" * 64)
            self.assertEqual(ctx.exception.code, "candidate_v2_verification_contract_mismatch")

            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(env, expected_portable_identity_sha256="0" * 64)
            self.assertEqual(ctx.exception.code, "candidate_v2_portable_identity_mismatch")

            # Reject tampered embedded documents with stale hashes.
            tampered_src = dict(env)
            tampered_src["source_subject"] = dict(src, diff_sha256="9" * 64)
            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(tampered_src)
            self.assertEqual(ctx.exception.code, "candidate_v2_source_mismatch")

            tampered_vc = dict(env)
            tampered_vc["verification_contract"] = dict(vc, suite_id="tampered")
            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(tampered_vc)
            self.assertEqual(ctx.exception.code, "candidate_v2_verification_contract_mismatch")

            # Reject extra closed-envelope keys (e.g. delivery_authorized).
            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(dict(env, delivery_authorized=True))
            self.assertEqual(ctx.exception.code, "candidate_v2_invalid")

            # Reject dirty SourceSubject construction (dirty flag or non-empty untracked digest).
            with self.assertRaises(CodeSenseiError) as ctx:
                build_source_subject(
                    repository_id="malsabbagh/code-sensei",
                    base_commit=base,
                    merge_base_commit=base,
                    commit=head,
                    tree=src["tree"],
                    diff_sha256=src["diff_sha256"],
                    dirty=True,
                )
            self.assertEqual(ctx.exception.code, "candidate_v2_source_dirty")

            with self.assertRaises(CodeSenseiError) as ctx:
                build_source_subject(
                    repository_id="malsabbagh/code-sensei",
                    base_commit=base,
                    merge_base_commit=base,
                    commit=head,
                    tree=src["tree"],
                    diff_sha256=src["diff_sha256"],
                    dirty=False,
                    untracked_sha256=hashlib.sha256(b'["extra.txt"]').hexdigest(),
                )
            self.assertEqual(ctx.exception.code, "candidate_v2_source_dirty")

            # Reject dirty tracked file in Git worktree.
            (ws / "app.py").write_text("VALUE = 999\n", encoding="utf-8")
            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(env, repository=ws)
            self.assertEqual(ctx.exception.code, "candidate_v2_source_dirty")
            (ws / "app.py").write_text("VALUE = 2\n", encoding="utf-8")

            # Reject untracked file in Git worktree.
            (ws / "extra.txt").write_text("untracked\n", encoding="utf-8")
            with self.assertRaises(CodeSenseiError) as ctx:
                project_source_subject_from_git(
                    repository=ws,
                    repository_id="malsabbagh/code-sensei",
                    base_commit=base,
                    commit=head,
                )
            self.assertEqual(ctx.exception.code, "candidate_v2_source_dirty")
            (ws / "extra.txt").unlink()

            # Reject changed candidate commit in Git worktree.
            (ws / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
            _git(ws, "add", "app.py")
            _git(ws, "commit", "-m", "moved head")
            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(env, repository=ws)
            self.assertEqual(ctx.exception.code, "candidate_v2_source_mismatch")

    def test_rejects_self_consistent_envelope_with_mismatched_diff_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ws = root / "workspace"
            base, head = _init_repo(ws)
            src = project_source_subject_from_git(
                repository=ws,
                repository_id="malsabbagh/code-sensei",
                base_commit=base,
                commit=head,
            )
            bad_src = dict(src, diff_sha256="9" * 64)
            vc = _sample_verification_contract()
            eb = build_execution_binding(
                component="code",
                execution_id="exec-bad-diff",
                workspace_digest=workspace_path_digest(ws),
                environment_sha256="a" * 64,
                tool_version="0.1.0a1",
                generation_profile="codex-local/1",
            )
            env = build_portable_candidate_v2(
                source_subject=bad_src,
                verification_contract=vc,
                execution_binding=eb,
            )
            # Self-consistent envelope passes offline digest checks...
            verify_portable_candidate_v2(env)
            # ...but fails closed when checked against the live Git diff.
            with self.assertRaises(CodeSenseiError) as ctx:
                verify_portable_candidate_v2(env, repository=ws)
            self.assertEqual(ctx.exception.code, "candidate_v2_source_mismatch")

    def test_rejects_local_filesystem_paths_in_repository_id(self):
        for bad in (
            "",
            "  malsabbagh/code-sensei",
            "/abs/local/repo",
            "/tmp/repo",
            "~/repo",
            "./repo",
            "../repo",
            "malsabbagh/../code-sensei",
            "malsabbagh\\code-sensei",
            "C:\\code\\repo",
            "C:/code/repo",
            "file:///tmp/repo",
            "FILE:///tmp/repo",
            "https://user:secret@github.com/malsabbagh/code-sensei",
            "https://github.com/malsabbagh/code-sensei?token=abc",
            "ftp://example.com/repo",
        ):
            with self.subTest(repository_id=bad), self.assertRaises(CodeSenseiError) as ctx:
                validate_repository_id(bad)
            self.assertEqual(ctx.exception.code, "candidate_v2_repository_id_invalid")

        for good in (
            "malsabbagh/code-sensei",
            "github.com/malsabbagh/code-sensei",
            "https://github.com/malsabbagh/code-sensei",
            "ssh://git@github.com/malsabbagh/code-sensei.git",
            "git@github.com:malsabbagh/code-sensei.git",
            "urn:sensei:repo:sample",
        ):
            with self.subTest(repository_id=good):
                self.assertEqual(validate_repository_id(good), good)

    def test_rejects_unsorted_duplicate_or_unknown_roles(self):
        with self.assertRaises(CodeSenseiError):
            build_verification_contract(
                policy_sha256="1" * 64,
                suite_id="s",
                oracle_sha256="2" * 64,
                fixture_sha256="3" * 64,
                required_roles=[],
            )
        with self.assertRaises(CodeSenseiError):
            build_verification_contract(
                policy_sha256="1" * 64,
                suite_id="s",
                oracle_sha256="2" * 64,
                fixture_sha256="3" * 64,
                required_roles=["code", "code"],
            )
        with self.assertRaises(CodeSenseiError):
            build_verification_contract(
                policy_sha256="1" * 64,
                suite_id="s",
                oracle_sha256="2" * 64,
                fixture_sha256="3" * 64,
                required_roles=["publisher"],
            )

    def test_historical_v1_archive_and_taskalong_urns_remain_intact(self):
        # Code #84 archival regression: historical v1 receipts and urn:taskalong:*
        # identifiers remain byte-exact and verifiable alongside additive v2.
        raw = ARCHIVE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EXPECTED_ARCHIVE_SHA256)
        archive = loads(raw)
        records = archive["records"]
        self.assertEqual(archive["application"], "taskalong")
        self.assertEqual(
            archive["sha256"],
            {key: hashlib.sha256(canonical_bytes(val)).hexdigest() for key, val in records.items()},
        )
        for name, urn in archive["schema_ids"].items():
            version = records[name]["schema_version"]
            family = "v1" if version == "1.0" else "v2.7"
            self.assertEqual(urn, f"urn:taskalong:schema:{family}:{name}")
            self.assertNotEqual(urn, schema(name, version=version)["$id"])
        self.assertEqual(records["step-receipt"]["digest"], digest(records["step-receipt"]))
        self.assertEqual(records["operation"]["digest"], digest(records["operation"]))
        self.assertEqual(records["claim"]["intent_digest"], digest(records["request"]))

        policy = portable_candidate_v2_policy()
        self.assertIs(policy["v1_modified"], False)
        self.assertIs(policy["delivery_authorized"], False)
        self.assertIsNone(policy["publication"])
        self.assertEqual(policy["fabricated_passes"], 0)


if __name__ == "__main__":
    unittest.main()
