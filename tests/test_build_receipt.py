"""Acceptance tests for Code #100 build receipts and standalone lineage verification."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from code_sensei.api import RunService
from code_sensei.build_receipt import (
    RECEIPT_SCHEMA,
    VERIFICATION_SCHEMA,
    _load_schema,
    read_build_receipt,
    record_build_receipt,
    verify_build_receipt,
)
from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "GIT_AUTHOR_NAME": "Builder Test",
            "GIT_AUTHOR_EMAIL": "builder@example.invalid",
            "GIT_COMMITTER_NAME": "Builder Test",
            "GIT_COMMITTER_EMAIL": "builder@example.invalid",
            "GIT_AUTHOR_DATE": "2026-12-20T00:00:00+00:00",
            "GIT_COMMITTER_DATE": "2026-12-20T00:00:00+00:00",
        },
    )
    return proc.stdout.strip()


def _build_fixture_repo(root: Path) -> tuple[Path, str, str, str, str]:
    repo = root / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")

    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "story candidate")
    head = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", f"{head}^{{tree}}")
    diff = subprocess.run(
        ["git", "-C", str(repo), "diff", "--no-ext-diff", "--no-textconv", "--binary", base, head, "--"],
        capture_output=True,
        check=True,
    ).stdout
    return repo, base, head, tree, _sha(diff)


def _attestation(
    *,
    operation_id: str,
    stage: str,
    scope: str,
    base_commit: str,
    commit: str,
    tree: str,
    diff_sha256: str,
    recipe_sha256: str,
    materials_sha256: str,
    output_sha256: str,
    builder_id: str = "docker-buildx-29.4",
    builder_profile: str = "oci-local/1",
    platform: str = "linux/amd64",
    output_kind: str = "oci-image",
    digest_algorithm: str = "sha256",
    digest_scope: str = "platform_manifest",
) -> dict:
    return {
        "producer": "code-sensei-builder/1",
        "operation_id": operation_id,
        "stage": stage,
        "scope": scope,
        "base_commit": base_commit,
        "commit": commit,
        "tree": tree,
        "diff_sha256": diff_sha256,
        "recipe_sha256": recipe_sha256,
        "materials_sha256": materials_sha256,
        "builder_id": builder_id,
        "builder_profile": builder_profile,
        "platform": platform,
        "output_kind": output_kind,
        "digest_algorithm": digest_algorithm,
        "digest_scope": digest_scope,
        "output_sha256": output_sha256,
    }


def _request(
    repo: Path,
    base: str,
    head: str,
    tree: str,
    diff_sha: str,
    *,
    operation_id: str,
    stage: str = "pre_merge",
    scope: str = "integrated_feature",
    output_sha256: str = "a" * 64,
    recipe_sha256: str = "b" * 64,
    materials_sha256: str = "c" * 64,
    builder_id: str = "docker-buildx-29.4",
    builder_profile: str = "oci-local/1",
    platform: str = "linux/amd64",
    with_attestation: bool = True,
) -> dict:
    req = {
        "operation_id": operation_id,
        "plan_sha256": "d" * 64,
        "revision": "rev-1",
        "scope": scope,
        "stage": stage,
        "repository": str(repo.resolve()),
        "base_commit": base,
        "commit": head,
        "recipe_sha256": recipe_sha256,
        "materials_sha256": materials_sha256,
        "builder_id": builder_id,
        "builder_profile": builder_profile,
        "platform": platform,
        "output_kind": "oci-image",
        "digest_algorithm": "sha256",
        "digest_scope": "platform_manifest",
        "output_sha256": output_sha256,
    }
    if with_attestation:
        req["attestation"] = _attestation(
            operation_id=operation_id,
            stage=stage,
            scope=scope,
            base_commit=base,
            commit=head,
            tree=tree,
            diff_sha256=diff_sha,
            recipe_sha256=recipe_sha256,
            materials_sha256=materials_sha256,
            output_sha256=output_sha256,
            builder_id=builder_id,
            builder_profile=builder_profile,
            platform=platform,
        )
    return req


class BuildReceiptTests(unittest.TestCase):
    def test_pre_merge_and_landed_distinct_identities_same_and_different_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base, head, tree, diff_sha = _build_fixture_repo(root)
            # Create a distinct local landing commit with the exact same Git tree.
            landed = _git(repo, "commit-tree", tree, "-p", head, "-m", "landed")
            store = Store(root / "state")
            try:
                pre = record_build_receipt(
                    store,
                    _request(repo, base, head, tree, diff_sha, operation_id="op-pre-1", stage="pre_merge", output_sha256="1" * 64),
                )
                land_same = record_build_receipt(
                    store,
                    _request(repo, base, landed, tree, diff_sha, operation_id="op-land-same", stage="landed", scope="release", output_sha256="1" * 64),
                )
                land_diff = record_build_receipt(
                    store,
                    _request(repo, base, landed, tree, diff_sha, operation_id="op-land-diff", stage="landed", scope="release", output_sha256="2" * 64),
                )
                for rec in (pre, land_same, land_diff):
                    self.assertEqual(rec["receipt"]["schema"], RECEIPT_SCHEMA)
                    Draft202012Validator(_load_schema("build-receipt")).validate(rec["receipt"])
                    self.assertTrue(rec["receipt"]["authenticated"])
                self.assertNotEqual(pre["receipt"]["receipt_id"], land_same["receipt"]["receipt_id"])
                self.assertNotEqual(pre["receipt"]["operation_id"], land_same["receipt"]["operation_id"])
                self.assertEqual(pre["receipt"]["output_sha256"], land_same["receipt"]["output_sha256"])
                self.assertNotEqual(pre["receipt"]["output_sha256"], land_diff["receipt"]["output_sha256"])

                # Exact replay returns original without rebuilding; conflicting payload is refused.
                replay = record_build_receipt(
                    store,
                    _request(repo, base, head, tree, diff_sha, operation_id="op-pre-1", stage="pre_merge", output_sha256="1" * 64),
                )
                self.assertTrue(replay["replayed"])
                self.assertEqual(replay["receipt_sha256"], pre["receipt_sha256"])
                with self.assertRaises(CodeSenseiError) as conflict:
                    record_build_receipt(
                        store,
                        _request(repo, base, head, tree, diff_sha, operation_id="op-pre-1", stage="pre_merge", output_sha256="9" * 64),
                    )
                self.assertEqual(conflict.exception.code, "build_operation_conflict")
            finally:
                store.close()

            # Restart recovery from durable State without rebuilding; missing op fails closed.
            reopened = Store(root / "state")
            try:
                recovered = read_build_receipt(reopened, operation_id="op-land-same")
                self.assertEqual(recovered["receipt"]["receipt_id"], land_same["receipt"]["receipt_id"])
                by_id = read_build_receipt(reopened, receipt_id=pre["receipt"]["receipt_id"])
                self.assertEqual(by_id["receipt"]["operation_id"], "op-pre-1")
                with self.assertRaises(CodeSenseiError) as missing:
                    read_build_receipt(reopened, operation_id="op-missing")
                self.assertEqual(missing.exception.code, "build_receipt_not_found")
            finally:
                reopened.close()

    def test_verify_build_receipt_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base, head, tree, diff_sha = _build_fixture_repo(root)
            store = Store(root / "state")
            try:
                saved = record_build_receipt(
                    store,
                    _request(repo, base, head, tree, diff_sha, operation_id="op-ver-1", stage="pre_merge", output_sha256="a" * 64),
                )
                unauth = record_build_receipt(
                    store,
                    _request(repo, base, head, tree, diff_sha, operation_id="op-unauth-1", stage="pre_merge", output_sha256="a" * 64, with_attestation=False),
                )
            finally:
                store.close()

            obs_ok = {
                "observed_artifact_sha256": "a" * 64,
                "output_kind": "oci-image",
                "digest_algorithm": "sha256",
                "digest_scope": "platform_manifest",
            }
            good = verify_build_receipt(saved["receipt"], obs_ok, attestation=saved["attestation"])
            self.assertEqual(good["schema"], VERIFICATION_SCHEMA)
            self.assertTrue(good["artifact_match"])
            self.assertEqual(good["lineage_status"], "verified")
            self.assertTrue(good["source_qualified"])

            # Equal output digest with caller-supplied authenticated=True but missing attestation stays unverified.
            fake_auth = dict(unauth["receipt"], authenticated=True)
            unv = verify_build_receipt(fake_auth, obs_ok)
            self.assertTrue(unv["artifact_match"])
            self.assertEqual(unv["lineage_status"], "unverified")
            self.assertFalse(unv["source_qualified"])

            # Missing attestation on an authenticated receipt stays unverified.
            no_att = verify_build_receipt(saved["receipt"], obs_ok)
            self.assertTrue(no_att["artifact_match"])
            self.assertEqual(no_att["lineage_status"], "unverified")

            # Equal output digest with conflicting stage/recipe/materials/builder/platform/commit yields mismatch.
            for field, bad_val in (
                ("stage", "landed"),
                ("recipe_sha256", "f" * 64),
                ("materials_sha256", "e" * 64),
                ("builder_id", "other-builder"),
                ("platform", "linux/arm64"),
                ("commit", "0" * 40),
            ):
                with self.subTest(field=field):
                    res = verify_build_receipt(saved["receipt"], obs_ok, expected={field: bad_val}, attestation=saved["attestation"])
                    self.assertTrue(res["artifact_match"])
                    self.assertEqual(res["lineage_status"], "mismatch")
                    self.assertFalse(res["source_qualified"])

            # Wrong observed image digest yields artifact_match=False, mismatch.
            wrong_img = verify_build_receipt(saved["receipt"], dict(obs_ok, observed_artifact_sha256="3" * 64), attestation=saved["attestation"])
            self.assertFalse(wrong_img["artifact_match"])
            self.assertEqual(wrong_img["lineage_status"], "mismatch")

            # Different digest_scope (e.g. manifest vs config) cannot be equated -> artifact_match=None, unverified.
            wrong_scope = verify_build_receipt(saved["receipt"], dict(obs_ok, digest_scope="image_config"), attestation=saved["attestation"])
            self.assertIsNone(wrong_scope["artifact_match"])
            self.assertEqual(wrong_scope["lineage_status"], "unverified")

            # Unknown/typo'd expected keys are refused rather than silently skipped.
            with self.assertRaises(CodeSenseiError) as unk_exp:
                verify_build_receipt(saved["receipt"], obs_ok, expected={"committ": head}, attestation=saved["attestation"])
            self.assertEqual(unk_exp.exception.code, "build_receipt_invalid")

            # Caller-supplied bare authenticated flag in record request is refused.
            store2 = Store(root / "state2")
            try:
                bad_req = _request(repo, base, head, tree, diff_sha, operation_id="op-bad-flag", with_attestation=False)
                bad_req["authenticated"] = True
                with self.assertRaises(CodeSenseiError) as err:
                    record_build_receipt(store2, bad_req)
                self.assertEqual(err.exception.code, "build_receipt_invalid")
            finally:
                store2.close()

    def test_cli_record_read_verify_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base, head, tree, diff_sha = _build_fixture_repo(root)
            state = root / "state"
            req_path = root / "req.json"
            req_path.write_bytes(canonical_bytes(_request(repo, base, head, tree, diff_sha, operation_id="op-cli-1")))

            rec = subprocess.run(
                [sys.executable, "-m", "code_sensei", "--state-dir", str(state), "build-receipt", "--action", "record", "--request", str(req_path), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(rec.returncode, 0, rec.stderr or rec.stdout)
            rec_data = json.loads(rec.stdout)["data"]

            read = subprocess.run(
                [sys.executable, "-m", "code_sensei", "--state-dir", str(state), "build-receipt", "--action", "read", "--operation-id", "op-cli-1", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(read.returncode, 0, read.stderr or read.stdout)
            self.assertEqual(json.loads(read.stdout)["data"]["receipt"]["receipt_id"], rec_data["receipt"]["receipt_id"])

            rcpt_path = root / "receipt.json"
            att_path = root / "att.json"
            obs_path = root / "obs.json"
            rcpt_path.write_bytes(canonical_bytes(rec_data["receipt"]))
            att_path.write_bytes(canonical_bytes(rec_data["attestation"]))
            obs_path.write_bytes(canonical_bytes({
                "observed_artifact_sha256": "a" * 64,
                "output_kind": "oci-image",
                "digest_algorithm": "sha256",
                "digest_scope": "platform_manifest",
            }))

            ver_ok = subprocess.run(
                [sys.executable, "-m", "code_sensei", "build-receipt", "--action", "verify", "--receipt", str(rcpt_path), "--observation", str(obs_path), "--attestation", str(att_path), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ver_ok.returncode, 0, ver_ok.stderr or ver_ok.stdout)
            self.assertTrue(json.loads(ver_ok.stdout)["data"]["source_qualified"])

            ver_unv = subprocess.run(
                [sys.executable, "-m", "code_sensei", "build-receipt", "--action", "verify", "--receipt", str(rcpt_path), "--observation", str(obs_path), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ver_unv.returncode, 3)
            self.assertEqual(json.loads(ver_unv.stdout)["data"]["lineage_status"], "unverified")

            # Verify RunService wrapper works cleanly as well.
            svc = RunService(state)
            try:
                self.assertEqual(svc.read_build_receipt(operation_id="op-cli-1")["receipt"]["receipt_id"], rec_data["receipt"]["receipt_id"])
            finally:
                svc.close()


if __name__ == "__main__":
    unittest.main()
