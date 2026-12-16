"""Read-only protocol qualification. Fixture pins never authorize a Code run."""

from dataclasses import replace
import hashlib
from importlib import resources
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from code_sensei.errors import CodeSenseiError
from code_sensei.integrations.review_import import (
    ReviewAdmission, ReviewCapture, ReviewImportHeld, inspect_qualification,
)
from code_sensei.integrations.reviewsensei import ReviewSenseiAdapter

FIXTURES = Path(__file__).parent / "fixtures"
PROTOCOL = FIXTURES / "review-protocol/v1"
NATIVE = FIXTURES / "review-correspondence/v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class ReviewImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = os.environ.get("CODE_SENSEI_REVIEW_EXECUTABLE") or shutil.which("review-sensei")
        if not script:
            raise unittest.SkipTest("optional installed ReviewSensei 0.9.4 is required")
        cls.reviewer = ReviewSenseiAdapter(script,
            python_executable=os.environ.get("CODE_SENSEI_REVIEW_PYTHON", sys.executable))

    def setUp(self):
        self.load_fixture()

    def load_fixture(self):
        self.files = {name: (NATIVE / name).read_bytes() for name in (
            "candidate.json", "candidate.patch", "inventory.json", "result.json", "outcome.json")}
        self.files.update({name: (PROTOCOL / name).read_bytes() for name in (
            "request.json", "review.json", "config.yml", "context.json", "snapshot.json")})
        # Independent inputs to the consumer, not digests read from a submitted packet.
        self.admission = ReviewAdmission(
            admission_id="admit.review.7", operation_id="manager.review.7", invocation_id="review.run.7",
            candidate_sha256="5f297551a5e8cb26861f12247b95ad977ba5e86ab2afeb6c9e12d14029d168ae",
            request_sha256="85502e236c212fce8d2e5ed613e1261f981802304c2624892c56edfc03100d72",
            inventory_sha256="64e46e393202de8624e9f7edcb1b006cf6a0003799e8979411898dc4c72d561d",
            snapshot_sha256="a886d2162e37933a641198ecb172f3b1c1bb56f1ccba79c53c9b1ef284d4dd9d")
        self.capture = ReviewCapture(
            operation_id="manager.review.7", invocation_id="review.run.7", request_sha256=self.admission.request_sha256,
            review_sha256="958d7c461468e0958cf1a5132c19fad8385ba724bba3a5f5e1ef33fc3ca0b835",
            result_sha256="6a35f0cf4cee87403aa601fb4f8954105c1061783dcb5cff346d2f9c647bc208",
            outcome_sha256="50d7b8daa39c4924f2e2f8756acc5d687fe432a345096014ead5f173d176267b",
            exit_code=0, execution_effect="confirmed", publication="not_requested")

    def observe(self):
        with patch("subprocess.Popen", side_effect=AssertionError("no subprocess on import")), \
             patch("socket.socket.connect", side_effect=AssertionError("no network on import")):
            return inspect_qualification(self.files, admission=self.admission, capture=self.capture, reviewer=self.reviewer)

    def test_exact_request_and_native_capture_are_replayable_not_acceptance(self):
        observation = self.observe()
        self.assertEqual(observation, self.observe())
        self.assertEqual(observation.purpose, "qualification")
        self.assertEqual(observation.candidate_sha256, self.admission.candidate_sha256)
        self.assertEqual(observation.review_sha256, self.capture.review_sha256)
        self.assertEqual(observation.execution_effect, "confirmed")
        self.assertEqual(observation.publication, "not_requested")
        self.assertFalse(observation.independently_accepted)

    def assertHeld(self, code=None):
        before = self.files.copy()
        with self.assertRaises(CodeSenseiError) as error:
            self.observe()
        if code:
            self.assertEqual(error.exception.code, code)
        self.assertEqual(error.exception.effect_outcome, "uncertain")
        self.assertFalse(error.exception.retryable)
        self.assertEqual(self.files, before)
        return error.exception

    def test_captured_bytes_and_provenance_cannot_be_interchanged(self):
        for name in tuple(self.files):
            original = self.files[name]
            with self.subTest(name=name, mode="missing"):
                del self.files[name]
                self.assertHeld()
            with self.subTest(name=name, mode="trailing-newline"):
                self.files[name] = original + b"\n"
                self.assertHeld()
            self.files[name] = original
        for field in ("admission_id", "operation_id", "invocation_id", "candidate_sha256",
                      "inventory_sha256", "snapshot_sha256", "request_sha256"):
            with self.subTest(admission=field):
                original = self.admission
                self.admission = replace(original, **{field: "a" * 64})
                self.assertHeld()
                self.admission = original
        for field in ("operation_id", "invocation_id", "request_sha256", "result_sha256",
                      "outcome_sha256", "review_sha256", "exit_code", "execution_effect", "publication"):
            with self.subTest(capture=field):
                original = self.capture
                self.capture = replace(original, **{field: False if field == "exit_code" else "b" * 64})
                self.assertHeld()
                self.capture = original
        self.capture = None
        self.assertHeld("review_import_missing")

    def test_unreadable_native_projection_is_not_proof_of_non_dispatch(self):
        malformed = self.files["review.json"].replace(b'"exit_code": 0,', b'"exit_code": 0, "exit_code": 0,')
        self.files["review.json"] = malformed
        self.capture = replace(self.capture, review_sha256=sha(malformed))
        self.assertHeld()

    def bind_variant(self, mutate):
        # Model a newly admitted test operation, recomputing all wire links
        # so the semantic check cannot pass just by detecting an old digest.
        docs = {name: json.loads(self.files[name + ".json"]) for name in ("request", "review", "result", "outcome")}
        before = {name: encode(value) for name, value in docs.items()}
        mutate(docs["request"], docs["review"], docs["result"], docs["outcome"])
        r = docs["review"]
        for name in ("request", "result", "outcome"):
            raw = encode(docs[name])
            if before[name] != raw:
                self.files[name + ".json"] = raw
                r[name + "_sha256"] = sha(raw)
        result = docs["result"]
        if before["result"] != encode(result):
            r["coverage_sha256"] = sha(encode(result["coverage"]))
            r["verdict_sha256"] = sha(encode(result["review_verdict"])) if "review_verdict" in result else None
        if before["review"] != encode(r):
            self.files["review.json"] = encode(r)
        self.admission = replace(self.admission, request_sha256=r["request_sha256"])
        self.capture = replace(self.capture, request_sha256=r["request_sha256"], result_sha256=r["result_sha256"],
            outcome_sha256=r["outcome_sha256"], review_sha256=sha(self.files["review.json"]),
            exit_code=r["exit_code"], execution_effect=r["execution_effect"], publication=r["publication"])

    def test_producer_catalog_and_normalized_digests(self):
        raw = (PROTOCOL / "catalog.json").read_bytes()
        self.assertEqual(sha(raw), "45fbbb0eda0d83d0b9608ccbd148a4b5e901650b19912fc85b4c28148d5134c4")
        catalog = json.loads(raw)
        self.assertIs(catalog["qualification_only"], True)
        root = resources.files("code_sensei.resources").joinpath("qualification", "v1", "review-protocol")
        for name, stamp in catalog["schema_sha256"].items():
            self.assertEqual(sha(root.joinpath(name).read_bytes()), stamp)
        for name, stamp in catalog["native_sha256"].items():
            self.assertEqual(sha(self.files[name]), stamp)
        for raw, stamp in ((self.files["request.json"], catalog["request"]),
                           (self.files["review.json"], catalog["examples"]["clean"]),
                           ((PROTOCOL / "finding/review.json").read_bytes(), catalog["examples"]["finding"])):
            self.assertEqual(sha(raw), stamp["sha256"])
            self.assertEqual(sha(encode(json.loads(raw))), stamp["normalized_sha256"])

        cases = (PROTOCOL / "cases.json").read_bytes()
        self.assertEqual(sha(cases), catalog["cases_sha256"])
        for case in json.loads(cases):
            with self.subTest(name=case["name"]):
                self.load_fixture()
                def alter(request, review, result, outcome):
                    documents = {"request": request, "review": review, "result": result, "outcome": outcome}
                    for path, value in case["changes"]:
                        item = documents
                        *steps, key = path.split(".")
                        for step in steps:
                            item = item[int(step)] if isinstance(item, list) else item[step]
                        item[key] = value
                self.bind_variant(alter)
                if case["expected"] == "consistent":
                    self.assertFalse(self.observe().independently_accepted)
                else:
                    self.assertHeld()

    def test_consistent_rehashing_cannot_admit_unqualified_observations(self):
        variants = {
            "unknown-version": lambda q, r, a, b: q.update(schema="sensei.review.request/2"),
            "unknown-field": lambda q, r, a, b: r.update(approved=True),
            "wrong-route": lambda q, r, a, b: q["route"].update(destination="loopback"),
            "wrong-profile": lambda q, r, a, b: q["route"].update(profile="deep-verification"),
            "stale-candidate": lambda q, r, a, b: q["candidate"].update(tree="a" * 40),
            "base": lambda q, r, a, b: q.update(base_sha="b" * 40),
            "merge-base": lambda q, r, a, b: q.update(merge_base_sha="a" * 40),
            "target": lambda q, r, a, b: b.update(pull_request_number=42),
            "reordered": lambda q, r, a, b: a["coverage"]["enumerated_paths"].reverse(),
            "no-verdict": lambda q, r, a, b: a.pop("review_verdict"),
            "conflict": lambda q, r, a, b: a["review_verdict"].update(unselected_blocking_defect=True),
            "nonintegral-wire": lambda q, r, a, b: q["budget"].update(max_provider_calls=1.0),
        }
        for label, mutate in variants.items():
            with self.subTest(case=label):
                self.load_fixture()
                self.bind_variant(mutate)
                self.assertHeld()

    def test_rehashed_native_outputs_must_still_match_the_pinned_writer(self):
        self.bind_variant(lambda q, r, a, b: a.update(summary="é" * 16384))
        self.assertFalse(self.observe().independently_accepted)

        def missing_local_identity(request, receipt, result, outcome):
            request.update(repository=None, pull_request_number=None)
            del outcome["repository"], outcome["pull_request_number"]

        variants = {
            "omitted-counter": lambda q, r, a, b: b.pop("structural_retries"),
            "implicit-null-subject": missing_local_identity,
            "nonprintable-stage": lambda q, r, a, b: b.update(stage_summary={"stage\t": "complete"}),
            "summary-byte-limit": lambda q, r, a, b: a.update(summary="é" * 16385),
        }
        for label, mutate in variants.items():
            with self.subTest(case=label):
                self.load_fixture()
                self.bind_variant(mutate)
                self.assertHeld("review_import_native")

    def test_a_live_094_claim_cannot_qualify_even_with_confirmed_evidence_and_usage(self):
        def alter(request, review, result, outcome):
            request.update(purpose="independent-cli", route={
                "provider": "local-ollama", "resolved_provider": "ollama", "profile": "local-ollama",
                "destination": "loopback", "model": "example-model"})
            result.update(provider="ollama", model=request["route"]["model"])
            outcome.update(provider_calls=1, prompt_bytes=42)

        self.bind_variant(alter)
        self.assertHeld("review_import_route")

    def test_a_recaptured_request_cannot_change_preflight_snapshot_or_invent_git_ids(self):
        for field, value in (("snapshot.json", b'{"other":"new file"}'),
                             ("context.json", b'42')):
            with self.subTest(file=field):
                self.load_fixture()
                self.files[field] = value
                key = field.removesuffix(".json") + "_sha256"
                self.bind_variant(lambda q, r, a, b: q.update({key: sha(value)}))
                self.assertHeld()
        for field, value in (("tree", "0" * 40), ("commit", "0" * 40), ("commit", "same")):
            with self.subTest(field=field, value=value):
                self.load_fixture()
                candidate = json.loads(self.files["candidate.json"])
                candidate[field] = candidate["base_commit"] if value == "same" else value
                self.files["candidate.json"] = encode(candidate)
                digest = sha(self.files["candidate.json"])
                self.admission = replace(self.admission, candidate_sha256=digest)

                def alter(request, review, result, outcome):
                    request.update(candidate=candidate, candidate_sha256=digest)
                    outcome.update(head_sha=candidate["commit"])

                self.bind_variant(alter)
                self.assertHeld()

    def test_recaptured_postimages_must_match_exact_git_files_and_index_ids(self):
        for label, mutate in (
            ("missing-addition", lambda x: x.pop("café.txt")),
            ("changed-modification", lambda x: x.update({"example.py": "changed"})),
            ("invented-deletion", lambda x: x.update({"retired.txt": "not removed"})),
        ):
            with self.subTest(case=label):
                self.load_fixture()
                snapshot = json.loads(self.files["snapshot.json"])
                mutate(snapshot)
                self.files["snapshot.json"] = encode(snapshot)
                digest = sha(self.files["snapshot.json"])
                self.admission = replace(self.admission, snapshot_sha256=digest)
                self.bind_variant(lambda q, r, a, b: q.update(snapshot_sha256=digest))
                self.assertHeld("review_import_snapshot")

    def test_rehashing_a_patch_proposal_cannot_replace_the_admitted_git_inventory(self):
        # Equivalent changed lines do not imply byte identity. A provider
        # proposal may omit Git index records on the same frozen change.
        patch = self.files["candidate.patch"]
        proposal = b"\n".join(row for row in patch.split(b"\n") if not row.startswith(b"index "))
        self.assertNotEqual(sha(proposal), sha(patch))
        candidate = json.loads(self.files["candidate.json"])
        candidate["diff_sha256"] = sha(proposal)
        self.files["candidate.patch"] = proposal
        self.files["candidate.json"] = encode(candidate)
        digest = sha(self.files["candidate.json"])
        self.admission = replace(self.admission, candidate_sha256=digest)
        self.bind_variant(lambda q, r, a, b: q.update(candidate=candidate, candidate_sha256=digest))
        self.assertHeld("review_import_invalid")

    def test_repository_identity_cannot_qualify_dot_segments(self):
        for repo in ("example/.", "example/.."):
            with self.subTest(repository=repo):
                self.load_fixture()
                def alter(request, review, result, outcome):
                    request["repository"] = outcome["repository"] = repo
                self.bind_variant(alter)
                self.assertHeld()

    def test_confirmed_advisory_with_an_open_obligation_is_not_a_clean_import(self):
        self.files.update({p.name: p.read_bytes() for p in (PROTOCOL / "finding").iterdir() if p.is_file()})
        self.capture = replace(self.capture,
            review_sha256="3cde73b4d2cb9360e011486f933eccb4893e6282353ed895afd4bc26100a93a4",
            result_sha256="79676010aed6e645addf5e97f8723ad6ed7cb387249ca7fc9f5d34d68779e557")
        receipt = json.loads(self.files["review.json"])
        self.assertEqual(sha(self.files["review.json"]), self.capture.review_sha256)
        self.assertEqual(sha(self.files["result.json"]), self.capture.result_sha256)
        self.assertEqual(sha(self.files["finding-1.json"]), receipt["findings"][0]["candidate_finding_sha256"])
        self.assertEqual(sha(self.files["verification-1.json"]), receipt["findings"][0]["verification_result_sha256"])
        self.assertEqual(receipt["exit_code"], 0)
        self.assertHeld("review_import_held")
        # Even stripping the projected finding cannot make its native evidence clean.
        del self.files["finding-1.json"], self.files["verification-1.json"]
        self.bind_variant(lambda q, r, a, b: r.update(findings=[], obligations=[]))
        self.assertHeld()

    def test_one_real_fixture_call_cannot_upgrade_legacy_evidence_on_replay(self):
        # This actual local CLI result is not the typed confirmed golden file.
        request = json.loads(self.files["request.json"])
        candidate = request["candidate"]
        subject = {"base_commit": candidate["base_commit"], "candidate_commit": candidate["commit"],
                   "candidate_tree": candidate["tree"], "diff_sha256": candidate["diff_sha256"]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            response = root / "response.json"
            response.write_bytes(b'{"summary":"No findings","comments":[]}')
            observed = self.reviewer.review(self.files["candidate.patch"], subject, config_path=PROTOCOL / "config.yml",
                expected_config_digest=request["config_sha256"], fixture_response=response,
                qualification="synthetic", invocation_dir=root / "review")

        self.assertEqual(observed.outcome["provider_calls"], 1)
        self.assertEqual(observed.result["evidence_policy"], "legacy")
        self.assertEqual(observed.result["review_verdict"]["policy_digest"], request["policy_sha256"])
        self.assertEqual(observed.originals[2], self.files["inventory.json"])
        self.files["result.json"], self.files["outcome.json"] = observed.originals[:2]
        request.update(repository=None, pull_request_number=None, evidence_policy="legacy", snapshot_sha256=None)
        self.files.pop("snapshot.json")
        self.files["request.json"] = encode(request)
        receipt = json.loads(self.files["review.json"])
        receipt.update(request_sha256=sha(self.files["request.json"]), result_sha256=sha(observed.originals[0]),
                       outcome_sha256=sha(observed.originals[1]), evidence_policy="legacy",
                       coverage_sha256=sha(encode(observed.result["coverage"])),
                       verdict_sha256=sha(encode(observed.result["review_verdict"])))
        self.files["review.json"] = encode(receipt)
        self.admission = replace(self.admission, request_sha256=receipt["request_sha256"], snapshot_sha256=None)
        self.capture = replace(self.capture, request_sha256=receipt["request_sha256"],
            result_sha256=receipt["result_sha256"], outcome_sha256=receipt["outcome_sha256"],
            review_sha256=sha(self.files["review.json"]))
        for _ in range(2):
            refused = self.assertHeld("review_import_assurance")
            self.assertIsInstance(refused, ReviewImportHeld)
            self.assertEqual(refused.capture, self.capture)
            self.assertEqual(refused.capture.execution_effect, "confirmed")
            self.assertEqual(refused.recovery_state, "none")
            self.assertEqual(refused.obligations, ())

    def test_a_valid_held_capture_preserves_obligations_and_effects_for_reconciliation(self):
        self.bind_variant(lambda q, r, a, b: r.update(
            recovery="paused", execution_effect="unknown", publication="pending",
            obligations=["review.unfinished", "review.blocker"]))
        with self.assertRaises(CodeSenseiError) as held:
            self.observe()
        error = held.exception
        self.assertEqual(error.code, "review_import_held")
        self.assertEqual(error.capture, self.capture)
        self.assertEqual(error.capture.execution_effect, "unknown")
        self.assertEqual(error.capture.publication, "pending")
        self.assertEqual(error.recovery_state, "paused")
        self.assertEqual(error.obligations, ("review.unfinished", "review.blocker"))
        self.assertNotIn("review.unfinished", str(error.to_dict()))

    def test_invalid_trust_records_and_additional_artifacts_never_supply_authority(self):
        self.files["approval.json"] = b'{"approved":true}'
        self.assertHeld()
        self.load_fixture()
        self.admission = replace(self.admission, admission_id=[])
        self.assertHeld()
        self.load_fixture()
        self.capture = json.loads(self.files["review.json"])
        self.assertHeld("review_import_missing")
