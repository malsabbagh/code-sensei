"""Source-only tests for the read-only PR preflight, not installed CLI tests."""
import copy
import unittest
from unittest import mock
from pathlib import Path
import importlib.util
from itertools import permutations

spec = importlib.util.spec_from_file_location("merge_check", Path(__file__).with_name("verify_merge_approvals.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

REPO, HEAD = "malsabbagh/code-sensei", "a" * 40
OWNER = {"id": 13791232, "login": "malsabbagh", "type": "User"}
BOT = {"id": 317764649, "login": "reviewsensei[bot]", "type": "Bot"}
OTHER = {"id": 1000, "login": "contributor", "type": "User"}
CHECK = {"name": "ReviewSensei", "head_sha": HEAD, "status": "completed",
         "conclusion": "success", "app": {"id": 4619866, "slug": "reviewsensei"}}

def pull(author):
    return {"number": 7, "state": "open", "draft": False, "base": {"ref": "main", "repo": {"full_name": REPO}},
            "head": {"sha": HEAD}, "user": author}

def verdict(actor, state="APPROVED", seq=1, sha=HEAD):
    return {"user": actor, "id": seq, "state": state, "commit_id": sha,
            "submitted_at": f"2026-10-01T10:00:{seq:02d}Z"}

class Policy(unittest.TestCase):
    def results(self, author=OWNER, reviews=None, checks=None, final=None):
        pr = pull(author)
        return gate.verify(REPO, 7, HEAD, fetch=mock.Mock(side_effect=[
            pr, [[verdict(BOT)]] if reviews is None else reviews,
            [{"check_runs": [CHECK]}] if checks is None else [{"check_runs": checks}],
            copy.deepcopy(pr) if final is None else final]))

    def test_owner_still_needs_bot_but_not_self(self):
        self.assertTrue(self.results())
        with self.assertRaises(gate.Hold):
            self.results(reviews=[[verdict(OWNER)]])

    def test_other_and_bot_authors_need_both(self):
        for author in [OTHER, {"login": "dependabot[bot]", "id": 1001, "type": "Bot"}]:
            with self.subTest(author=author):
                with self.assertRaises(gate.Hold): self.results(author)
                with self.assertRaises(gate.Hold): self.results(author, reviews=[[verdict(OWNER)]])
                self.assertTrue(self.results(author, reviews=[[verdict(BOT)], [verdict(OWNER, seq=2)]]))

    def test_wrong_actor_or_old_sha_cannot_satisfy_it(self):
        for review in [verdict({**BOT, "id": 2}), verdict({**BOT, "type":"User"}),
                       verdict({**BOT, "login": "pretender"}), verdict(BOT,sha="b"*40)]:
            with self.subTest(review=review), self.assertRaises(gate.Hold):
                self.results(reviews=[[review]])
        with self.assertRaises(gate.Hold):
            self.results(OTHER, reviews=[[verdict(BOT),verdict({**OWNER,"id":3},seq=2)]])
        with self.assertRaises(gate.Hold): self.results({**OWNER,"id":999})

    def test_last_decision_on_exact_sha_controls(self):
        for state in ["DISMISSED","CHANGES_REQUESTED"]:
            with self.assertRaises(gate.Hold):
                self.results(reviews=[[verdict(BOT,state,3)], [verdict(BOT,seq=1)]])
            with self.assertRaises(gate.Hold):
                self.results(OTHER, reviews=[[verdict(BOT),verdict(OWNER,seq=2),verdict(OWNER,state,5)]])
        self.assertTrue(self.results(reviews=[[verdict(BOT,seq=1),verdict(BOT,"COMMENTED",2)]]))
        self.assertTrue(self.results(reviews=[[verdict(BOT,"CHANGES_REQUESTED",1),verdict(BOT,seq=2)]]))

    def test_each_reviewer_needs_its_own_latest_decision_across_pages(self):
        # A fresh decision from either actor cannot overwrite the other's refusal.
        for earlier, later in ((BOT, OWNER), (OWNER, BOT)):
            with self.subTest(earlier=earlier):
                pages = [[verdict(later, seq=4), verdict(earlier, seq=1)],
                         [verdict(earlier, "DISMISSED", 3), verdict(later, seq=2)]]
                with self.assertRaises(gate.Hold):
                    self.results(OTHER, reviews=pages)
                pages[0].append(verdict(earlier, seq=5))
                evidence = self.results(OTHER, reviews=pages)
                self.assertEqual({evidence["native_app_review_id"], evidence["owner_review_id"]}, {4, 5})

    def test_conflicting_verdicts_at_same_second_hold_in_either_input_order(self):
        a = verdict(BOT, seq=5)
        b = {**verdict(BOT, "CHANGES_REQUESTED", 3), "submitted_at": a["submitted_at"]}
        for pages in ([[a], [b]], [[b], [a]]):
            with self.assertRaises(gate.Hold):
                self.results(reviews=pages)
            self.assertEqual(self.results(reviews=pages + [[verdict(BOT, seq=6)]])["native_app_review_id"], 6)

    def test_order_independence_for_multiple_equal_timestamp_reviews(self):
        for states in (("APPROVED", "APPROVED", "CHANGES_REQUESTED"),
                       ("APPROVED", "DISMISSED", "APPROVED"),
                       ("APPROVED", "APPROVED", "APPROVED")):
            rows = [{**verdict(BOT, state, rid), "submitted_at": "2026-10-01T10:00:00Z"}
                    for rid, state in enumerate(states, 1)]
            for first, second, third in permutations(rows):
                pages = [[first], [second, third]]
                with self.subTest(states=states, order=[first["id"], second["id"], third["id"]]):
                    if set(states) == {"APPROVED"}:
                        self.assertEqual(self.results(reviews=pages)["native_app_review_id"], 3)
                    else:
                        with self.assertRaises(gate.Hold):
                            self.results(reviews=pages)

    def test_malformed_check_pages_never_create_positive_or_untyped_verdict(self):
        for pages in ({"check_runs": [CHECK]}, [None], [{"x": []}], [{"check_runs": None}],
                      [{"check_runs": {}}], [{"check_runs": [CHECK]}, {"check_runs": [None]}]):
            with self.subTest(pages=pages), self.assertRaisesRegex(gate.Hold, "check.run inventory"):
                gate.verify(REPO, 7, HEAD, fetch=mock.Mock(side_effect=[pull(OWNER), [[verdict(BOT)]], pages]))

    def test_source_ownership_and_supported_repositories(self):
        self.assertEqual(gate.REPOSITORIES, {"malsabbagh/code-sensei", "malsabbagh/manager-sensei",
                                            "malsabbagh/qa-sensei"})
        rules = (Path(__file__).resolve().parents[1] / "CODEOWNERS").read_text().splitlines()
        self.assertEqual([r.split() for r in rules if r.strip() and not r.lstrip().startswith("#")],
                         [["*", "@" + gate.OWNER[1]]])
        unused = mock.Mock()
        with self.assertRaises(gate.Hold):
            gate.verify(REPO + "-other", 7, HEAD, fetch=unused)
        unused.assert_not_called()

    def test_check_requires_exact_app_sha_and_success(self):
        for checks in [[], [CHECK,CHECK], [{**CHECK,"conclusion":"neutral"}],
                       [{**CHECK,"conclusion":"skipped"}], [{**CHECK,"status":"in_progress"}],
                       [{**CHECK,"head_sha":"e"*40}], [{**CHECK,"app":{"id":1,"slug":"reviewsensei"}}]]:
            with self.subTest(checks=checks), self.assertRaises(gate.Hold): self.results(checks=checks)

    def test_pr_must_still_be_open_non_draft_same_head_and_target(self):
        pr = pull(OWNER)
        for final in [{**pr,"state":"closed"}, {**pr,"draft":True}, {**pr,"head":{"sha":"c"*40}},
                      {**pr,"base":{"ref":"other","repo":{"full_name":REPO}}}, pull(OTHER)]:
            with self.subTest(final=final), self.assertRaises(gate.Hold): self.results(final=final)

    def test_malformed_actor_review_never_creates_approval(self):
        for modify in [{"commit_id":None}, {"id":True}, {"submitted_at":"no-time"}, {"state":"MYSTERY"}]:
            with self.subTest(modify=modify), self.assertRaises(gate.Hold):
                self.results(reviews=[[verdict(BOT),{**verdict(BOT,seq=2),**modify}]])

    def test_missing_native_decision_fields_hold_for_api_callers(self):
        for field in ("user", "id", "state", "commit_id", "submitted_at"):
            row = verdict(BOT, seq=2)
            del row[field]
            with self.subTest(field=field), self.assertRaises(gate.Hold):
                self.results(reviews=[[verdict(BOT), row]])
        for field, bad in (("state", {}), ("commit_id", True), ("submitted_at", 12)):
            with self.subTest(field=field), self.assertRaises(gate.Hold):
                self.results(reviews=[[verdict(BOT), {**verdict(BOT, seq=2), field: bad}]])

    def test_malformed_check_record_cannot_hide_beside_a_valid_row(self):
        for delta in ({"name": 7}, {"head_sha": True}, {"status": []}, {"conclusion": 0},
                      {"app": {**CHECK["app"], "id": True}}, {"app": {"id": 4619866}}):
            with self.subTest(delta=delta), self.assertRaisesRegex(gate.Hold, "check.run inventory"):
                self.results(checks=[CHECK, {**CHECK, **delta}])

    def test_duplicate_native_review_holds(self):
        with self.assertRaises(gate.Hold):
            self.results(reviews=[[verdict(BOT)],[verdict(BOT)]])

    def test_cli_fails_closed_on_missing_data(self):
        with mock.patch.object(gate, "fetch_gh", side_effect=OSError("unavailable")):
            self.assertNotEqual(gate.main(["--repo",REPO,"--pr","7","--head",HEAD]),0)

    def test_cli_rejects_invalid_coordinates_without_contacting_github(self):
        with mock.patch.object(gate, "fetch_gh", side_effect=AssertionError("unexpected request")):
            self.assertNotEqual(gate.main(["--repo","anotherorg/project","--pr","7","--head",HEAD]),0)
            self.assertNotEqual(gate.main(["--repo",REPO,"--pr","0","--head",HEAD]),0)
            self.assertNotEqual(gate.main(["--repo",REPO,"--pr","7","--head","abbrev"]),0)
