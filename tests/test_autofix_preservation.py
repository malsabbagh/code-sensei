"""Consolidated regression test preserving #122, #123, and #124 boundaries."""
from __future__ import annotations

import copy
import os
import sys
import unittest
from unittest.mock import patch

from code_sensei import autofix_oracle
from code_sensei.errors import CodeSenseiError
from code_sensei.validation import digest


@unittest.skipUnless(os.name == "posix" and sys.platform in {"darwin", "linux"}, "POSIX installed-owner suites")
class AutofixPreservationTests(unittest.TestCase):
    def _case(self, module, cls_name):
        case = getattr(module, cls_name)()
        case.setUp()
        self.addCleanup(case.doCleanups)
        return case

    def test_122_verification_rejects_dispute_extra_file_swap_and_replays_zero_checks(self):
        import test_autofix_verify as verify_mod

        case = self._case(verify_mod, "VerificationTests")
        with patch.object(autofix_oracle, "observe", wraps=autofix_oracle.observe) as observe:
            before, proposal = case.ready()
            self.assertNotIn("publication", proposal)
            self.assertIsNone(before["publication"])
            self.assertFalse(before["independently_accepted"])

            receipt = case.command("verify")
            self.assertEqual(receipt["status"], "verified")
            self.assertIsNone(receipt["publication"])
            self.assertFalse(receipt["independently_accepted"])
            self.assertEqual(observe.call_count, 2)
            self.assertEqual(case.dispatch.call_count, 1)

            # Replay stored proof without executing checks or provider again.
            self.assertEqual(case.command("baseline", "--read-only"), before)
            self.assertEqual(case.command("verify", "--read-only"), receipt)
            self.assertEqual(case.command("verify"), receipt)
            self.assertEqual(observe.call_count, 2)
            self.assertEqual(case.dispatch.call_count, 1)

            # Swapped receipt (candidate placed into baseline slot) fails closed.
            original_baseline = case.store.setting(case.key("baseline"))
            case.store.set_setting(case.key("baseline"), receipt)
            case.command("verify", error="autofix_verification_mismatch")
            case.store.set_setting(case.key("baseline"), original_baseline)
            self.assertEqual(observe.call_count, 2)

            # Forged positive receipt retaining original tree fails closed.
            forged = copy.deepcopy(receipt)
            forged["tree_sha"] = case.request["tree_sha"]
            forged["digest"] = digest(forged)
            case.store.set_setting(case.key("candidate"), forged)
            case.command("verify", "--read-only", error="autofix_verification_mismatch")
            self.assertEqual(observe.call_count, 2)

        # Disputed already-passing baseline never dispatches a worker.
        disputed_case = self._case(verify_mod, "VerificationTests")
        disputed_case.rules["checks"][0].update(before=0, expected=1)
        disputed_case.pin()
        disputed = disputed_case.command("baseline")
        self.assertEqual(disputed["status"], "disputed")
        self.assertIsNone(disputed["publication"])
        self.assertIsNone(disputed["candidate"])
        disputed_case.dispatch.assert_not_called()

        # Extra out-of-scope file is rejected upstream without writing or verifying.
        scope_case = self._case(verify_mod, "VerificationTests")
        scope_case.changes["extra.py"] = "out of scope\n"
        scope_case.command("baseline")
        proposal = scope_case.command("propose")
        self.assertNotEqual(proposal["state"], "proposal_ready")
        self.assertNotIn("publication", proposal)
        with self.assertRaises(CodeSenseiError):
            scope_case.service.autofix_verify(
                request=scope_case.request,
                repository=scope_case.repo,
                oracle=scope_case.oracle,
            )
        self.assertFalse((scope_case.repo / "extra.py").exists())
        self.assertIsNone(scope_case.store.setting(scope_case.key("candidate")))

    def test_123_hosted_controller_recovers_across_restart_with_zero_extra_calls(self):
        import test_autofix_host as host_mod

        case = self._case(host_mod, "ControllerTests")
        before = case.before()
        self.assertIsNone(before["publication"])

        # Interrupt after native generation completes, before receipt ACK is written.
        case.interrupt(after_generation=True)
        self.assertEqual(case.count(), 1)
        receipt_path = case.paths["controller"] / "propose-receipt.json"
        self.assertFalse(receipt_path.exists())

        # Independent restarted job recovers the original proposal with 0 extra calls.
        recovered = case.call("read", job=case.second)
        self.assertEqual(recovered["state"], "proposal_ready")
        self.assertNotIn("publication", recovered)
        self.assertEqual(case.count(), 1)

        replayed = case.call("propose", job=case.second)
        self.assertEqual(replayed, recovered)
        self.assertTrue(receipt_path.is_file())
        self.assertEqual(case.count(), 1)

        proof = case.call("verify", job=case.second)
        self.assertEqual(proof["status"], "verified")
        self.assertIsNone(proof["publication"])
        self.assertFalse(proof["independently_accepted"])
        self.assertEqual(case.count(), 1)

    def test_124_publisher_enforces_expected_head_and_idempotent_readback(self):
        import test_autofix_publish as publish_mod

        # Moved head during atomic conditional update must be held with no commit.
        raced = self._case(publish_mod, "PublisherTests")
        raced.api.before = lambda: setattr(raced.api, "head", publish_mod.MOVED)
        held = raced.send()
        self.assertEqual(held["status"], "held")
        self.assertEqual(raced.api.head, publish_mod.MOVED)
        self.assertFalse(raced.api.commits)
        self.assertEqual(raced.send()["status"], "held")
        self.assertEqual(len(raced.api.mutations), 1)

        # Normal conditional write records exact expectedHeadOid and replays idempotently.
        clean = self._case(publish_mod, "PublisherTests")
        confirmed = clean.send()
        self.assertEqual(confirmed["status"], "confirmed")
        self.assertEqual(clean.api.mutations[0]["expectedHeadOid"], clean.request["head_sha"])
        self.assertEqual(clean.send(read=True), confirmed)
        self.assertEqual(clean.send(), confirmed)
        self.assertEqual(len(clean.api.mutations), 1)


if __name__ == "__main__":
    unittest.main()
