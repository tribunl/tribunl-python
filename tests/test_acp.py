"""Pay on Complete ACP evaluator adapter tests. Mocked only,
no network, no spend. Mirrors JS A1-A12.

Run: python3 -m unittest tests.test_acp -v
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from tribunl import TribunlClient
from tribunl.acp import (
    InMemoryAcpActionStore,
    create_acp_pay_on_complete_job,
    evaluate_acp_job,
    submit_acp_deliverable,
)
from tests.test_pay_on_complete import JUDGED_S, KEY, MockBridge, verdict_task

PROVIDER = "0x1111111111111111111111111111111111111111"
EVALUATOR = "0x2222222222222222222222222222222222222222"
ASSET = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
BRIEF = "Write the memo."
DELIVERABLE = "The memo, complete with sources."


def make_agreement(finality="immediate"):
    created = []

    def create_job(params):
        created.append(params)
        return "83256"

    result = create_acp_pay_on_complete_job(
        create_job, PROVIDER, EVALUATOR, BRIEF, "100000000",
        ASSET, "base", 100, int(JUDGED_S) + 86400,
        checklist="core-research", finality=finality)
    result["created"] = created
    return result


def snapshot(agreement, **overrides):
    job = {
        "jobId": "83256",
        "provider": agreement["provider"],
        "evaluator": agreement["evaluator"],
        "amountAtomic": agreement["amountAtomic"],
        "asset": agreement["asset"],
        "network": agreement["network"],
        "status": "submitted",
    }
    job.update(overrides)
    return job


class MockSession:
    def __init__(self):
        self.calls = []

    def complete(self, reason):
        self.calls.append(("complete", reason))

    def reject(self, reason):
        self.calls.append(("reject", reason))

    def submit(self, deliverable):
        self.calls.append(("submit", deliverable))


def judge(verdict="complete", signed=True):
    task = verdict_task(verdict) if signed else verdict_task(
        verdict, leaf="", signer=False)
    bridge = MockBridge(task)
    client = TribunlClient(api_key=KEY)
    patcher = patch("tribunl.urlopen", side_effect=bridge.urlopen)
    patcher.start()
    return client, patcher


class AcpAdapterTest(unittest.TestCase):
    def run_evaluate(self, verdict="complete", signed=True,
                     finality="immediate", session=None, store=None,
                     deliverable=DELIVERABLE, job_overrides=None,
                     now_s=JUDGED_S):
        made = make_agreement(finality)
        agreement = made["agreement"]
        session = session or MockSession()
        client, patcher = judge(verdict, signed)
        try:
            result = evaluate_acp_job(
                client, session,
                snapshot(agreement, **(job_overrides or {})),
                agreement, BRIEF, deliverable, 100,
                store=store, now=lambda: now_s)
        finally:
            patcher.stop()
        return result, session, agreement

    def test_a1_buyer_locks_checklist_names_evaluator(self):
        made = make_agreement()
        self.assertEqual(made["agreement"]["checklist"], "core-research")
        self.assertRegex(made["agreement"]["checklistHash"],
                         r"^0x[0-9a-f]{64}$")
        self.assertEqual(made["created"][0]["evaluatorAddress"], EVALUATOR)

    def test_a2_evaluator_independent_of_provider(self):
        with self.assertRaisesRegex(ValueError, "independent"):
            create_acp_pay_on_complete_job(
                lambda p: "1", PROVIDER, PROVIDER, BRIEF, "1",
                ASSET, "base", 100, 1)

    def test_a3_provider_submit_binds_hash(self):
        agreement = make_agreement()["agreement"]
        session = MockSession()
        out = submit_acp_deliverable(session, agreement, DELIVERABLE)
        self.assertRegex(out["deliverableHash"], r"^0x[0-9a-f]{64}$")
        self.assertIn(out["deliverableHash"], session.calls[0][1])

    def test_a4_final_complete_completes_once(self):
        result, session, _ = self.run_evaluate("complete")
        self.assertEqual(result.state, "completed")
        self.assertEqual([c[0] for c in session.calls], ["complete"])
        self.assertIn("leaf 0x", session.calls[0][1])
        self.assertEqual(result.receipt["rail"], "acp")
        self.assertEqual(result.receipt["railJobId"], "83256")

    def test_a5_final_reject_rejects(self):
        result, session, _ = self.run_evaluate("reject")
        self.assertEqual(result.state, "rejected")
        self.assertEqual([c[0] for c in session.calls], ["reject"])
        self.assertIn("failed: claims-cited", session.calls[0][1])

    def test_a6_appeal_window_holds_complete_until_finalize(self):
        result, session, _ = self.run_evaluate(
            "complete", finality="appeal-window", now_s=JUDGED_S + 1)
        self.assertEqual(result.state, "pending-finality")
        self.assertEqual(session.calls, [])
        finalized = result.finalize(appeal_waived=True)
        self.assertEqual(finalized.state, "completed")
        self.assertEqual(len(session.calls), 1)
        again = finalized.finalize(appeal_waived=True)
        self.assertEqual(again.state, "completed")
        self.assertEqual(len(session.calls), 1)

    def test_a7_appeal_window_holds_reject_until_waiver(self):
        result, session, _ = self.run_evaluate(
            "reject", finality="appeal-window", now_s=JUDGED_S + 1)
        self.assertEqual(result.state, "pending-finality")
        self.assertEqual(session.calls, [])
        finalized = result.finalize(appeal_waived=True)
        self.assertEqual(finalized.state, "rejected")
        self.assertEqual([c[0] for c in session.calls], ["reject"])

    def test_a8_binding_mismatch_holds_no_judging(self):
        agreement = make_agreement()["agreement"]
        session = MockSession()

        class NoJudge:
            def pay_on_complete(self, *a, **k):
                raise AssertionError("must not judge")

        result = evaluate_acp_job(
            NoJudge(), session,
            snapshot(agreement, amountAtomic="999"),
            agreement, BRIEF, DELIVERABLE, 100)
        self.assertEqual(result.state, "held")
        self.assertIn("binding-mismatch: amount", result.reason)
        self.assertEqual(session.calls, [])

    def test_a9_unsigned_complete_holds(self):
        result, session, _ = self.run_evaluate("complete", signed=False)
        self.assertEqual(result.state, "held")
        self.assertEqual(session.calls, [])

    def test_a10_duplicate_returns_prior_once(self):
        store = InMemoryAcpActionStore()
        session = MockSession()
        first, _, _ = self.run_evaluate(
            "complete", session=session, store=store)
        second, _, _ = self.run_evaluate(
            "complete", session=session, store=store)
        self.assertEqual(first.state, "completed")
        self.assertEqual(second.state, "completed")
        self.assertEqual(len(session.calls), 1)

    def test_a11_replay_different_deliverable_holds(self):
        store = InMemoryAcpActionStore()
        session = MockSession()
        self.run_evaluate("complete", session=session, store=store)
        replay, _, _ = self.run_evaluate(
            "complete", session=session, store=store,
            deliverable="Different work.")
        self.assertEqual(replay.state, "held")
        self.assertIn("replay", replay.reason)
        self.assertEqual(len(session.calls), 1)

    def test_a12_action_failure_retry_settles(self):
        attempts = []

        class Flaky(MockSession):
            def complete(self, reason):
                attempts.append(reason)
                if len(attempts) == 1:
                    raise RuntimeError("rpc down")

        session = Flaky()
        first, _, _ = self.run_evaluate("complete", session=session)
        self.assertEqual(first.state, "action-failed")
        retry, _, _ = self.run_evaluate("complete", session=session)
        self.assertEqual(retry.state, "completed")
        self.assertEqual(len(attempts), 2)


if __name__ == "__main__":
    unittest.main()
