"""Pay on Complete Python parity tests. Mocked HTTP only.

Mirrors the JS SDK pay-on-complete tests and the 15 conformance
items in tribunl-spec conformance/. No network, no spend.

Run: python3 -m unittest tests.test_pay_on_complete -v
"""

import asyncio
import json
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import tribunl
from tribunl import InputRequiredError, TribunlClient

KEY = "test-key-secret-value"
JUDGED_AT = "2026-01-01T00:00:00.000Z"
JUDGED_S = 1767225600.0
DEADLINE_S = JUDGED_S + 48 * 60 * 60
SIGNER = "0x2e00640fb3a1bef2a12dbe6c77a995178c782f43"
EVALUATOR = "0xEE06d152480b1D5A99047E803018F0B4B8ccd1d1"


class FakeResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()
        self.status = 200

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def verdict_task(verdict="complete", leaf=None, signer=None,
                 checks=None):
    if leaf is None:
        leaf = "0x" + "ab" * 32
    data = {
        "verdict": verdict,
        "leaf": leaf,
        "rubricVersion": "core@1.0.0",
        "receiptUrl": "https://thetribunl.com/verdicts/task-1",
        "evidenceBundle": {
            "jobId": 9000000011,
            "verdict": verdict,
            "evidenceHash": "0x" + "11" * 32,
            "evaluator": EVALUATOR if signer is None else signer,
            "judgedAt": JUDGED_AT,
            "checks": checks if checks is not None else [
                {"id": "claims-cited",
                 "result": "pass" if verdict == "complete"
                 else "fail",
                 "detail": "detail"}],
        },
    }
    if signer is not False:
        data["tvfSigner"] = SIGNER if signer is None else signer
    return {
        "id": "task-1",
        "status": {"state": "TASK_STATE_COMPLETED"},
        "artifacts": [
            {"name": "tribunl-verdict-text",
             "parts": [{"text": f"{verdict}: summary"}]},
            {"name": "tribunl-verdict-data",
             "parts": [{"data": data}]},
        ],
    }


class MockBridge:
    """Submit returns task-1, poll returns the scripted task."""

    def __init__(self, task=None, mode="verdict"):
        self.task = task if task is not None else verdict_task()
        self.mode = mode
        self.submits = 0
        self.lock = threading.Lock()

    def urlopen(self, request, timeout=None):
        method = request.get_method()
        if method == "POST":
            with self.lock:
                self.submits += 1
            return FakeResponse(
                {"result": {"task": {"id": "task-1"}}})
        if self.mode == "payment":
            return FakeResponse({
                "id": "task-1",
                "status": {
                    "state": "TASK_STATE_AUTH_REQUIRED",
                    "message": {"parts": [{"text":
                        "Pay here: https://checkout.example/pay "
                        "$2.00"}]}}})
        if self.mode == "failed":
            return FakeResponse({
                "id": "task-1",
                "status": {
                    "state": "TASK_STATE_FAILED",
                    "message": {"parts": [
                        {"text": "judging failed"}]}}})
        if self.mode == "working":
            return FakeResponse(
                {"id": "task-1",
                 "status": {"state": "TASK_STATE_WORKING"}})
        task = self.task() if callable(self.task) else self.task
        return FakeResponse(task)


class PayOnCompleteTests(unittest.TestCase):
    def make_client(self, bridge):
        client = TribunlClient(api_key=KEY)
        patcher = patch("tribunl.urlopen", side_effect=bridge.urlopen)
        patcher.start()
        self.addCleanup(patcher.stop)
        sleep = patch("tribunl.time.sleep", lambda s: None)
        sleep.start()
        self.addCleanup(sleep.stop)
        return client

    def call(self, client, release, **extra):
        kwargs = {
            "checklist": "core-research",
            "brief": "Check this note against its sources.",
            "deliverable": "The delivered note.",
            "sources": [{"id": "S1",
                         "url": "https://example.com/source"}],
            "job_value_usd": 500,
            "now": lambda: JUDGED_S,
        }
        kwargs.update(extra)
        return client.pay_on_complete(
            kwargs.pop("brief"), kwargs.pop("deliverable"),
            release, **kwargs)

    # 1 complete-immediate-releases-once
    def test_complete_immediate_releases_once_full_receipt(self):
        bridge = MockBridge()
        client = self.make_client(bridge)
        seen = []

        def release(ctx):
            seen.append(ctx.idempotency_key)
            return "paid"

        result = self.call(
            client, release, finality="immediate",
            idempotency_key="agree-1", rail="acp",
            rail_job_id="job-9")
        self.assertEqual(result.state, "released")
        self.assertTrue(result.released)
        self.assertEqual(result.release_result, "paid")
        self.assertEqual(seen, ["agree-1"])
        receipt = result.receipt
        self.assertEqual(receipt["specVersion"], "0.1")
        self.assertEqual(receipt["verdict"], "complete")
        self.assertEqual(receipt["releaseState"], "released")
        self.assertIsNone(receipt["reason"])
        self.assertEqual(receipt["checklistId"], "core-research")
        self.assertRegex(receipt["deliverableHash"],
                         r"^0x[0-9a-f]{64}$")
        self.assertEqual(receipt["leaf"], "0x" + "ab" * 32)
        self.assertEqual(receipt["signer"], SIGNER)
        self.assertEqual(receipt["appealDeadline"],
                         "2026-01-03T00:00:00.000Z")
        self.assertEqual(receipt["rail"], "acp")
        self.assertEqual(receipt["railJobId"], "job-9")
        self.assertEqual(receipt["jobValueUsd"], 500)
        self.assertNotIn(KEY, json.dumps(result.to_dict()))

    # 2 reject-holds
    def test_reject_holds_failed_checks(self):
        bridge = MockBridge(verdict_task("reject"))
        client = self.make_client(bridge)
        releases = []
        result = self.call(
            client, lambda ctx: releases.append(1),
            finality="immediate")
        self.assertEqual(result.state, "held")
        self.assertEqual(result.receipt["reason"], "reject")
        self.assertEqual(result.receipt["verdict"], "reject")
        self.assertEqual(len(result.receipt["failedChecks"]), 1)
        self.assertEqual(releases, [])

    # 3 pending-finality-finalize
    def test_pending_finality_finalize_after_deadline(self):
        bridge = MockBridge()
        client = self.make_client(bridge)
        clock = [JUDGED_S]
        releases = []
        result = self.call(
            client, lambda ctx: releases.append(1),
            now=lambda: clock[0])
        self.assertEqual(result.state, "pending-finality")
        self.assertEqual(result.receipt["reason"], "appeal-window")
        self.assertEqual(releases, [])
        early = result.finalize()
        self.assertEqual(early.state, "pending-finality")
        self.assertEqual(releases, [])
        clock[0] = DEADLINE_S
        done = result.finalize()
        self.assertEqual(done.state, "released")
        self.assertEqual(releases, [1])
        again = done.finalize()
        self.assertEqual(again.state, "released")
        self.assertEqual(releases, [1])
        self.assertEqual(bridge.submits, 1)

    # 4 appeal-waiver-finalizes
    def test_appeal_waiver_finalizes(self):
        bridge = MockBridge()
        client = self.make_client(bridge)
        releases = []
        result = self.call(
            client, lambda ctx: releases.append(1),
            appeal_waived=True)
        self.assertEqual(result.state, "released")
        self.assertEqual(releases, [1])

        bridge2 = MockBridge()
        client2 = self.make_client(bridge2)
        releases2 = []
        pending = self.call(
            client2, lambda ctx: releases2.append(1),
            idempotency_key="waive-2")
        self.assertEqual(pending.state, "pending-finality")
        done = pending.finalize(appeal_waived=True)
        self.assertEqual(done.state, "released")
        self.assertEqual(releases2, [1])

    # 5 duplicate-sequential, 6 duplicate-concurrent
    def test_duplicate_sequential_and_concurrent(self):
        bridge = MockBridge()
        client = self.make_client(bridge)
        releases = []
        lock = threading.Lock()

        def release(ctx):
            with lock:
                releases.append(1)

        results = []
        threads = [
            threading.Thread(target=lambda: results.append(
                self.call(client, release, finality="immediate",
                          idempotency_key="dup-1")))
            for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        again = self.call(client, release, finality="immediate",
                          idempotency_key="dup-1")
        self.assertTrue(all(r.state == "released"
                            for r in results))
        self.assertEqual(again.state, "released")
        self.assertEqual(bridge.submits, 1)
        self.assertEqual(releases, [1])

    def test_duplicate_after_deadline_finalizes(self):
        bridge = MockBridge()
        client = self.make_client(bridge)
        clock = [JUDGED_S]
        releases = []
        first = self.call(
            client, lambda ctx: releases.append(1),
            idempotency_key="dup-2", now=lambda: clock[0])
        self.assertEqual(first.state, "pending-finality")
        clock[0] = DEADLINE_S + 1
        second = self.call(
            client, lambda ctx: releases.append(1),
            idempotency_key="dup-2", now=lambda: clock[0])
        self.assertEqual(second.state, "released")
        self.assertEqual(releases, [1])
        self.assertEqual(bridge.submits, 1)

    # 7 payment-required-holds
    def test_payment_required_holds(self):
        bridge = MockBridge(mode="payment")
        client = self.make_client(bridge)
        releases = []
        result = self.call(client, lambda ctx: releases.append(1))
        self.assertEqual(result.state, "held")
        self.assertEqual(result.receipt["reason"],
                         "payment-required")
        self.assertEqual(
            result.payment_required.checkout_url,
            "https://checkout.example/pay")
        self.assertEqual(result.receipt["taskId"], "task-1")
        self.assertEqual(releases, [])

    # 8 judge-error-timeout-holds
    def test_judge_error_and_timeout_hold(self):
        releases = []
        failed = MockBridge(mode="failed")
        client_a = self.make_client(failed)
        a = self.call(client_a, lambda ctx: releases.append(1))
        self.assertEqual(a.state, "held")
        self.assertEqual(a.receipt["reason"], "error")

        working = MockBridge(mode="working")
        client_b = self.make_client(working)
        b = self.call(client_b, lambda ctx: releases.append(1),
                      poll_interval=0.001, poll_timeout=0.005)
        self.assertEqual(b.state, "held")
        self.assertEqual(b.receipt["reason"], "timeout")
        self.assertEqual(releases, [])

    # 9 unknown-verdict-holds, 10 unsigned-verdict-holds
    def test_unknown_and_unsigned_hold(self):
        releases = []
        unknown = MockBridge(verdict_task("maybe"))
        client_a = self.make_client(unknown)
        a = self.call(client_a, lambda ctx: releases.append(1),
                      finality="immediate")
        self.assertEqual(a.state, "held")
        self.assertEqual(a.receipt["reason"], "unknown-verdict")
        self.assertIsNone(a.receipt["verdict"])

        unsigned = MockBridge(
            verdict_task("complete", leaf="", signer=""))
        client_b = self.make_client(unsigned)
        b = self.call(client_b, lambda ctx: releases.append(1),
                      finality="immediate")
        self.assertEqual(b.state, "held")
        self.assertEqual(b.receipt["reason"], "unsigned-verdict")
        self.assertEqual(releases, [])

    # 11 release-failure-no-retry
    def test_release_failure_no_retry_key_scrubbed(self):
        bridge = MockBridge()
        client = self.make_client(bridge)
        calls = []

        def release(ctx):
            calls.append(1)
            raise RuntimeError(f"rail down {KEY}")

        result = self.call(client, release, finality="immediate",
                           idempotency_key="fail-1")
        self.assertEqual(result.state, "release-failed")
        self.assertFalse(result.released)
        self.assertEqual(result.receipt["reason"],
                         "release-failed")
        self.assertNotIn(KEY, result.error)
        again = self.call(client, release, finality="immediate",
                          idempotency_key="fail-1")
        self.assertEqual(again.state, "release-failed")
        self.assertEqual(calls, [1])

    def test_async_release_callback(self):
        bridge = MockBridge()
        client = self.make_client(bridge)

        async def release(ctx):
            return "paid-async"

        result = self.call(client, release, finality="immediate")
        self.assertEqual(result.state, "released")
        self.assertEqual(result.release_result, "paid-async")

    # 12 validation-errors
    def test_validation_errors_before_judging(self):
        bridge = MockBridge()
        client = self.make_client(bridge)
        releases = []
        release = lambda ctx: releases.append(1)  # noqa: E731
        for extra in ({"deliverable": ""}, {"brief": ""},
                      {"checklist": "nope"},
                      {"job_value_usd": 10},
                      {"job_value_usd": None},
                      {"finality": "whenever"}):
            with self.assertRaises(InputRequiredError):
                self.call(client, release, **extra)
        with self.assertRaises(InputRequiredError):
            self.call(client, None)
        self.assertEqual(bridge.submits, 0)
        self.assertEqual(releases, [])

    # 13 revised-deliverable-new-agreement
    def test_revised_deliverable_new_agreement(self):
        verdict = ["reject"]
        bridge = MockBridge(
            task=lambda: verdict_task(verdict[0]))
        client = self.make_client(bridge)
        releases = []
        first = self.call(
            client, lambda ctx: releases.append(1),
            finality="immediate", idempotency_key="rev-1")
        self.assertEqual(first.state, "held")
        verdict[0] = "complete"
        second = self.call(
            client, lambda ctx: releases.append(1),
            finality="immediate", idempotency_key="rev-2",
            deliverable="The revised delivered note.")
        self.assertEqual(second.state, "released")
        self.assertEqual(releases, [1])
        self.assertNotEqual(first.receipt["deliverableHash"],
                            second.receipt["deliverableHash"])

    # 14 api-key-never-in-output
    def test_api_key_never_in_output(self):
        bridge = MockBridge(verdict_task("reject", checks=[
            {"id": "x", "result": "fail",
             "detail": f"leaked {KEY}"}]))
        client = self.make_client(bridge)
        result = self.call(client, lambda ctx: None,
                           finality="immediate", rail=KEY)
        self.assertNotIn(KEY, json.dumps(result.to_dict()))
        self.assertNotIn(KEY, repr(result))

    # 15 prior-apis-unchanged
    def test_prior_apis_unchanged(self):
        for name in ("TribunlClient", "Verdict", "PaymentRequired",
                     "evaluate", "verify", "verify_verdict",
                     "precedent", "reputation", "list_rubrics",
                     "guard_check", "fast_verdict", "check_pack",
                     "resume", "keccak256"):
            self.assertTrue(hasattr(tribunl, name), name)
        client = TribunlClient(api_key=KEY)
        for name in ("submit", "poll", "resume", "evaluate",
                     "verify", "precedent", "reputation",
                     "pay_on_complete"):
            self.assertTrue(callable(getattr(client, name)), name)
        self.assertEqual(tribunl.__version__, "0.2.0")

    def test_author_checklist_and_default_key(self):
        bridge = MockBridge()
        client = self.make_client(bridge)
        result = self.call(
            client, lambda ctx: "paid", finality="immediate",
            checklist="author/slug@1.0.0")
        self.assertEqual(result.state, "released")
        self.assertEqual(result.receipt["checklistId"],
                         "author/slug@1.0.0")
        self.assertRegex(result.receipt["idempotencyKey"],
                         r"^0x[0-9a-f]{64}$")

    def test_module_level_function(self):
        bridge = MockBridge()
        with patch("tribunl.urlopen", side_effect=bridge.urlopen), \
                patch("tribunl.time.sleep", lambda s: None):
            result = tribunl.pay_on_complete(
                "Check this note.", "The delivered note.",
                lambda ctx: "paid", job_value_usd=500,
                finality="immediate", api_key=KEY,
                now=lambda: JUDGED_S)
        self.assertEqual(result.state, "released")


if __name__ == "__main__":
    unittest.main()
