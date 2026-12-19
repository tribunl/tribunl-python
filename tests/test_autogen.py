import asyncio
import unittest

import tribunl
from tribunl.autogen import BudgetExceededError, TribunlCore, tribunl_tools


class FakeClient:
    def __init__(self, verdict="complete"):
        self.verdict = verdict
        self.evaluate_calls = 0

    def precedent(self, **kwargs):
        return {
            "denominator": {"searched": 584, "matched": 1,
                            "complete": 0, "reject": 1},
            "results": [{
                "id": "v1", "rubric": "core", "outcome": "reject",
                "checks": [{"id": "claims-cited", "result": "fail"}],
                "reason_excerpt": "Claim had no source.",
                "epoch": "2026-12-16",
            }],
        }

    def evaluate(self, brief, deliverable, **kwargs):
        self.evaluate_calls += 1
        if self.verdict == "payment":
            return tribunl.PaymentRequired(
                checkout_url="https://example.com/pay",
                task_id="t1", price="$2.00", client=self)
        return tribunl.Verdict(
            verdict=self.verdict, summary="summary",
            data={"rootStatus": "published", "priceChargedUsd": 2.0},
            leaf="0xabc", job_id="job-1", task_id="t1",
            rubric_version="core@1",
            receipt_url="https://thetribunl.com/verdicts/t1",
            evidence_bundle={"checks": [
                {"id": "claims-cited",
                 "result": "pass" if self.verdict == "complete"
                 else "fail"}]})

    def reputation(self, agent_id):
        return {"agent_id": agent_id, "verdicts": 3}


class CoreTests(unittest.TestCase):
    def test_precedent_denominator(self):
        out = TribunlCore(client=FakeClient()).precedent_check(
            checklist="core", failure_type="claims-cited")
        self.assertEqual(out["denominator"]["searched"], 584)
        self.assertEqual(out["results"][0]["failed_checks"],
                         ["claims-cited"])

    def test_complete_releases_reject_holds(self):
        ok = TribunlCore(client=FakeClient("complete")).evaluate(
            "b", "d", 100, checklist="core")
        self.assertEqual(ok["decision"], "release")
        no = TribunlCore(client=FakeClient("reject")).evaluate(
            "b", "d", 100, checklist="core")
        self.assertEqual(no["decision"], "hold")

    def test_payment_required_holds(self):
        out = TribunlCore(client=FakeClient("payment")).evaluate(
            "b", "d", 100, checklist="core")
        self.assertEqual(out["status"], "payment_required")
        self.assertEqual(out["decision"], "hold")

    def test_dedupe_and_budget(self):
        fake = FakeClient()
        core = TribunlCore(client=fake, max_verdicts_per_run=1)
        core.evaluate("b", "d", 100, checklist="core")
        again = core.evaluate("b", "d", 100, checklist="core")
        self.assertTrue(again["cached"])
        self.assertEqual(fake.evaluate_calls, 1)
        with self.assertRaises(BudgetExceededError):
            core.evaluate("b2", "d2", 100, checklist="core")
        self.assertEqual(fake.evaluate_calls, 1)

    def test_price_cap_blocks_before_call(self):
        fake = FakeClient()
        core = TribunlCore(client=fake, max_price_usd=1.0)
        with self.assertRaises(BudgetExceededError):
            core.evaluate("b", "d", 100, checklist="core")
        self.assertEqual(fake.evaluate_calls, 0)

    def test_reputation_badge(self):
        out = TribunlCore(client=FakeClient()).reputation("trib-agents")
        self.assertTrue(out["badge_url"].endswith("/trib-agents.svg"))


class FunctionToolTests(unittest.TestCase):
    def test_tools_construct_and_run(self):
        try:
            import autogen_core  # noqa: F401
        except ImportError:
            self.skipTest("autogen-core not installed")
        from autogen_core import CancellationToken
        tools = tribunl_tools(client=FakeClient())
        self.assertEqual(
            [t.name for t in tools],
            ["tribunl_precedent_check", "tribunl_evaluate",
             "tribunl_reputation"])
        for tool in tools:
            props = tool.schema["parameters"]["properties"]
            self.assertNotIn("api_key", props)
        out = asyncio.run(tools[1].run_json(
            {"brief": "b", "deliverable": "d", "job_value_usd": 100,
             "checklist": "core"}, CancellationToken()))
        self.assertEqual(out["decision"], "release")


if __name__ == "__main__":
    unittest.main()
