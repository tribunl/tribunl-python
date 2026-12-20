"""Pay on Complete x402 helper tests. Mocked only, no network,
no spend. Mirrors the JS SDK x402 tests; the HS256 and ES256
fixture tokens were minted by the JS SDK build, so verification
here proves cross-language token parity.

Run: python3 -m unittest tests.test_x402 -v
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import tribunl
from tribunl import TribunlClient
from tribunl.x402 import (
    InMemoryNonceStore,
    hs256_signer,
    mint_verdict_token,
    pay_on_complete_x402,
    verdict_token_claims,
    verdict_token_gate,
    verify_verdict_token,
)
from tests.test_pay_on_complete import KEY, JUDGED_S, MockBridge, verdict_task

SECRET = "seller-shared-secret"
PAYEE = "0x1111111111111111111111111111111111111111"
ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
SELLER_URL = "https://seller.example/work"
BINDING = {
    "amount": "500000000",
    "asset": ASSET,
    "network": "base",
    "payee": PAYEE,
    "resource": SELLER_URL,
}
KEYS = {"house-1": {"alg": "HS256", "secret": SECRET}}

# Minted by the JS SDK (dist build) from the same receipt and
# binding used below, nonce fixture-nonce-1, iat 2026-01-01.
JS_HS256_TOKEN = 'tvt1.eyJhbGciOiJIUzI1NiIsImtpZCI6ImhvdXNlLTEiLCJ0eXAiOiJ0cmlidW5sLXZlcmRpY3QtdG9rZW4iLCJ2IjoxfQ.eyJpc3MiOiJ0aGV0cmlidW5sLmNvbSIsInN1YiI6ImFnci0xIiwianRpIjoiZml4dHVyZS1ub25jZS0xIiwiaWF0IjoxNzY3MjI1NjAwLCJleHAiOjE3NjcyMjkyMDAsInZlcmRpY3QiOiJjb21wbGV0ZSIsImFncmVlbWVudElkIjoiYWdyLTEiLCJpZGVtcG90ZW5jeUtleSI6ImlkZW0tMSIsImNoZWNrbGlzdElkIjoiY29yZS1yZXNlYXJjaCIsImNoZWNrbGlzdEhhc2giOiIweDIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIiLCJkZWxpdmVyYWJsZUhhc2giOiIweDMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMiLCJsZWFmIjoiMHhhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiIiwic2lnbmVyIjoiMHgyZTAwNjQwZmIzYTFiZWYyYTEyZGJlNmM3N2E5OTUxNzhjNzgyZjQzIiwidmVyZGljdElkIjoidGFzay0xIiwiam9iSWQiOjkwMDAwMDAwMTEsImFtb3VudCI6IjUwMDAwMDAwMCIsImFzc2V0IjoiMHg4MzM1ODlmQ0Q2ZURiNkUwOGY0YzdDMzJENGY3MWI1NGJkQTAyOTEzIiwibmV0d29yayI6ImJhc2UiLCJwYXllZSI6IjB4MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMSIsInJlc291cmNlIjoiaHR0cHM6Ly9zZWxsZXIuZXhhbXBsZS93b3JrIiwiZmluYWxpdHkiOiJpbW1lZGlhdGUiLCJhcHBlYWxEZWFkbGluZSI6IjIwMjYtMDEtMDNUMDA6MDA6MDAuMDAwWiIsImFwcGVhbFdhaXZlZCI6ZmFsc2V9.1pwe5hQ_9QjMRBtBTqzoNi5VVxv_JC7wWhLJ5eMLleY'
JS_ES256_TOKEN = 'tvt1.eyJhbGciOiJFUzI1NiIsImtpZCI6InRyaWJ1bmwtMSIsInR5cCI6InRyaWJ1bmwtdmVyZGljdC10b2tlbiIsInYiOjF9.eyJpc3MiOiJ0aGV0cmlidW5sLmNvbSIsInN1YiI6ImFnci0xIiwianRpIjoiZml4dHVyZS1ub25jZS0xIiwiaWF0IjoxNzY3MjI1NjAwLCJleHAiOjE3NjcyMjkyMDAsInZlcmRpY3QiOiJjb21wbGV0ZSIsImFncmVlbWVudElkIjoiYWdyLTEiLCJpZGVtcG90ZW5jeUtleSI6ImlkZW0tMSIsImNoZWNrbGlzdElkIjoiY29yZS1yZXNlYXJjaCIsImNoZWNrbGlzdEhhc2giOiIweDIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIiLCJkZWxpdmVyYWJsZUhhc2giOiIweDMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMiLCJsZWFmIjoiMHhhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiIiwic2lnbmVyIjoiMHgyZTAwNjQwZmIzYTFiZWYyYTEyZGJlNmM3N2E5OTUxNzhjNzgyZjQzIiwidmVyZGljdElkIjoidGFzay0xIiwiam9iSWQiOjkwMDAwMDAwMTEsImFtb3VudCI6IjUwMDAwMDAwMCIsImFzc2V0IjoiMHg4MzM1ODlmQ0Q2ZURiNkUwOGY0YzdDMzJENGY3MWI1NGJkQTAyOTEzIiwibmV0d29yayI6ImJhc2UiLCJwYXllZSI6IjB4MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMSIsInJlc291cmNlIjoiaHR0cHM6Ly9zZWxsZXIuZXhhbXBsZS93b3JrIiwiZmluYWxpdHkiOiJpbW1lZGlhdGUiLCJhcHBlYWxEZWFkbGluZSI6IjIwMjYtMDEtMDNUMDA6MDA6MDAuMDAwWiIsImFwcGVhbFdhaXZlZCI6ZmFsc2V9.siPGRrJpyvnUw6MLwVDioHRMmANhJT_e7yKnoKiRtI7gL0RWfVk9Hi1HFNU60E20cnLpSP4Fw0LLLFMReBDwIA'
JS_ES256_JWK = {'kty': 'EC', 'crv': 'P-256', 'x': 'dz6oE84d6vgQ2ROeX8Dw-ayp_4drJkeG0ubttLsRuPM', 'y': '4ENKQ-QefYbabz44Vu9F9SMJg_6PBu806aNf8yqqEfU'}


def receipt(**overrides):
    base = {
        "agreementId": "agr-1",
        "idempotencyKey": "idem-1",
        "rail": "x402",
        "railJobId": None,
        "buyer": None,
        "seller": PAYEE,
        "verdictId": "task-1",
        "taskId": "task-1",
        "jobId": 9000000011,
        "verdict": "complete",
        "state": "released",
        "reason": None,
        "checklistId": "core-research",
        "checklistHash": "0x" + "22" * 32,
        "deliverableHash": "0x" + "33" * 32,
        "evidenceRef": None,
        "leaf": "0x" + "ab" * 32,
        "receiptUrl": "https://thetribunl.com/verdicts/task-1",
        "signer": "0x2e00640fb3a1bef2a12dbe6c77a995178c782f43",
        "judgedAt": "2026-01-01T00:00:00.000Z",
        "appealDeadline": "2026-01-03T00:00:00.000Z",
        "finality": "immediate",
        "releaseState": "released",
        "jobValueUsd": 500,
        "failedChecks": [],
    }
    base.update(overrides)
    return base


def hs_token(receipt_overrides=None, **claims_kwargs):
    claims = verdict_token_claims(
        receipt(**(receipt_overrides or {})),
        now=lambda: JUDGED_S, **BINDING, **claims_kwargs)
    return mint_verdict_token(claims, kid="house-1", alg="HS256",
                              sign=hs256_signer(SECRET))


class TokenTests(unittest.TestCase):
    def test_claims_refuse_reject_and_unsigned(self):
        with self.assertRaises(ValueError):
            verdict_token_claims(receipt(verdict="reject"), **BINDING)
        with self.assertRaises(ValueError):
            verdict_token_claims(receipt(leaf=None), **BINDING)
        with self.assertRaises(ValueError):
            verdict_token_claims(receipt(), **{**BINDING, "amount": "0"})

    def test_hs256_round_trip_full_binding(self):
        check = verify_verdict_token(
            hs_token(), KEYS,
            expected={"agreementId": "agr-1",
                      "deliverableHash": "0x" + "33" * 32,
                      "amount": "500000000", "asset": ASSET.lower(),
                      "network": "base", "payee": PAYEE,
                      "resource": SELLER_URL},
            now=lambda: JUDGED_S + 60)
        self.assertTrue(check["ok"])
        self.assertEqual(check["claims"]["verdict"], "complete")

    def test_js_minted_tokens_verify_in_python(self):
        hs = verify_verdict_token(JS_HS256_TOKEN, KEYS,
                                  now=lambda: JUDGED_S + 60)
        self.assertTrue(hs["ok"], hs)
        es = verify_verdict_token(
            JS_ES256_TOKEN,
            {"tribunl-1": {"alg": "ES256", "publicKeyJwk": JS_ES256_JWK}},
            now=lambda: JUDGED_S + 60)
        self.assertTrue(es["ok"], es)

    def test_gate_fails_closed(self):
        gate = verdict_token_gate(KEYS, now=lambda: JUDGED_S)
        self.assertEqual(gate({})["reason"], "missing-token")
        self.assertEqual(
            gate({"x-tribunl-verdict-token": "nope"})["reason"],
            "malformed-token")
        token = hs_token()
        self.assertEqual(
            verify_verdict_token(token, {}, now=lambda: JUDGED_S)["reason"],
            "unknown-key")
        tampered = token[:-2] + ("BB" if token.endswith("AA") else "AA")
        self.assertEqual(
            verify_verdict_token(tampered, KEYS,
                                 now=lambda: JUDGED_S)["reason"],
            "bad-signature")

    def test_expired_and_binding_mismatch(self):
        token = hs_token(ttl_seconds=60)
        self.assertEqual(
            verify_verdict_token(token, KEYS,
                                 now=lambda: JUDGED_S + 61)["reason"],
            "expired-token")
        self.assertEqual(
            verify_verdict_token(token, KEYS, expected={"amount": "1"},
                                 now=lambda: JUDGED_S)["reason"],
            "binding-mismatch")
        self.assertEqual(
            verify_verdict_token(
                token, KEYS,
                expected={"payee": "0x" + "22" * 20},
                now=lambda: JUDGED_S)["reason"],
            "binding-mismatch")

    def test_pending_finality(self):
        pending = hs_token({"finality": "appeal-window"})
        self.assertEqual(
            verify_verdict_token(pending, KEYS,
                                 now=lambda: JUDGED_S)["reason"],
            "pending-finality")
        waived = hs_token({"finality": "appeal-window"},
                          appeal_waived=True)
        self.assertTrue(verify_verdict_token(
            waived, KEYS, now=lambda: JUDGED_S)["ok"])
        self.assertTrue(verify_verdict_token(
            pending, KEYS, require_final=False,
            now=lambda: JUDGED_S)["ok"])

    def test_replay_and_safe_duplicate(self):
        store = InMemoryNonceStore()
        token = hs_token()
        first = verify_verdict_token(
            token, KEYS, nonce_store=store, idempotency_key="idem-1",
            now=lambda: JUDGED_S)
        self.assertTrue(first["ok"])
        retry = verify_verdict_token(
            token, KEYS, nonce_store=store, idempotency_key="idem-1",
            now=lambda: JUDGED_S)
        self.assertTrue(retry["ok"])
        self.assertTrue(retry["duplicate"])
        replay = verify_verdict_token(
            token, KEYS, nonce_store=store,
            idempotency_key="other-job", now=lambda: JUDGED_S)
        self.assertFalse(replay["ok"])
        self.assertEqual(replay["reason"], "replay")


class MockSeller:
    def __init__(self, **challenge_overrides):
        self.calls = []
        self.challenge_overrides = challenge_overrides

    def fetch(self, url, headers=None):
        self.calls.append(dict(headers or {}))
        if not (headers or {}).get("PAYMENT-SIGNATURE"):
            accept = {"scheme": "exact", "network": "base",
                      "amount": BINDING["amount"], "asset": ASSET,
                      "payTo": PAYEE, "resource": SELLER_URL}
            accept.update(self.challenge_overrides)
            return 402, {}, json.dumps({"accepts": [accept]})
        return 200, {"PAYMENT-RESPONSE": "settled-ref"}, "the work product"


class BuyerTests(unittest.TestCase):
    def make_client(self, verdict="complete"):
        bridge = MockBridge(task=verdict_task(verdict))
        client = TribunlClient(api_key=KEY)
        patcher = patch("tribunl.urlopen", side_effect=bridge.urlopen)
        patcher.start()
        self.addCleanup(patcher.stop)
        sleep = patch("tribunl.time.sleep", lambda s: None)
        sleep.start()
        self.addCleanup(sleep.stop)
        return client

    def buy(self, client, seller, **extra):
        kwargs = {
            "brief": "Check this note against its sources.",
            "deliverable": "The delivered note.",
            "job_value_usd": 500,
            "finality": "immediate",
            "now": lambda: JUDGED_S,
            "seller_url": SELLER_URL,
            "sign_payment": lambda challenge: "buyer-signed-payment",
            "verdict_token": lambda r: mint_verdict_token(
                verdict_token_claims(r, now=lambda: JUDGED_S, **BINDING),
                kid="house-1", alg="HS256", sign=hs256_signer(SECRET)),
            "fetch": seller.fetch,
            **{k: v for k, v in BINDING.items() if k != "resource"},
        }
        kwargs.update(extra)
        return pay_on_complete_x402(client, **kwargs)

    def test_pays_only_on_complete_token_attached(self):
        seller = MockSeller()
        result = self.buy(self.make_client(), seller)
        self.assertEqual(result.state, "released")
        self.assertEqual(len(seller.calls), 2)
        paid = seller.calls[1]
        self.assertEqual(paid["PAYMENT-SIGNATURE"], "buyer-signed-payment")
        self.assertTrue(
            paid["x-tribunl-verdict-token"].startswith("tvt1."))
        self.assertTrue(paid["Idempotency-Key"])
        self.assertEqual(result.release_result["paymentResponse"],
                         "settled-ref")
        self.assertNotIn(KEY, json.dumps(result.receipt))

    def test_no_payment_on_reject(self):
        seller = MockSeller()
        result = self.buy(self.make_client("reject"), seller)
        self.assertEqual(result.state, "held")
        self.assertEqual(result.receipt["reason"], "reject")
        self.assertEqual(len(seller.calls), 0)

    def test_appeal_window_holds_then_finalize_pays(self):
        seller = MockSeller()
        result = self.buy(self.make_client(), seller,
                          finality="appeal-window")
        self.assertEqual(result.state, "pending-finality")
        self.assertEqual(len(seller.calls), 0)
        finalized = result.finalize(appeal_waived=True)
        self.assertEqual(finalized.state, "released")
        self.assertEqual(len(seller.calls), 2)

    def test_challenge_mismatch_nothing_signed(self):
        seller = MockSeller(payTo="0x" + "99" * 20)
        signed = []
        result = self.buy(
            self.make_client(), seller,
            sign_payment=lambda challenge: signed.append(1) or "x")
        self.assertEqual(result.state, "release-failed")
        self.assertEqual(signed, [])
        self.assertEqual(len(seller.calls), 1)

    def test_duplicate_call_pays_once(self):
        seller = MockSeller()
        client = self.make_client()
        first = self.buy(client, seller, idempotency_key="job-42")
        second = self.buy(client, seller, idempotency_key="job-42")
        self.assertEqual(first.state, "released")
        self.assertEqual(second.state, "released")
        self.assertEqual(len(seller.calls), 2)


if __name__ == "__main__":
    unittest.main()
