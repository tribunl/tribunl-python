"""TVF issuer signature tests: sign_verdict with a caller key,
key declaration, rotation, and revocation record parsing, and
declaration-aware step 9 trust. Offline, no network. All keys
here are public test keys, never real issuer keys.

Run: python3 -m unittest discover -s tests -v
"""

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import tribunl
from tribunl import (TribunlError, evidence_hash, parse_key_declaration,
                     parse_key_record, sign_key_record, sign_verdict,
                     verify_key_record, verify_trust, verify_verdict)

ISSUER_ID = "erc8004:8453:1236752"
# secp256k1 private keys 1, 2, 3: public test keys.
SIGNER = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
FOUNDER = "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf"
NEW_SIGNER = "0x6813eb9362372eef6200f3b1dbc3f819671cba69"
QUOTE = "0x" + "ab" * 32
ZERO = "0x" + "00" * 32
DECLARATION_URL = ("https://thetribunl.com/standard/"
                   "key-declaration.json")


def tvf_verdict(judged_at="2026-12-20T12:00:00Z", signed=False,
                key=1, signer=SIGNER):
    verdict = {
        "tvfVersion": "0.1",
        "leafVersion": 1,
        "hashAlg": "keccak256",
        "hashProfile": "tvf-0.1",
        "verdictId": ISSUER_ID + ":42",
        "jobId": 42,
        "issuer": {"id": ISSUER_ID, "address": signer,
                   "name": "Tribunl"},
        "subject": {"id": "estate:vault:007",
                    "granularity": "individual"},
        "outcome": "complete",
        "rubric": {"id": "research", "version": "0.2",
                   "contentHash": "0x" + "11" * 32},
        "checks": [{"id": "claims-cited", "result": "pass",
                    "detail": "checked against sources"}],
        "judgedAt": judged_at,
        "attestation": {"type": "tee-tdx", "quoteHash": QUOTE},
        "deliverableHash": "0x" + "cd" * 32,
        "relationship": "independent",
    }
    verdict["evidenceHash"] = evidence_hash(verdict)
    if signed:
        verdict = sign_verdict(verdict, key)
    return verdict


def declaration(effective_from="2026-12-16T00:00:00Z",
                signer=SIGNER, countersign=True, sign=True):
    record = {
        "recordType": "tvf-key-declaration",
        "tvfVersion": "0.1",
        "issuerId": ISSUER_ID,
        "signer": signer,
        "alg": "secp256k1-eip712",
        "chainId": 8453,
        "effectiveFrom": effective_from,
        "custody": {"type": "cvm-derived",
                    "keyPath": "/tribunl/tvf-signing/v1"},
        "status": "active",
        "signatures": [],
    }
    if sign:
        record = sign_key_record(record, 1, role="issuer-signer")
    if countersign:
        record = sign_key_record(
            record, 2, role="founder-countersigner")
    return record


def rotation(effective_at="2026-12-18T00:00:00Z",
             previous_status="retired"):
    record = {
        "recordType": "tvf-key-rotation",
        "tvfVersion": "0.1",
        "issuerId": ISSUER_ID,
        "previousSigner": SIGNER,
        "signer": NEW_SIGNER,
        "alg": "secp256k1-eip712",
        "chainId": 8453,
        "effectiveAt": effective_at,
        "previousKeyStatus": previous_status,
        "reason": "planned rotation",
        "custody": {"type": "cvm-derived",
                    "keyPath": "/tribunl/tvf-signing/v2"},
        "signatures": [],
    }
    record = sign_key_record(record, 1, role="previous-signer")
    record = sign_key_record(record, 3, role="issuer-signer")
    record = sign_key_record(record, 2,
                             role="founder-countersigner")
    return record


def revocation(effective_at="2026-12-19T00:00:00Z"):
    record = {
        "recordType": "tvf-key-revocation",
        "tvfVersion": "0.1",
        "issuerId": ISSUER_ID,
        "signer": SIGNER,
        "alg": "secp256k1-eip712",
        "chainId": 8453,
        "effectiveAt": effective_at,
        "reason": "suspected compromise",
        "signatures": [],
    }
    return sign_key_record(record, 2,
                           role="founder-countersigner")


def trust_list(**entry_fields):
    entry = {"issuerId": ISSUER_ID, "level": "L3-attested",
             "since": "2026-12-15", "status": "listed",
             "signer": SIGNER,
             "signingSince": "2026-12-16T00:00:00Z",
             "keyDeclaration": DECLARATION_URL,
             "notes": "Signed native issuance from 2026-12-16; "
                      "earlier verdicts unsigned."}
    entry.update(entry_fields)
    return {"tvfVersion": "0.1",
            "publisher": {"id": ISSUER_ID, "name": "Tribunl"},
            "updatedAt": "2026-12-16T00:00:00Z",
            "criteria": "Listed issuers issue TVF verdicts.",
            "issuers": [entry]}


class SignVerdictTests(unittest.TestCase):
    def test_eip712_default_explicit_chain(self):
        verdict = tvf_verdict()
        signed = sign_verdict(verdict, 1)
        self.assertEqual(signed["signature"]["alg"],
                         "secp256k1-eip712")
        self.assertEqual(signed["signature"]["signer"], SIGNER)
        self.assertEqual(signed["signature"]["chainId"], 8453)
        self.assertNotIn("signature", verdict)
        result = verify_verdict(signed)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["steps"]["signature"]["status"],
                         "pass")
        self.assertEqual(result["conformance"]["issuer_level"],
                         "L2")

    def test_deterministic_and_key_forms(self):
        verdict = tvf_verdict()
        by_int = sign_verdict(verdict, 1)
        by_hex = sign_verdict(verdict, "0x" + "00" * 31 + "01")
        by_bytes = sign_verdict(verdict, (1).to_bytes(32, "big"))
        self.assertEqual(by_int, by_hex)
        self.assertEqual(by_int, by_bytes)
        self.assertEqual(by_int, sign_verdict(verdict, 1))

    def test_eip191_and_ed25519(self):
        signed = sign_verdict(tvf_verdict(), 1,
                              alg="secp256k1-eip191")
        self.assertNotIn("chainId", signed["signature"])
        self.assertEqual(
            verify_verdict(signed)["steps"]["signature"]["status"],
            "pass")
        verdict = tvf_verdict()
        verdict["issuer"] = {"id": ISSUER_ID}
        verdict["evidenceHash"] = evidence_hash(verdict)
        signed = sign_verdict(verdict, b"\x01" * 32, alg="ed25519")
        self.assertEqual(
            verify_verdict(signed)["steps"]["signature"]["status"],
            "pass")

    def test_fills_missing_evidence_hash(self):
        verdict = tvf_verdict()
        del verdict["evidenceHash"]
        signed = sign_verdict(verdict, 1)
        self.assertEqual(signed["evidenceHash"],
                         evidence_hash(verdict))

    def test_refuses_hash_mismatch(self):
        verdict = tvf_verdict()
        verdict["checks"][0]["detail"] = "changed after hashing"
        with self.assertRaises(TribunlError):
            sign_verdict(verdict, 1)

    def test_refuses_legacy_and_transcription(self):
        with self.assertRaises(TribunlError):
            sign_verdict({"jobId": 7, "verdict": "complete"}, 1)
        verdict = tvf_verdict()
        verdict["hashProfile"] = "legacy-bundle-v1"
        verdict["evidenceHash"] = evidence_hash(verdict)
        with self.assertRaises(TribunlError):
            sign_verdict(verdict, 1)

    def test_refuses_issuer_address_mismatch(self):
        with self.assertRaises(TribunlError):
            sign_verdict(tvf_verdict(), 2)

    def test_bad_key_never_echoed(self):
        for bad in (0, -1, True, "not-a-key", b"\x01" * 31):
            with self.assertRaises(TribunlError) as caught:
                sign_verdict(tvf_verdict(), bad)
            self.assertNotIn("not-a-key", str(caught.exception))

    def test_custom_chain_id(self):
        signed = sign_verdict(tvf_verdict(), 1, chain_id=84532)
        self.assertEqual(signed["signature"]["chainId"], 84532)
        self.assertEqual(
            verify_verdict(signed)["steps"]["signature"]["status"],
            "pass")


class KeyRecordTests(unittest.TestCase):
    def test_declaration_parse_and_verify(self):
        record = declaration()
        parsed = parse_key_declaration(json.dumps(record))
        self.assertEqual(parsed["signer"], SIGNER)
        self.assertIn("effective_unix", parsed)
        checked = verify_key_record(record)
        self.assertTrue(checked["valid"], checked)
        self.assertEqual(
            [entry["role"] for entry in checked["signatures"]],
            ["issuer-signer", "founder-countersigner"])
        self.assertEqual(checked["signatures"][1]["signer"],
                         FOUNDER)

    def test_rotation_and_revocation_parse(self):
        parsed = parse_key_record(rotation())
        self.assertEqual(parsed["previousSigner"], SIGNER)
        self.assertEqual(parsed["signer"], NEW_SIGNER)
        self.assertTrue(verify_key_record(rotation())["valid"])
        self.assertTrue(verify_key_record(revocation())["valid"])
        with self.assertRaises(TribunlError):
            parse_key_declaration(rotation())

    def test_tampered_record_signature_fails(self):
        record = declaration()
        record["effectiveFrom"] = "2026-12-01T00:00:00Z"
        checked = verify_key_record(record)
        self.assertFalse(checked["valid"])
        self.assertTrue(checked["problems"])

    def test_wrong_role_key_fails(self):
        record = declaration(sign=False, countersign=False)
        record = sign_key_record(record, 2, role="issuer-signer")
        self.assertFalse(verify_key_record(record)["valid"])

    def test_unsigned_record_reported_not_forged(self):
        checked = verify_key_record(
            declaration(sign=False, countersign=False))
        self.assertFalse(checked["signed"])
        self.assertFalse(checked["valid"])
        self.assertEqual(checked["problems"], [])

    def test_malformed_records_refused(self):
        for record in (
                {"recordType": "nope"},
                {"recordType": "tvf-key-declaration",
                 "issuerId": ISSUER_ID, "signer": "0x1234",
                 "effectiveFrom": "2026-12-16T00:00:00Z"},
                {"recordType": "tvf-key-revocation",
                 "issuerId": ISSUER_ID, "signer": SIGNER,
                 "effectiveAt": "2026-12-19T00:00:00Z"},
                {"recordType": "tvf-key-rotation",
                 "issuerId": ISSUER_ID, "previousSigner": SIGNER,
                 "signer": SIGNER,
                 "effectiveAt": "2026-12-18T00:00:00Z"},
        ):
            with self.assertRaises(TribunlError):
                parse_key_record(record)


class DeclarationTrustTests(unittest.TestCase):
    def test_declared_signer_trusted(self):
        result = verify_verdict(
            tvf_verdict(signed=True), trust_list=trust_list(),
            key_records=[declaration()])
        self.assertTrue(result["valid"], result)
        self.assertTrue(result["trust"]["trusted"])
        self.assertEqual(result["steps"]["trust"]["status"],
                         "pass")
        self.assertEqual(
            result["trust"]["declaration"]["status"], "declared")
        self.assertEqual(
            result["trust"]["declaration"]["declaration_url"],
            DECLARATION_URL)

    def test_embedded_record_in_trust_entry(self):
        result = verify_verdict(
            tvf_verdict(signed=True),
            trust_list=trust_list(keyRecords=[declaration()]))
        self.assertTrue(result["trust"]["trusted"])

    def test_undeclared_signer_fails_trust_not_format(self):
        verdict = tvf_verdict(signed=True, key=3,
                              signer=NEW_SIGNER)
        result = verify_verdict(
            verdict, trust_list=trust_list(),
            key_records=[declaration()])
        self.assertTrue(result["valid"], result)
        self.assertFalse(result["trust"]["trusted"])
        self.assertEqual(result["steps"]["trust"]["status"],
                         "fail")
        self.assertEqual(
            result["trust"]["declaration"]["status"],
            "undeclared_signer")

    def test_signed_before_effective_fails_trust(self):
        verdict = tvf_verdict(
            judged_at="2026-12-15T12:00:00Z", signed=True)
        result = verify_verdict(
            verdict, trust_list=trust_list(),
            key_records=[declaration()])
        self.assertFalse(result["trust"]["trusted"])
        self.assertEqual(
            result["trust"]["declaration"]["status"],
            "before_effective")

    def test_unsigned_after_signing_since_fails_trust(self):
        result = verify_verdict(
            tvf_verdict(), trust_list=trust_list(),
            key_records=[declaration()])
        self.assertTrue(result["valid"], result)
        self.assertFalse(result["trust"]["trusted"])
        self.assertEqual(
            result["trust"]["declaration"]["status"],
            "unsigned_after_signing_since")

    def test_historical_unsigned_before_signing_since(self):
        verdict = tvf_verdict(judged_at="2026-12-15T12:00:00Z")
        result = verify_verdict(
            verdict, trust_list=trust_list(),
            key_records=[declaration()])
        self.assertTrue(result["trust"]["trusted"])
        self.assertEqual(
            result["trust"]["declaration"]["status"],
            "historical_unsigned")
        self.assertTrue(any("historical unsigned" in warning
                            for warning in result["warnings"]))

    def test_retired_key_after_rotation_warns(self):
        result = verify_verdict(
            tvf_verdict(signed=True), trust_list=trust_list(),
            key_records=[declaration(), rotation()])
        self.assertTrue(result["trust"]["trusted"])
        self.assertEqual(
            result["trust"]["declaration"]["status"],
            "retired_warning")
        self.assertTrue(any("retired key" in warning
                            for warning in result["warnings"]))

    def test_new_key_after_rotation_trusted(self):
        verdict = tvf_verdict(signed=True, key=3,
                              signer=NEW_SIGNER)
        result = verify_verdict(
            verdict, trust_list=trust_list(),
            key_records=[declaration(), rotation()])
        self.assertTrue(result["trust"]["trusted"], result["trust"])
        self.assertEqual(
            result["trust"]["declaration"]["status"], "declared")

    def test_revoked_key_after_effective_fails_trust(self):
        result = verify_verdict(
            tvf_verdict(signed=True), trust_list=trust_list(),
            key_records=[declaration(), revocation()])
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["steps"]["signature"]["status"],
                         "pass")
        self.assertFalse(result["trust"]["trusted"])
        self.assertEqual(
            result["trust"]["declaration"]["status"], "revoked")

    def test_revoked_key_before_effective_still_trusted(self):
        verdict = tvf_verdict(
            judged_at="2026-12-17T12:00:00Z", signed=True)
        result = verify_verdict(
            verdict, trust_list=trust_list(),
            key_records=[declaration(), revocation()])
        self.assertTrue(result["trust"]["trusted"])
        self.assertEqual(
            result["trust"]["declaration"]["status"],
            "revoked_after_judging")

    def test_rotation_revoking_previous_key(self):
        result = verify_verdict(
            tvf_verdict(signed=True), trust_list=trust_list(),
            key_records=[declaration(),
                         rotation(previous_status="revoked")])
        self.assertFalse(result["trust"]["trusted"])
        self.assertEqual(
            result["trust"]["declaration"]["status"], "revoked")

    def test_unsigned_declaration_warns(self):
        result = verify_verdict(
            tvf_verdict(signed=True), trust_list=trust_list(),
            key_records=[declaration(sign=False,
                                     countersign=False)])
        self.assertTrue(result["trust"]["trusted"])
        self.assertEqual(
            result["trust"]["declaration"]["status"],
            "declared_unsigned")

    def test_bad_record_signature_fails_trust(self):
        record = declaration()
        record["custody"]["keyPath"] = "/tampered"
        result = verify_verdict(
            tvf_verdict(signed=True), trust_list=trust_list(),
            key_records=[record])
        self.assertFalse(result["trust"]["trusted"])
        self.assertTrue(result["trust"]["problems"])

    def test_records_without_trust_list(self):
        result = verify_verdict(
            tvf_verdict(signed=True),
            key_records=[declaration()])
        self.assertTrue(result["valid"], result)
        self.assertIsNone(result["trust"]["trusted"])
        self.assertEqual(result["steps"]["trust"]["status"],
                         "pass")

    def test_verify_trust_backward_compatible(self):
        self.assertTrue(verify_trust(
            ISSUER_ID, [{"id": ISSUER_ID, "level": "L1"}])
            ["trusted"])
        self.assertFalse(verify_trust(ISSUER_ID, [])["trusted"])
        unchecked = verify_trust(ISSUER_ID, None)
        self.assertIsNone(unchecked["trusted"])
        self.assertFalse(unchecked["checked"])

    def test_result_is_json_serializable(self):
        result = verify_verdict(
            tvf_verdict(signed=True), trust_list=trust_list(),
            key_records=[declaration(), rotation(), revocation()])
        json.dumps(result)


if __name__ == "__main__":
    unittest.main()
