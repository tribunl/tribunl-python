"""TVF v0.1 reference verifier tests. Offline, no network.

Run: python3 -m unittest discover -s tests -v
"""

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import tribunl
from tribunl import (canonical_json, evidence_hash, keccak256,
                     leaf_hash, merkle_proof, merkle_root,
                     tvf_conformance_level, tvf_signature_message,
                     verify_merkle_proof, verify_trust, verify_verdict)

VECTORS = json.loads(
    (Path(__file__).parent / "tvf_vectors.json").read_text())
ISSUER_ID = "erc8004:8453:1236752"
# secp256k1 private key 1, a public test key, never a real issuer.
SIGNER = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
QUOTE = "0x" + "ab" * 32
ZERO = "0x" + "00" * 32


def secp_sign(message, privkey=1):
    """EIP-191 sign with a test key, deterministic k."""
    digest = keccak256(b"\x19Ethereum Signed Message:\n"
                       + str(len(message)).encode() + message)
    z = int.from_bytes(digest, "big")
    n = tribunl._SECP_N
    k = int.from_bytes(hashlib.sha256(
        privkey.to_bytes(32, "big") + digest).digest(), "big") % (n - 1) + 1
    point = tribunl._secp_mul(k, tribunl._SECP_G)
    r = point[0] % n
    s = pow(k, -1, n) * (z + r * privkey) % n
    recid = point[1] % 2
    if s > n // 2:
        s = n - s
        recid ^= 1
    return "0x" + (r.to_bytes(32, "big") + s.to_bytes(32, "big")
                   + bytes([27 + recid])).hex()


def ed25519_sign(seed, message):
    """RFC 8032 signing with a test seed. Returns (pubkey, sig) hex."""
    q, ell = tribunl._ED_Q, tribunl._ED_L
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    point_a = tribunl._ed_mul(a, tribunl._ED_B)

    def encode(point):
        raw = bytearray(point[1].to_bytes(32, "little"))
        raw[31] |= (point[0] & 1) << 7
        return bytes(raw)

    pub = encode(point_a)
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(),
                       "little") % ell
    point_r = encode(tribunl._ed_mul(r, tribunl._ED_B))
    k = int.from_bytes(hashlib.sha512(
        point_r + pub + message).digest(), "little") % ell
    s = (r + k * a) % ell
    return ("0x" + pub.hex(),
            "0x" + (point_r + s.to_bytes(32, "little")).hex())


def rubric_document():
    return {
        "id": "research", "version": "0.2",
        "title": "Research deliverable rubric",
        "appliesTo": ["research"],
        "outcomeRule": "all-pass-complete",
        "checks": [
            {"id": "claims-cited", "title": "Claims cited",
             "question": "Is every material claim cited?",
             "passWhen": "all cited", "failWhen": "any uncited",
             "evidenceRequired": ["sources"]},
        ],
    }


def tvf_verdict(outcome="complete", signed=False, attested=False,
                anchored=False, content_hash=False,
                deliverable=False):
    checks = [{"id": "claims-cited",
               "result": "pass" if outcome == "complete" else "fail",
               "detail": "checked against sources"}]
    verdict = {
        "tvfVersion": "0.1",
        "leafVersion": 1,
        "hashAlg": "keccak256",
        "hashProfile": "tvf-0.1",
        "verdictId": ISSUER_ID + ":42",
        "jobId": 42,
        "issuer": {"id": ISSUER_ID, "address": SIGNER,
                   "name": "Tribunl"},
        "subject": {"id": "estate:vault:007",
                    "granularity": "individual"},
        "outcome": outcome,
        "rubric": {"id": "research", "version": "0.2"},
        "checks": checks,
        "judgedAt": "2026-12-15T12:00:00Z",
        "attestation": {"type": "tee-tdx" if attested else "none",
                        "quoteHash": QUOTE if attested else ZERO},
        "priceUsd": "2.00",
        "relationship": "independent",
    }
    if content_hash:
        verdict["rubric"]["contentHash"] = "0x" + keccak256(
            canonical_json(rubric_document())).hex()
    if deliverable:
        verdict["deliverableHash"] = "0x" + "cd" * 32
    verdict["evidenceHash"] = evidence_hash(verdict)
    if signed:
        verdict["signature"] = {
            "alg": "secp256k1-eip191", "signer": SIGNER,
            "signature": secp_sign(tvf_signature_message(verdict))}
    if anchored:
        leaf = "0x" + leaf_hash(
            42, outcome, verdict["evidenceHash"], SIGNER,
            1797336000).hex()
        other = "0x" + "22" * 32
        leaves = [leaf, other]
        verdict["anchor"] = {
            "leafVersion": 1,
            "chainId": 8453,
            "registry": tribunl.VERDICT_REGISTRY_MAINNET,
            "epochId": 20261215,
            "leaf": leaf,
            "root": merkle_root(leaves),
            "proof": merkle_proof(leaves, leaf),
            "status": "published",
        }
    return verdict


def legacy_bundle(outcome="complete"):
    bundle = {
        "jobId": 7,
        "verdict": outcome,
        "evaluator": "0x" + "11" * 20,
        "judgedAt": "2026-12-06T08:00:00Z",
        "rubricVersion": "0.2",
        "jobType": "research",
        "wouldBeFeeUsd": 2.00,
        "attestationQuoteHash": QUOTE,
        "checks": [
            {"id": cid,
             "result": "pass" if outcome == "complete" else "fail",
             "detail": "ok"}
            for cid in ("claims-cited", "sources-live",
                        "numbers-recomputed", "dates-figures-match",
                        "contradictions-flagged")],
    }
    bundle["evidenceHash"] = evidence_hash(bundle)
    return bundle


class RealVectorTests(unittest.TestCase):
    def test_feed_epoch_roots_recompute(self):
        for epoch in VECTORS["epochs"]:
            self.assertEqual(merkle_root(epoch["leaves"]),
                             epoch["root"], epoch["epoch"])

    def test_feed_sample_proofs_verify(self):
        for epoch in VECTORS["epochs"]:
            row = epoch["sampleRow"]
            self.assertTrue(verify_merkle_proof(
                row["leaf"], epoch["sampleProof"], epoch["root"]),
                epoch["epoch"])
            self.assertEqual(
                merkle_proof(epoch["leaves"], row["leaf"]),
                epoch["sampleProof"], epoch["epoch"])

    def test_feed_proof_rejects_wrong_leaf(self):
        epoch = VECTORS["epochs"][0]
        self.assertFalse(verify_merkle_proof(
            "0x" + "ff" * 32, epoch["sampleProof"], epoch["root"]))

    def test_live_legacy_leaf_vector(self):
        # Real Dec 6, 2026 bundle fields and leaf, carried in the
        # SDK tests since 0.1.4. Leaf v1 forever.
        leaf = "0x" + leaf_hash(
            9000000011, "complete",
            "0x0540b97298c2ddacbc1aa919a5c590c4145f83229263fc925276"
            "c5d43a3280cc",
            "0xEE06d152480b1D5A99047E803018F0B4B8ccd1d1",
            1796565278).hex()
        self.assertEqual(
            leaf,
            "0x24439bb454272a8c8d845da265d8d5906e5a4c0d6a3c3a59ca48"
            "b8f8c1dba154")


class StructureAndHashTests(unittest.TestCase):
    def test_l1_complete(self):
        result = verify_verdict(tvf_verdict())
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["conformance"]["issuer_level"], "L1")
        self.assertEqual(result["steps"]["signature"]["status"],
                         "skipped")
        self.assertIn("verified issuer signature",
                      result["conformance"]["missing_for_next_level"])

    def test_reject_with_fail_is_valid(self):
        result = verify_verdict(tvf_verdict(outcome="reject"))
        self.assertTrue(result["valid"], result)

    def test_complete_with_failed_check_fails_outcome_rule(self):
        verdict = tvf_verdict()
        verdict["checks"][0]["result"] = "fail"
        verdict["evidenceHash"] = evidence_hash(verdict)
        result = verify_verdict(verdict)
        self.assertFalse(result["valid"])
        self.assertEqual(result["steps"]["outcome_rule"]["status"],
                         "fail")
        self.assertIsNone(result["conformance"]["issuer_level"])

    def test_reject_without_fail_fails_outcome_rule(self):
        verdict = tvf_verdict(outcome="reject")
        verdict["checks"][0]["result"] = "not_run"
        verdict["evidenceHash"] = evidence_hash(verdict)
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["outcome_rule"]["status"],
                         "fail")

    def test_evidence_hash_tamper_fails(self):
        verdict = tvf_verdict()
        verdict["checks"][0]["detail"] = "changed after judging"
        result = verify_verdict(verdict)
        self.assertFalse(result["valid"])
        self.assertEqual(result["steps"]["evidence_hash"]["status"],
                         "fail")

    def test_anchor_and_signature_excluded_from_hash(self):
        verdict = tvf_verdict(signed=True, anchored=True)
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["evidence_hash"]["status"],
                         "pass")

    def test_uncertain_outcome_refused(self):
        verdict = tvf_verdict()
        verdict["outcome"] = "uncertain"
        verdict["evidenceHash"] = evidence_hash(verdict)
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["structure"]["status"],
                         "fail")

    def test_unsupported_version_refused(self):
        verdict = tvf_verdict()
        verdict["tvfVersion"] = "9.9"
        verdict["evidenceHash"] = evidence_hash(verdict)
        result = verify_verdict(verdict)
        self.assertFalse(result["valid"])

    def test_float_price_refused_decimal_string_required(self):
        verdict = tvf_verdict()
        verdict["priceUsd"] = 2.00
        verdict["evidenceHash"] = evidence_hash(verdict)
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["structure"]["status"],
                         "fail")

    def test_duplicate_json_keys_refused(self):
        text = json.dumps(tvf_verdict())
        text = text[:-1] + ', "outcome": "reject"}'
        result = verify_verdict(text)
        self.assertFalse(result["valid"])
        self.assertIn("duplicate", result["problems"][0])

    def test_grouped_subject_needs_members(self):
        verdict = tvf_verdict()
        verdict["subject"] = {"id": "estate:grouped",
                              "granularity": "grouped"}
        verdict["evidenceHash"] = evidence_hash(verdict)
        self.assertFalse(verify_verdict(verdict)["valid"])
        verdict["subject"]["groupMembers"] = ["estate:vault:001", "estate:vault:002"]
        verdict["evidenceHash"] = evidence_hash(verdict)
        self.assertTrue(verify_verdict(verdict)["valid"])

    def test_extensions_ignored(self):
        verdict = tvf_verdict()
        verdict["extensions"] = {"example.com/x": {"anything": 1}}
        verdict["evidenceHash"] = evidence_hash(verdict)
        self.assertTrue(verify_verdict(verdict)["valid"])


class SignatureAndLevelTests(unittest.TestCase):
    def test_l2_signed_content_hash_deliverable(self):
        verdict = tvf_verdict(signed=True, content_hash=True,
                              deliverable=True)
        result = verify_verdict(verdict,
                                rubric_document=rubric_document())
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["steps"]["signature"]["status"],
                         "pass")
        self.assertEqual(result["steps"]["rubric_content"]["status"],
                         "pass")
        self.assertEqual(result["conformance"]["issuer_level"], "L2")
        self.assertEqual(tvf_conformance_level(verdict), "L2")

    def test_l3_attested_anchored_published(self):
        verdict = tvf_verdict(signed=True, content_hash=True,
                              deliverable=True, attested=True,
                              anchored=True)
        result = verify_verdict(verdict)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["conformance"]["issuer_level"], "L3")
        self.assertEqual(result["conformance"]["issuer_level_label"],
                         "TVF Issuer L3 Attested")
        self.assertTrue(result["attested"])

    def test_l3_needs_published_anchor(self):
        verdict = tvf_verdict(signed=True, content_hash=True,
                              deliverable=True, attested=True,
                              anchored=True)
        verdict["anchor"]["status"] = "built"
        result = verify_verdict(verdict)
        self.assertEqual(result["conformance"]["issuer_level"], "L2")
        self.assertTrue(any("published" in item for item in
                            result["conformance"]
                            ["missing_for_next_level"]))

    def test_signature_tamper_fails(self):
        verdict = tvf_verdict(signed=True)
        verdict["subject"]["id"] = "estate:vault:999"
        verdict["evidenceHash"] = evidence_hash(verdict)
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["signature"]["status"],
                         "fail")
        self.assertFalse(result["valid"])

    def test_ed25519_signature(self):
        verdict = tvf_verdict()
        verdict["issuer"] = {"id": "example-issuer"}
        verdict["evidenceHash"] = evidence_hash(verdict)
        pub, sig = ed25519_sign(b"\x01" * 32,
                                tvf_signature_message(verdict))
        verdict["signature"] = {"alg": "ed25519", "signer": pub,
                                "signature": sig}
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["signature"]["status"],
                         "pass", result)
        verdict["signature"]["signature"] = "0x" + "00" * 64
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["signature"]["status"],
                         "fail")

    def test_eip712_signature(self):
        verdict = tvf_verdict()
        digest = tribunl._tvf_eip712_digest(verdict)
        n = tribunl._SECP_N
        z = int.from_bytes(digest, "big")
        k = 12345
        point = tribunl._secp_mul(k, tribunl._SECP_G)
        r = point[0] % n
        sig_s = pow(k, -1, n) * (z + r) % n
        recid = point[1] % 2
        if sig_s > n // 2:
            sig_s = n - sig_s
            recid ^= 1
        verdict["signature"] = {
            "alg": "secp256k1-eip712", "signer": SIGNER,
            "signature": "0x" + (r.to_bytes(32, "big")
                                 + sig_s.to_bytes(32, "big")
                                 + bytes([27 + recid])).hex()}
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["signature"]["status"],
                         "pass", result)

    def test_rubric_document_mismatch_fails(self):
        verdict = tvf_verdict(content_hash=True)
        doc = rubric_document()
        doc["title"] = "Changed rubric"
        result = verify_verdict(verdict, rubric_document=doc)
        self.assertEqual(result["steps"]["rubric_content"]["status"],
                         "fail")
        self.assertFalse(result["valid"])


class LeafMerkleRootTests(unittest.TestCase):
    def test_leaf_mismatch_fails(self):
        verdict = tvf_verdict(anchored=True)
        verdict["anchor"]["leaf"] = "0x" + "ff" * 32
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["leaf"]["status"], "fail")
        self.assertFalse(result["valid"])

    def test_proof_mismatch_fails(self):
        verdict = tvf_verdict(anchored=True)
        verdict["anchor"]["proof"] = ["0x" + "33" * 32]
        result = verify_verdict(verdict)
        self.assertEqual(result["steps"]["merkle_proof"]["status"],
                         "fail")

    def test_expected_root(self):
        verdict = tvf_verdict(anchored=True)
        root = verdict["anchor"]["root"]
        self.assertTrue(verify_verdict(
            verdict, expected_root=root)["valid"])
        result = verify_verdict(verdict,
                                expected_root="0x" + "44" * 32)
        self.assertEqual(result["steps"]["root"]["status"], "fail")
        self.assertFalse(result["valid"])

    def test_positional_proof_entries(self):
        leaf, sibling = "0x" + "aa" * 32, "0x" + "bb" * 32
        root = "0x" + keccak256(
            bytes.fromhex("bb" * 32)
            + bytes.fromhex("aa" * 32)).hex()
        self.assertTrue(verify_merkle_proof(
            leaf, [{"hash": sibling, "side": "left"}], root))
        self.assertFalse(verify_merkle_proof(
            leaf, [{"hash": sibling, "side": "right"}], root))

    def test_odd_leaf_promoted(self):
        leaves = ["0x" + ("%02x" % i) * 32 for i in (1, 2, 3)]
        for leaf in leaves:
            self.assertTrue(verify_merkle_proof(
                leaf, merkle_proof(leaves, leaf),
                merkle_root(leaves)))


class LegacyAndTrustTests(unittest.TestCase):
    def test_legacy_bundle_grandfathered(self):
        bundle = legacy_bundle()
        leaf = "0x" + tribunl.leaf_for_bundle(bundle).hex()
        result = verify_verdict(
            {"evidenceBundle": bundle, "leaf": leaf})
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["format"], "legacy-bundle")
        self.assertIsNone(result["conformance"]["issuer_level"])
        self.assertIn("grandfathered",
                      result["conformance"]["issuer_level_label"])
        self.assertIn("verified issuer signature",
                      result["conformance"]["missing_for_next_level"])

    def test_legacy_zero_quote_not_attested(self):
        bundle = legacy_bundle()
        bundle["attestationQuoteHash"] = ZERO
        bundle["evidenceHash"] = evidence_hash(bundle)
        result = verify_verdict(bundle)
        self.assertFalse(result["attested"])
        self.assertTrue(any("zero" in w for w in result["warnings"]))

    def test_trust_separate_from_format(self):
        verdict = tvf_verdict()
        trusted = verify_verdict(
            verdict, trust_list=[{"id": ISSUER_ID, "level": "L1"}])
        self.assertTrue(trusted["valid"])
        self.assertTrue(trusted["trust"]["trusted"])
        untrusted = verify_verdict(verdict, trust_list=["other"])
        self.assertTrue(untrusted["valid"])
        self.assertFalse(untrusted["trust"]["trusted"])
        self.assertEqual(untrusted["steps"]["trust"]["status"],
                         "fail")
        unchecked = verify_verdict(verdict)
        self.assertIsNone(unchecked["trust"]["trusted"])

    def test_verify_trust_forms(self):
        self.assertTrue(verify_trust(
            ISSUER_ID, {"issuers": [{"issuerId": ISSUER_ID}]})
            ["trusted"])
        self.assertFalse(verify_trust(ISSUER_ID, [])["trusted"])
        self.assertIsNone(verify_trust(ISSUER_ID, None)["trusted"])

    def test_legacy_transcription_profile(self):
        bundle = legacy_bundle()
        leaf = "0x" + tribunl.leaf_for_bundle(bundle).hex()
        other = "0x" + "22" * 32
        verdict = {
            "tvfVersion": "0.1",
            "verdictId": "erc8004:8453:1236752:7",
            "jobId": 7,
            "issuer": {"id": "erc8004:8453:1236752",
                       "address": bundle["evaluator"]},
            "subject": {"id": "estate:vault:007",
                        "granularity": "individual"},
            "outcome": bundle["verdict"],
            "rubric": {"id": "tribunl:research", "version": "0.2"},
            "checks": bundle["checks"],
            "judgedAt": bundle["judgedAt"],
            "evidenceHash": bundle["evidenceHash"],
            "hashAlg": "keccak256",
            "hashProfile": "legacy-bundle-v1",
            "legacyBundle": bundle,
            "attestation": {"type": "tee-tdx",
                            "quoteHash": QUOTE},
            "anchor": {
                "leafVersion": 1, "leaf": leaf,
                "epochId": 20261206,
                "root": merkle_root([leaf, other]),
                "proof": merkle_proof([leaf, other], leaf),
                "status": "published", "chainId": 84532,
                "registry": tribunl.VERDICT_REGISTRY_SEPOLIA},
        }
        result = verify_verdict(verdict)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["conformance"]["issuer_level_label"],
                         "L3-pending-signature")
        verdict["checks"] = [dict(c) for c in bundle["checks"]]
        verdict["checks"][0]["detail"] = "mirror changed"
        result = verify_verdict(verdict)
        self.assertFalse(result["valid"])

    def test_canonical_json_utf8_native(self):
        self.assertIn(b"caf\xc3\xa9",
                      canonical_json({"x": "caf\u00e9"}))
        self.assertIn(b"\\u00e9",
                      canonical_json({"x": "caf\u00e9"},
                                     legacy=True))

    def test_duplicate_leaves_kept(self):
        leaf = "0x" + "aa" * 32
        self.assertNotEqual(merkle_root([leaf, leaf]), leaf)
        self.assertTrue(verify_merkle_proof(
            leaf, merkle_proof([leaf, leaf], leaf),
            merkle_root([leaf, leaf])))

    def test_result_is_json_serializable(self):
        result = verify_verdict(tvf_verdict(signed=True,
                                            anchored=True),
                                trust_list=[ISSUER_ID])
        json.dumps(result)


if __name__ == "__main__":
    unittest.main()
