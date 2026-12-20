"""Tribunl Python client library (stdlib only, no dependencies).

Wraps the live Tribunl A2A bridge at https://a2a.thetribunl.com.
Submit a job (brief plus deliverable plus sources), poll the task
until it reaches a terminal state, and get back a signed verdict.

Quick start::

    from tribunl import evaluate

    verdict = evaluate(
        brief="Check this research note against its sources.",
        deliverable="...the delivered work...",
        sources=[{"id": "S1", "url": "https://example.com/source"}],
        job_value_usd=100,
    )
    print(verdict.verdict)   # "complete" or "reject"
    print(verdict.summary)

    from tribunl import verify
    print(verify(verdict))

pay_on_complete() is the Pay on Complete v0.1 drop-in: wrap your
pay function, Tribunl judges the delivered work against a
checklist locked before judging, complete runs release exactly
once, reject never does. Finality defaults to the 48 hour appeal
window, immediate release is explicit opt-in, every failure
holds, and a Release Signal receipt comes back on every outcome.
The rail or the parties hold the funds. Tribunl never holds
funds, never signs payments, and takes no cut of the job value.
Spec: https://thetribunl.com/standard/pay-on-complete-0.1/

verify_verdict() is the Tribunl Verdict Format (TVF) v0.1
reference verifier: offline structure, evidenceHash, outcome
rule, signature, leaf v1, and Merkle proof checks with a
structured step result and a conformance level. Trust in an
issuer is a separate, optional check and never changes the
format result. Anyone can issue a TVF verdict and anyone can
verify one. The verifier is MIT licensed, like the rest of
this package.

sign_verdict() is the issuer-side helper for other issuers: it
signs a native TVF verdict with a caller-supplied key (secp256k1
EIP-712 by default, EIP-191 and Ed25519 also supported). No
Tribunl key ships in this package, and the helper never stores
or logs the key it is handed. Key declaration, rotation, and
revocation records parse with parse_key_record(), verify with
verify_key_record(), and feed step 9 trust reporting through
verify_verdict(..., key_records=[...]) or a trust list entry
carrying signer, signingSince, and keyDeclaration fields.

precedent() searches past verdicts like case law. TVF v0.1 is
the statute, the published format and rubric rules work is
judged against. Tribunl Precedent is the case law: how similar
work was actually judged, complete and reject, with the reason,
the per-check results, and a citation carrying the leaf and
root. Before paying for or delivering work, check precedent,
especially rejects under the same rubric and check, to avoid
repeating the mistake. Search is free and keyless. Past judging
is history, not a promise: it does not decide future verdicts.

list_rubrics(), get_rubric(), and publish_rubric() cover the
Rubric Marketplace. A rubric is a checklist: the rules work gets
judged against. Publish your checklist now. House checklists are judgeable
today at the normal prices. Judging against author checklists
is not live yet: it opens after the judge update, planned with
the Dec 21 model window, founder approval pending. Marketplace
rubrics are free in this release, and when author judging
opens the buyer will pay the normal $2 verdict price, the
author earns $0 for now and gets precedent history under the
checklist.
Publishing is not endorsement. House rubrics (core, retail, b2b)
are labeled house, marketplace rubrics are author-issued.
evaluate(..., rubric="author/slug@version") judges against a
published checklist, with its content hash pinned at order time.

verify() also reads the verdict epoch's root from the
VerdictRegistry: Base mainnet (chain 8453) first, with Base
Sepolia (chain 84532) fallback for epochs before the Dec 14, 2026
cutover. From the cutover epoch mainnet is authoritative.

API keys come from the api_key argument or the TRIBUNL_API_KEY
environment variable. The key value is never logged or printed.

Mainnet live Dec 14, 2026. Pricing: assertions $0.01, guard,
spending, and check pack calls $0.02, fast verdicts $0.25, core
and retail verdicts $2.00, B2B verdicts $25.00. Precedent
search and reputation lookup are free. Trials cover core
and retail only, never B2B, and trials remain testnet. Bridge
payments are Stripe live mode and x402 on Base mainnet. When a job
needs payment, evaluate()
does not raise: it returns a PaymentRequired object with a checkout
URL, and wait_for_verdict() resumes polling the same task after
the caller pays.

A "reject" verdict is a returned result, not an exception: the
deliverable did not pass the rubric checks.

Every submission states job_value_usd, the value of the job in USD
(the order total for retail, the order value for B2B). It is
required: a finite nonnegative number, at least $25 for core and
retail verdicts, no floor for B2B beyond nonnegative. Omitting it
raises InputRequiredError before any network call, and the bridge
refuses a fresh submission without a valid jobValueUsd with
JSON-RPC -32012 (no task, trial, or payment is created). Resuming
an existing task by id never needs the value again.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import inspect
import json
import math
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

__version__ = "0.3.0"

__all__ = [
    "TribunlClient",
    "Verdict",
    "PaymentRequired",
    "PayOnCompleteResult",
    "ReleaseContext",
    "TribunlError",
    "AuthenticationError",
    "RateLimitError",
    "InputRequiredError",
    "JudgingFailedError",
    "TaskCanceledError",
    "PollTimeoutError",
    "MicroPaymentRequiredError",
    "RegistryConfigError",
    "evaluate",
    "pay_on_complete",
    "pay_on_complete_x402",
    "verdict_token_claims",
    "mint_verdict_token",
    "verify_verdict_token",
    "verdict_token_gate",
    "hs256_signer",
    "InMemoryNonceStore",
    "VERDICT_TOKEN_HEADER",
    "VERDICT_TOKEN_TTL_SECONDS",
    "guard_check",
    "spend_check",
    "assertion",
    "fast_verdict",
    "check_pack",
    "check_balance",
    "reputation",
    "precedent",
    "list_rubrics",
    "get_rubric",
    "publish_rubric",
    "resume",
    "verify",
    "verify_verdict",
    "verify_trust",
    "sign_verdict",
    "parse_key_record",
    "parse_key_declaration",
    "verify_key_record",
    "sign_key_record",
    "key_record_message",
    "tvf_conformance_level",
    "canonical_json",
    "evidence_hash",
    "leaf_hash",
    "leaf_for_bundle",
    "merkle_root",
    "merkle_proof",
    "verify_merkle_proof",
    "tvf_signature_message",
    "registry_root_for_epoch",
    "keccak256",
    "TVF_VERSION",
    "TVF_LEAF_VERSION",
    "TVF_SIGNATURE_ALGS",
    "TVF_KEY_RECORD_TYPES",
    "TVF_OUTCOMES",
    "TVF_CONFORMANCE_LEVELS",
    "DEFAULT_BASE_URL",
    "DEFAULT_POLL_INTERVAL",
    "DEFAULT_POLL_TIMEOUT",
    "JOB_TYPES",
    "PRICES_USD",
    "HOUSE_CHECKLISTS",
    "APPEAL_WINDOW_SECONDS",
    "PAY_ON_COMPLETE_SPEC_VERSION",
    "CHECK_PACKS",
    "VERDICT_REGISTRY_MAINNET",
    "VERDICT_REGISTRY_SEPOLIA",
    "BASE_MAINNET_CHAIN_ID",
    "BASE_SEPOLIA_CHAIN_ID",
    "REGISTRY_CUTOVER_EPOCH",
    "DEFAULT_MAINNET_RPC_URL",
    "DEFAULT_SEPOLIA_RPC_URL",
]

DEFAULT_BASE_URL = "https://a2a.thetribunl.com"
FEED_URL = "https://thetribunl.com/feed"

# VerdictRegistry config, explicit. The mainnet registry (Base,
# chain 8453) and the Sepolia registry (chain 84532) live at the
# same address. Epochs are UTC calendar days as YYYYMMDD ints.
# Epoch 20261214 (Dec 14, 2026) is the cutover: from that epoch
# the mainnet registry is authoritative, before it the Sepolia
# registry is authoritative. verify() reads mainnet first and
# falls back to Sepolia for pre-cutover epochs. These addresses
# are never derived or guessed: an explicitly passed empty or
# malformed registry address raises RegistryConfigError instead
# of silently substituting another address.
VERDICT_REGISTRY_MAINNET = "0xf792f591fDB9020919F003724587e10Fa175CceE"
VERDICT_REGISTRY_SEPOLIA = "0xf792f591fDB9020919F003724587e10Fa175CceE"
BASE_MAINNET_CHAIN_ID = 8453
BASE_SEPOLIA_CHAIN_ID = 84532
REGISTRY_CUTOVER_EPOCH = 20261214
DEFAULT_MAINNET_RPC_URL = "https://base-rpc.publicnode.com"
DEFAULT_SEPOLIA_RPC_URL = "https://base-sepolia-rpc.publicnode.com"
DEFAULT_POLL_INTERVAL = 5.0
DEFAULT_POLL_TIMEOUT = 1200.0

JOB_TYPES = ("research", "code", "data", "retail", "b2b")
PRICES_USD = {"research": 2.00, "code": 2.00, "data": 2.00,
              "retail": 2.00, "b2b": 25.00}

# Deterministic check packs (POST /checks/pack, $0.02 per call).
CHECK_PACKS = ("api-webhook-payload", "sql-data-mutation")

# Size caps, same as the bridge (executor.py validate_job_shape).
# Oversize input fails fast here, before any network call.
MAX_BRIEF_CHARS = 8000
MAX_DELIVERABLE_CHARS = 40000
MAX_SOURCES = 20
MAX_SOURCE_ID_CHARS = 64
MAX_SOURCE_TEXT_CHARS = 20000
MAX_SOURCE_URL_CHARS = 2048
MAX_TOTAL_CHARS = 120000
MIN_JOB_VALUE_USD = 25.0

TERMINAL_STATES = ("completed", "failed", "canceled",
                   "input-required", "auth-required")
ZERO_HASH = "0x" + "00" * 32


# --- errors ---------------------------------------------------------

class TribunlError(Exception):
    """Base class for all Tribunl client errors."""


class AuthenticationError(TribunlError):
    """Bad or missing API key (JSON-RPC -32010 or REST 401)."""


class RateLimitError(TribunlError):
    """Rate limited (JSON-RPC -32011 or REST 429). Surfaced as-is;
    the client does not retry."""


class InputRequiredError(TribunlError):
    """The job needs more or different input. The message names the
    field at fault. Nothing is charged for an input-required job."""


class JudgingFailedError(TribunlError):
    """Judging failed after the bridge's own retries. A paid $2 is
    refunded and a consumed trial is restored by the bridge."""


class TaskCanceledError(TribunlError):
    """The task was canceled before a verdict was produced."""


class PollTimeoutError(TribunlError):
    """Polling ran past poll_timeout without a terminal state."""


class RegistryConfigError(TribunlError):
    """A VerdictRegistry address or RPC URL was explicitly
    configured but is empty or malformed. The client refuses to
    guess a registry address."""


class MicroPaymentRequiredError(TribunlError):
    """A micro check needs payment. The bridge response, including
    price and x402 challenge when present, is on .response."""

    def __init__(self, message, response=None):
        super().__init__(message)
        self.response = response or {}


# --- keccak256 (verbatim from the bridge's bundle_validation.py) ---
# Source: ~/workspace/goals/clockwork-evaluator/hidden_files/
# a2a-bridge/step4/bundle_validation.py, which vendors it verbatim
# from the judging service's clockwork_judge/hashing.py. Pure
# Python, stdlib only. Self-checked on load against the canonical
# empty-input vector.

def _rol(v: int, n: int) -> int:
    n %= 64
    return ((v << n) | (v >> (64 - n))) & ((1 << 64) - 1) if n else v


def _keccak_f1600(a: list[int]) -> list[int]:
    R = [[0, 36, 3, 41, 18],
         [1, 44, 10, 45, 2],
         [62, 6, 43, 15, 61],
         [28, 55, 25, 21, 56],
         [27, 20, 39, 8, 14]]
    RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
          0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
          0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
          0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
          0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
          0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], R[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
                a[x + 5 * y] &= (1 << 64) - 1
        a[0] ^= RC[rnd]
    return a


def keccak256(data: bytes) -> bytes:
    """Keccak-256 as used by Ethereum."""
    rate = 136
    msg = bytearray(data) + b"\x01"
    msg += b"\x00" * ((-len(msg)) % rate)
    msg[-1] |= 0x80
    s = [0] * 25
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        s = _keccak_f1600(s)
    return b"".join(v.to_bytes(8, "little") for v in s[:4])


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", \
    "keccak256 self-test failed"


# --- leaf encoding (pinned, from the bridge's bundle_validation.py) ---

def _u256(n: int) -> bytes:
    return n.to_bytes(32, "big")


def _addr(a: str) -> bytes:
    return bytes(12) + bytes.fromhex(a.lower().removeprefix("0x"))


def _b32(h: str) -> bytes:
    return bytes.fromhex(h.lower().removeprefix("0x"))


def leaf_hash(job_id: int, verdict: str, evidence_hash: str,
              evaluator: str, judged_at_unix: int) -> bytes:
    """keccak256(abi.encode(jobId uint256, verdict string,
    evidenceHash bytes32, evaluator address, judgedAtUnix uint256)).

    Pinned encoding: jobId uint256, verdict string (offset 160,
    length word, one data word), evidenceHash bytes32, evaluator
    address, judgedAtUnix uint256. Total preimage 224 bytes.
    """
    v = verdict.encode()
    tail = _u256(len(v)) + v + bytes((32 - len(v) % 32) % 32)
    preimage = (_u256(job_id) + _u256(160) + _b32(evidence_hash)
                + _addr(evaluator) + _u256(judged_at_unix) + tail)
    assert len(preimage) == 224, len(preimage)
    return keccak256(preimage)


def _judged_at_unix(judged_at: str) -> int:
    return int(datetime.strptime(judged_at, "%Y-%m-%dT%H:%M:%SZ")
               .replace(tzinfo=timezone.utc).timestamp())


def _coerce_job_id(job_id):
    """Coerce a job id to int.

    The data artifact travels through a protobuf Struct, whose
    numbers are doubles: a job id arrives as 9000000011.0, not
    9000000011. int() on a non-integral float would silently
    truncate, so that case raises instead."""
    if isinstance(job_id, float):
        if not job_id.is_integer():
            raise TribunlError(
                f"jobId {job_id!r} is not an integer")
        return int(job_id)
    return job_id


def leaf_for_bundle(bundle: dict) -> bytes:
    """Recompute the leaf for a finished evidence bundle."""
    return leaf_hash(_coerce_job_id(bundle["jobId"]),
                     bundle["verdict"],
                     bundle["evidenceHash"], bundle["evaluator"],
                     _judged_at_unix(bundle["judgedAt"]))


# --- client-side pre-validation (same rules as the bridge) ---------

def _validate_job(brief, deliverable, job_type, sources,
                  job_value_usd):
    """Return a list of problems (empty means valid). Each problem
    names the field at fault, mirroring the bridge's messages."""
    problems = []
    if not isinstance(brief, str) or not brief.strip():
        problems.append("brief is missing: send a brief describing "
                        "the work to judge")
    elif len(brief) > MAX_BRIEF_CHARS:
        problems.append(f"brief is {len(brief)} chars, over the "
                        f"{MAX_BRIEF_CHARS} char cap")
    if not isinstance(deliverable, str) or not deliverable.strip():
        problems.append("deliverable is missing: send the delivered "
                        "work under deliverable")
    elif len(deliverable) > MAX_DELIVERABLE_CHARS:
        problems.append(f"deliverable is {len(deliverable)} chars, "
                        f"over the {MAX_DELIVERABLE_CHARS} char cap")
    if job_type not in JOB_TYPES:
        problems.append(f"jobType must be one of "
                        f"{', '.join(JOB_TYPES)}, got {job_type!r}")
    # job_value_usd is required on every submission (the bridge
    # refuses a fresh submission without a valid jobValueUsd,
    # JSON-RPC -32012). The None default exists only so omitting it
    # raises this clear InputRequiredError instead of a TypeError;
    # it is always sent when valid.
    floor_applies = job_type in ("research", "code", "data", "retail")
    minimum = (f" (minimum ${MIN_JOB_VALUE_USD:.2f} for core and "
               f"retail verdicts)" if floor_applies else "")
    if job_value_usd is None:
        problems.append("jobValueUsd is required: pass "
                        "job_value_usd, the job value in USD as a "
                        f"number{minimum}")
    elif isinstance(job_value_usd, bool) or not isinstance(
            job_value_usd, (int, float)):
        problems.append(f"jobValueUsd is required and must be a USD "
                        f"number, got {job_value_usd!r}{minimum}")
    elif not math.isfinite(job_value_usd):
        problems.append("jobValueUsd is required and must be a "
                        f"finite USD number{minimum}")
    elif job_value_usd < 0:
        problems.append(f"jobValueUsd is ${job_value_usd:.2f}: "
                        f"jobValueUsd is required and must be a "
                        f"nonnegative USD number{minimum}")
    elif floor_applies and job_value_usd < MIN_JOB_VALUE_USD:
        problems.append(f"jobValueUsd is ${job_value_usd:.2f}, "
                        f"below the ${MIN_JOB_VALUE_USD:.2f} "
                        f"minimum job value for core and retail "
                        f"verdicts")
    if sources is None:
        sources = []
    if not isinstance(sources, list):
        problems.append("sources must be a list of {id, text?, url?} "
                        "entries")
        sources = []
    else:
        if len(sources) > MAX_SOURCES:
            problems.append(f"sources has {len(sources)} entries, "
                            f"over the {MAX_SOURCES} cap")
        for i, entry in enumerate(sources):
            if not isinstance(entry, dict):
                problems.append(f"sources[{i}] must be an object "
                                "with id and text and/or url")
                continue
            sid = entry.get("id")
            if not isinstance(sid, str) or not sid.strip():
                problems.append(f"sources[{i}].id is missing: every "
                                "source needs an id such as S1")
            elif len(sid) > MAX_SOURCE_ID_CHARS:
                problems.append(f"sources[{i}].id is over the "
                                f"{MAX_SOURCE_ID_CHARS} char cap")
            text = entry.get("text")
            if text is not None and not isinstance(text, str):
                problems.append(f"sources[{i}].text must be a string")
            elif isinstance(text, str) and len(text) > MAX_SOURCE_TEXT_CHARS:
                problems.append(f"sources[{i}].text is {len(text)} "
                                f"chars, over the "
                                f"{MAX_SOURCE_TEXT_CHARS} char cap")
            url = entry.get("url")
            if url is not None and not isinstance(url, str):
                problems.append(f"sources[{i}].url must be a string")
            elif isinstance(url, str) and len(url) > MAX_SOURCE_URL_CHARS:
                problems.append(f"sources[{i}].url is over the "
                                f"{MAX_SOURCE_URL_CHARS} char cap")
            if not isinstance(text, str) and not isinstance(url, str):
                problems.append(f"sources[{i}] needs text and/or url")
    total = 0
    for value in (brief, deliverable):
        if isinstance(value, str):
            total += len(value)
    if isinstance(sources, list):
        for entry in sources:
            if isinstance(entry, dict):
                for value in (entry.get("text"), entry.get("url")):
                    if isinstance(value, str):
                        total += len(value)
    if total > MAX_TOTAL_CHARS:
        problems.append(f"job total is {total} chars, over the "
                        f"{MAX_TOTAL_CHARS} char cap")
    return problems


# --- result types ---------------------------------------------------

class Verdict:
    """A completed Tribunl verdict.

    Attributes:
        verdict: "complete" or "reject". A reject is a returned
            result, not an exception.
        summary: the text artifact (one-line verdict and reason).
        data: the full verdict data artifact.
        leaf: the leaf hash string from the data artifact.
        job_id: the job id, from evidenceBundle jobId.
        task_id: the A2A task id.
        rubric_version: the rubric the bundle was judged under.
        receipt_url: the public receipt URL.
        evidence_bundle: the evidence bundle dict.
    """

    def __init__(self, verdict, summary, data, leaf, job_id,
                 task_id, rubric_version, receipt_url,
                 evidence_bundle):
        self.verdict = verdict
        self.summary = summary
        self.data = data
        self.leaf = leaf
        self.job_id = job_id
        self.task_id = task_id
        self.rubric_version = rubric_version
        self.receipt_url = receipt_url
        self.evidence_bundle = evidence_bundle

    def to_dict(self):
        return {
            "verdict": self.verdict,
            "summary": self.summary,
            "data": self.data,
            "leaf": self.leaf,
            "job_id": self.job_id,
            "task_id": self.task_id,
            "rubric_version": self.rubric_version,
            "receipt_url": self.receipt_url,
            "evidence_bundle": self.evidence_bundle,
        }

    def __getitem__(self, key):
        return self.to_dict()[key]

    def get(self, key, default=None):
        return self.to_dict().get(key, default)

    def keys(self):
        return self.to_dict().keys()

    def __repr__(self):
        return (f"Verdict(verdict={self.verdict!r}, "
                f"job_id={self.job_id!r}, task_id={self.task_id!r}, "
                f"leaf={self.leaf!r})")


class PaymentRequired:
    """A job parked at auth-required: payment is needed before
    judging starts. Nothing has been judged yet.

    Attributes:
        checkout_url: the Stripe checkout URL from the bridge
            message ("Pay here: <url>").
        task_id: the A2A task id, to resume polling after payment.
        price: the price text from the bridge message, for example
            "$2.00" or "$25.00".

    Call wait_for_verdict() after paying to resume polling the
    same task and get the Verdict.
    """

    def __init__(self, checkout_url, task_id, price, client,
                 poll_interval=None, poll_timeout=None):
        self.checkout_url = checkout_url
        self.task_id = task_id
        self.price = price
        self._client = client
        self._poll_interval = poll_interval
        self._poll_timeout = poll_timeout

    def wait_for_verdict(self, poll_interval=None, poll_timeout=None):
        """Resume polling the same task after payment and return
        the Verdict."""
        return self._client.poll(
            self.task_id,
            poll_interval=poll_interval if poll_interval is not None
            else self._poll_interval,
            poll_timeout=poll_timeout if poll_timeout is not None
            else self._poll_timeout)

    def __repr__(self):
        return (f"PaymentRequired(task_id={self.task_id!r}, "
                f"price={self.price!r}, "
                f"checkout_url={self.checkout_url!r})")


# --- pay on complete ------------------------------------------------
# Pay on Complete v0.1: wrap your pay function, Tribunl judges the
# delivered work against a checklist locked before judging, complete
# runs release exactly once, reject never does. The rail or the
# parties hold the funds. Tribunl never holds funds, never signs
# payments, and takes no cut of the job value. Finality defaults to
# the 48 hour appeal window; "immediate" is explicit opt-in chosen
# at agreement time. Every failure holds. Spec:
# https://thetribunl.com/standard/pay-on-complete-0.1/

PAY_ON_COMPLETE_SPEC_VERSION = "0.1"
APPEAL_WINDOW_SECONDS = 48 * 60 * 60

# House checklist names mapped to job types, same as the JS SDK.
HOUSE_CHECKLISTS = {
    "core-research": "research",
    "research": "research",
    "core-code": "code",
    "code": "code",
    "core-data": "data",
    "data": "data",
    "retail": "retail",
    "b2b": "b2b",
}


class ReleaseContext:
    """Context handed to the release callback.

    Attributes:
        idempotency_key: pass this to your rail so a retry cannot
            pay twice.
        agreement_id: the agreement id.
        receipt: the Release Signal receipt dict. Its state is
            updated in place as the outcome settles.
    """

    def __init__(self, idempotency_key, agreement_id, receipt):
        self.idempotency_key = idempotency_key
        self.agreement_id = agreement_id
        self.receipt = receipt

    def __repr__(self):
        return (f"ReleaseContext(agreement_id={self.agreement_id!r}, "
                f"idempotency_key={self.idempotency_key!r})")


class PayOnCompleteResult:
    """Result of pay_on_complete(). A hold is a result, not an
    exception. Only validation errors raise.

    Attributes:
        kind: always "pay-on-complete".
        state: "released", "held", "pending-finality", or
            "release-failed".
        released: True only when the release callback completed.
        verdict: the Verdict, or None when no verdict was reached.
        payment_required: PaymentRequired when the verdict fee
            needs payment before judging, else None.
        receipt: the Release Signal receipt dict, returned on
            every outcome. Unknown upstream fields are None, never
            invented. The API key never appears here.
        release_result: whatever the release callback returned.
        error: captured error text for held and release-failed
            outcomes, with the API key scrubbed, else None.

    finalize(appeal_waived=False) finalizes a pending-finality
    result after the appeal deadline, or with a real appeal
    waiver: it runs release exactly once and returns the updated
    result. On any other state it returns the result unchanged.
    It never re-judges and never re-charges.
    """

    def __init__(self, state, verdict, payment_required, receipt,
                 release_result, error, finalize_impl):
        self.kind = "pay-on-complete"
        self.state = state
        self.released = state == "released"
        self.verdict = verdict
        self.payment_required = payment_required
        self.receipt = receipt
        self.release_result = release_result
        self.error = error
        self._finalize_impl = finalize_impl

    def finalize(self, appeal_waived=False):
        return self._finalize_impl(appeal_waived=appeal_waived)

    def to_dict(self):
        return {
            "kind": self.kind,
            "state": self.state,
            "released": self.released,
            "verdict": (self.verdict.to_dict()
                        if self.verdict is not None else None),
            "paymentRequired": (
                {"checkoutUrl": self.payment_required.checkout_url,
                 "taskId": self.payment_required.task_id,
                 "price": self.payment_required.price}
                if self.payment_required is not None else None),
            "receipt": copy.deepcopy(self.receipt),
            "releaseResult": self.release_result,
            "error": self.error,
        }

    def __repr__(self):
        return (f"PayOnCompleteResult(state={self.state!r}, "
                f"released={self.released!r}, "
                f"agreement_id={self.receipt.get('agreementId')!r})")


def _parse_iso_seconds(value):
    """ISO 8601 timestamp to epoch seconds, or None."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _iso_z(epoch_seconds):
    """Epoch seconds to ISO 8601 UTC with milliseconds, Z suffix,
    matching the JS SDK receipt format."""
    moment = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + \
        f"{moment.microsecond // 1000:03d}Z"


def _validate_check_pack(request):
    """Return a list of problems with a check pack request (empty
    means valid). Only the shape the client can know is checked
    here, so a bad pack name or a missing required field fails
    before any network call and nothing is charged. The bridge
    validates the rest and answers 400, free, before payment."""
    if not isinstance(request, dict):
        return ["check_pack body must be an object with a pack "
                "field, for example {\"pack\": "
                "\"api-webhook-payload\", \"payload\": {...}}"]
    pack = request.get("pack")
    if pack not in CHECK_PACKS:
        return [f"pack must be one of {', '.join(CHECK_PACKS)}, "
                f"got {pack!r}"]
    problems = []
    if pack == "api-webhook-payload" and "payload" not in request:
        problems.append(
            "payload is required for the api-webhook-payload pack: "
            "send the mutation payload to check under payload")
    if pack == "sql-data-mutation":
        sql = request.get("sql")
        if not isinstance(sql, str) or not sql.strip():
            problems.append(
                "sql is required for the sql-data-mutation pack: "
                "send the SQL statement to check under sql")
    return problems


# --- client ---------------------------------------------------------


# Marketplace rubric id: author/slug@version. Author and slug are
# lowercase slugs; version is a dotted version string. House
# rubrics keep bare names and are selected with job_type instead.
_RUBRIC_ID_RE = re.compile(
    r"^[a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9_-]*"
    r"@[0-9]+(\.[0-9]+){0,3}([-.+][0-9A-Za-z.-]+)?$")
_RUBRIC_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


def _validate_rubric_id(rubric):
    """The marketplace rubric id problem, or None."""
    if not isinstance(rubric, str) or not _RUBRIC_ID_RE.match(
            rubric.strip()):
        return ("rubric must be a marketplace checklist id like "
                "\"author/slug@1.0.0\", got "
                f"{rubric!r}")
    return None


def _validate_publish_rubric(body):
    """Client-side shape check for publish_rubric, mirroring the
    bridge contract. Returns a list of problems. The bridge
    validator is authoritative; this only fails fast."""
    problems = []
    if not isinstance(body, dict):
        return ["publish_rubric body must be a dict"]
    for field in ("slug", "version", "title", "purpose",
                  "outcomeRule"):
        value = body.get(field)
        if not isinstance(value, str) or not value.strip():
            problems.append(f"{field} is required and must be "
                            "a nonempty string")
    slug = body.get("slug")
    if isinstance(slug, str) and slug.strip() and not \
            _RUBRIC_SLUG_RE.match(slug.strip()):
        problems.append(
            "slug must be lowercase letters, digits, hyphens, "
            "or underscores")
    for field in ("category", "license"):
        value = body.get(field)
        if value is not None and (
                not isinstance(value, str) or not value.strip()):
            problems.append(f"{field} must be a nonempty string "
                            "when given")
    checks = body.get("checks")
    if not isinstance(checks, list) or not checks:
        problems.append("checks is required: a nonempty list of "
                        "{id, description, evidence, rule}")
    else:
        seen = set()
        for i, check in enumerate(checks):
            if not isinstance(check, dict):
                problems.append(f"checks[{i}] must be a dict")
                continue
            for field in ("id", "description", "evidence",
                          "rule"):
                value = check.get(field)
                if not isinstance(value, str) or not value.strip():
                    problems.append(
                        f"checks[{i}].{field} is required and "
                        "must be a nonempty string")
            cid = check.get("id")
            if isinstance(cid, str):
                if cid in seen:
                    problems.append(
                        f"duplicate check id {cid!r}")
                seen.add(cid)
    return problems


class TribunlClient:
    """Client for the Tribunl A2A bridge.

    Args:
        api_key: Tribunl API key. Falls back to the
            TRIBUNL_API_KEY environment variable. Required for
            submit and poll; verify() works without one.
        base_url: bridge base URL, default
            https://a2a.thetribunl.com.
        poll_interval: seconds between task polls, default 5.
        poll_timeout: seconds to poll before giving up, default
            1200 (judging takes about 90 seconds; the bridge
            retries up to 3 times with 60 second waits).
    """

    def __init__(self, api_key=None, base_url=None,
                 poll_interval=DEFAULT_POLL_INTERVAL,
                 poll_timeout=DEFAULT_POLL_TIMEOUT,
                 mainnet_registry=None, sepolia_registry=None,
                 mainnet_rpc_url=None, sepolia_rpc_url=None):
        self.api_key = api_key or os.environ.get("TRIBUNL_API_KEY")
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.poll_interval = poll_interval
        self.poll_timeout = poll_timeout
        # Explicit VerdictRegistry config for verify(). None means
        # the pinned module constants; an empty or malformed value
        # raises RegistryConfigError at verify time rather than
        # being guessed or substituted.
        self.mainnet_registry = mainnet_registry
        self.sepolia_registry = sepolia_registry
        self.mainnet_rpc_url = mainnet_rpc_url
        self.sepolia_rpc_url = sepolia_rpc_url
        # Pay on Complete dedupe: idempotency key to entry with a
        # done event and the settled result. Duplicate and
        # concurrent calls on one client judge once and release at
        # most once.
        self._pay_on_complete_cache = {}
        self._pay_on_complete_lock = threading.Lock()

    # -- low level HTTP ---------------------------------------------

    def _headers(self):
        if not self.api_key:
            raise AuthenticationError(
                "no API key: pass api_key or set TRIBUNL_API_KEY")
        return {
            "Content-Type": "application/json",
            "A2A-Version": "1.0",
            "X-API-Key": self.api_key,
        }

    def _request(self, method, path, payload=None):
        url = self.base_url + path
        body = json.dumps(payload).encode() if payload is not None else None
        request = Request(url, data=body, method=method,
                          headers=self._headers())
        try:
            with urlopen(request, timeout=30) as response:
                raw = response.read()
        except HTTPError as e:
            if e.code == 401:
                raise AuthenticationError(
                    "authentication failed (REST 401): bad or "
                    "missing API key") from e
            if e.code == 429:
                raise RateLimitError(
                    "rate limited (REST 429)") from e
            raise TribunlError(
                f"bridge request failed: HTTP {e.code}") from e
        except URLError as e:
            raise TribunlError(f"bridge request failed: {e}") from e
        try:
            return json.loads(raw.decode())
        except (ValueError, UnicodeDecodeError) as e:
            raise TribunlError(
                "bridge returned a response that is not JSON") from e

    # -- submit ------------------------------------------------------

    def submit(self, brief, deliverable, job_type="research",
               sources=None, job_value_usd=None, rubric=None):
        """Submit a job and return the A2A task id.

        job_value_usd is required: the job value in USD, at least
        $25 for core and retail, no B2B floor beyond nonnegative.
        rubric optionally names a house checklist today, or an
        author checklist "author/slug@version" (a rubric is a
        checklist: the rules work gets judged against). Judging
        against author checklists is not live yet: a job naming
        one pins the checklist content hash, then fails before
        payment, nothing charged, no trial spent. When it opens
        after the judge update, the buyer will pay the normal $2
        verdict price while marketplace rubrics are free. Publishing a checklist is
        not endorsement; author-issued checklists are labeled
        apart from house rubrics.
        Raises InputRequiredError when client-side pre-validation
        fails or the bridge refuses the value (-32012),
        AuthenticationError on -32010, RateLimitError on -32011.
        No retry is done here.
        """
        sources = list(sources) if sources is not None else []
        problems = _validate_job(brief, deliverable, job_type,
                                 sources, job_value_usd)
        if rubric is not None:
            problem = _validate_rubric_id(rubric)
            if problem:
                problems.append(problem)
        if problems:
            raise InputRequiredError("; ".join(problems))
        data = {
            "brief": brief,
            "deliverable": deliverable,
            "sources": sources,
            "jobType": job_type,
            "jobValueUsd": job_value_usd,
        }
        if rubric is not None:
            # Marketplace checklist, judged at the normal $2
            # verdict price while rubrics are free. The bridge
            # pins the checklist content hash at order time.
            data["rubric"] = rubric.strip()
        payload = {
            "jsonrpc": "2.0",
            "id": uuid.uuid4().hex,
            "method": "SendMessage",
            "params": {
                "message": {
                    # The bridge runs a2a-sdk 1.3.1 (protobuf JSON):
                    # the role must be the enum name ROLE_USER, not
                    # the A2A spec's lowercase "user" (the bridge
                    # answers -32602 to the lowercase form), and a
                    # messageId is supplied, as the bridge's own
                    # client does.
                    "messageId": uuid.uuid4().hex,
                    "role": "ROLE_USER",
                    "parts": [
                        {"text": brief},
                        {"data": data},
                    ],
                },
            },
        }
        response = self._request("POST", "/", payload)
        error = response.get("error") if isinstance(response, dict) else None
        if error:
            code = error.get("code")
            message = error.get("message", "")
            if code == -32010:
                raise AuthenticationError(
                    f"authentication failed (JSON-RPC -32010): "
                    f"{message}")
            if code == -32011:
                raise RateLimitError(
                    f"rate limited (JSON-RPC -32011): {message}")
            if code == -32012:
                raise InputRequiredError(
                    f"invalid job value (JSON-RPC -32012): "
                    f"{message}")
            raise TribunlError(
                f"bridge JSON-RPC error {code}: {message}")
        result = response.get("result") if isinstance(response, dict) else None
        # The JSON-RPC result is a SendMessageResponse, which wraps
        # the task: {"task": {"id": ...}}. The task itself is never
        # the bare result. (Found in live verification, Dec 6: the
        # first attempt read result["id"], got nothing, and raised
        # even though the task had been created and judged.)
        task = result.get("task") if isinstance(result, dict) else None
        task_id = task.get("id") if isinstance(task, dict) else None
        if not task_id and isinstance(result, dict):
            task_id = result.get("id")
        if not task_id:
            raise TribunlError(
                "bridge submit response carried no task id")
        return task_id

    # -- task reads ---------------------------------------------------

    def get_task(self, task_id):
        """Fetch one task by id (GET /tasks/{id}). Returns the task
        dict as the bridge returned it."""
        task = self._request("GET", f"/tasks/{task_id}")
        if isinstance(task, dict) and isinstance(
                task.get("result"), dict):
            task = task["result"]
        return task

    @staticmethod
    def _normalize_state(state):
        """Normalize a task state to the lowercase A2A form.

        The bridge REST binding returns proto enum names
        (TASK_STATE_COMPLETED, TASK_STATE_INPUT_REQUIRED, ...);
        the A2A spec uses the lowercase forms (completed,
        input-required, ...). Accept both, so a poll loop never
        fails on the spelling."""
        if not isinstance(state, str):
            return state
        if state.startswith("TASK_STATE_"):
            return state[len("TASK_STATE_"):].lower().replace(
                "_", "-")
        return state

    @staticmethod
    def _task_state(task):
        status = task.get("status") if isinstance(task, dict) else None
        if isinstance(status, dict):
            state = status.get("state")
            if state:
                return TribunlClient._normalize_state(state)
        if isinstance(task, dict):
            return TribunlClient._normalize_state(task.get("state"))
        return None

    @staticmethod
    def _task_message_text(task):
        """Concatenate the text parts of the task status message."""
        status = task.get("status") if isinstance(task, dict) else None
        message = status.get("message") if isinstance(status, dict) else None
        if not isinstance(message, dict):
            message = task.get("message") if isinstance(task, dict) else None
        texts = []
        if isinstance(message, dict):
            for part in message.get("parts", []):
                if isinstance(part, dict) and part.get("text"):
                    texts.append(part["text"])
        return " ".join(texts)

    @staticmethod
    def _artifact(task, name):
        """Return the named artifact dict, or None."""
        artifacts = task.get("artifacts") if isinstance(task, dict) else None
        if not isinstance(artifacts, list):
            return None
        for artifact in artifacts:
            if isinstance(artifact, dict) and artifact.get("name") == name:
                return artifact
        return None

    @staticmethod
    def _artifact_text(artifact):
        for part in artifact.get("parts", []):
            if isinstance(part, dict) and part.get("text"):
                return part["text"]
        return ""

    @staticmethod
    def _artifact_data(artifact):
        for part in artifact.get("parts", []):
            if isinstance(part, dict) and isinstance(
                    part.get("data"), dict):
                return part["data"]
        return None

    def _verdict_from_task(self, task, task_id):
        text_artifact = self._artifact(task, "tribunl-verdict-text")
        data_artifact = self._artifact(task, "tribunl-verdict-data")
        if text_artifact is None or data_artifact is None:
            raise TribunlError(
                "completed task is missing a tribunl verdict "
                "artifact")
        data = self._artifact_data(data_artifact)
        if data is None:
            raise TribunlError(
                "tribunl-verdict-data artifact carries no data part")
        bundle = data.get("evidenceBundle") or {}
        job_id = bundle.get("jobId")
        if isinstance(job_id, float) and job_id.is_integer():
            job_id = int(job_id)
        return Verdict(
            verdict=data.get("verdict"),
            summary=self._artifact_text(text_artifact),
            data=data,
            leaf=data.get("leaf"),
            job_id=job_id,
            task_id=task_id,
            rubric_version=data.get("rubricVersion"),
            receipt_url=data.get("receiptUrl"),
            evidence_bundle=bundle,
        )

    # -- polling -------------------------------------------------------

    def poll(self, task_id, poll_interval=None, poll_timeout=None):
        """Poll GET /tasks/{task_id} until a terminal state.

        Returns a Verdict on completed, or a PaymentRequired on
        auth-required. Raises InputRequiredError on input-required,
        JudgingFailedError on failed, TaskCanceledError on canceled,
        and PollTimeoutError when poll_timeout passes first.
        """
        interval = self.poll_interval if poll_interval is None \
            else poll_interval
        timeout = self.poll_timeout if poll_timeout is None \
            else poll_timeout
        deadline = time.monotonic() + timeout
        while True:
            task = self.get_task(task_id)
            state = self._task_state(task)
            if state == "completed":
                return self._verdict_from_task(task, task_id)
            if state == "input-required":
                raise InputRequiredError(
                    self._task_message_text(task) or
                    "input-required: more is needed before this job "
                    "can be judged")
            if state == "auth-required":
                message = self._task_message_text(task)
                url_match = re.search(r"Pay here:\s*(\S+)", message)
                price_match = re.search(r"\$\d+\.\d{2}", message)
                return PaymentRequired(
                    checkout_url=url_match.group(1)
                    if url_match else None,
                    task_id=task_id,
                    price=price_match.group(0)
                    if price_match else None,
                    client=self,
                    poll_interval=interval,
                    poll_timeout=timeout)
            if state == "failed":
                raise JudgingFailedError(
                    self._task_message_text(task) or
                    "judging failed")
            if state == "canceled":
                raise TaskCanceledError(
                    self._task_message_text(task) or
                    "task was canceled")
            if state is not None and state not in (
                    "submitted", "working"):
                raise TribunlError(
                    f"unknown task state: {state!r}")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PollTimeoutError(
                    f"task {task_id} did not reach a terminal state "
                    f"within {timeout} seconds")
            time.sleep(min(interval, remaining))

    def resume(self, task_id, poll_interval=None, poll_timeout=None):
        """Resume polling a task parked at auth-required or
        input-required, after the caller has paid or supplied the
        missing material. Same as poll()."""
        return self.poll(task_id, poll_interval=poll_interval,
                         poll_timeout=poll_timeout)


    # -- micro checks --------------------------------------------------
    # Guard, spending, and check packs $0.02, assertions $0.01,
    # fast verdict $0.25. Prepaid check balance with an API key, or
    # exact x402 payment header signed by the caller's own wallet.
    # Assertions, fast verdicts, and check packs also work keyless
    # with an x402 payment header.

    def _micro_request(self, method, path, payload=None,
                       payment_header=None, require_key=True):
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        elif require_key:
            raise AuthenticationError(
                "no API key: pass api_key or set TRIBUNL_API_KEY")
        if payment_header:
            headers["PAYMENT-SIGNATURE"] = payment_header
        body = json.dumps(payload).encode() if payload is not None else None
        request = Request(self.base_url + path, data=body,
                          method=method, headers=headers)
        try:
            with urlopen(request, timeout=45) as response:
                raw = response.read()
        except HTTPError as e:
            raw = e.read()
            try:
                data = json.loads(raw.decode())
            except Exception:
                data = {}
            message = data.get("message") or f"HTTP {e.code}"
            if e.code == 402:
                raise MicroPaymentRequiredError(message, data) from e
            if e.code == 401:
                raise AuthenticationError(message) from e
            if e.code == 429:
                raise RateLimitError(message) from e
            if e.code in (400, 409):
                raise InputRequiredError(message) from e
            raise TribunlError(message) from e
        except URLError as e:
            raise TribunlError(f"bridge request failed: {e}") from e
        return json.loads(raw.decode())

    def check_balance(self):
        """Read prepaid check balance and free guard/spending counts."""
        return self._micro_request("GET", "/checks/balance")

    def reputation(self, agent_id, history=None):
        """Read one agent's public reputation record. Free, no API
        key required, rate limited by the bridge.

        agent_id is the canonical typed id (for example
        "estate:vault:007") or a short alias ("vault-007"). The
        record is counts, rates with denominators, streaks, and
        receipts, never a composite score. Grouped-era verdicts
        are labeled and excluded from the individual rate, and
        Proof Council PASS/FLAG is a separate block. Pass
        history="full" for every epoch row with Merkle proof
        arrays; the default returns the summary plus recent rows.
        An unknown agent raises TribunlError with the bridge
        message; a rate limit raises RateLimitError.
        """
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise InputRequiredError(
                "agent_id is required: pass the canonical agent id "
                "(for example estate:vault:007) or its alias "
                "(vault-007)")
        if history is not None and history != "full":
            raise InputRequiredError(
                'history must be None or "full", '
                f"got {history!r}")
        path = "/reputation/" + quote(agent_id.strip(), safe="")
        if history == "full":
            path += "?history=full"
        return self._micro_request("GET", path, require_key=False)

    def precedent(self, q=None, rubric=None, check=None,
                  outcome=None, agent=None, date_from=None,
                  date_to=None, limit=None, offset=None):
        """Search past verdicts like case law. Free, no API key
        required, rate limited by the bridge (60 requests per
        hour per IP).

        TVF v0.1 is the statute, the published format and rubric
        rules work is judged against. Tribunl Precedent is the
        case law: how similar work was actually judged. Before
        paying for or delivering work, check how similar work was
        judged, especially rejects under the same rubric and
        check, to avoid repeating the mistake.

        All filters are optional and combine. q is a keyword
        search over verdict reason text and check details.
        rubric and check narrow to one rubric or one named check
        (for example rubric="core", check="claims-cited").
        outcome is "complete" or "reject". agent is a canonical
        agent id or alias (for example "estate:vault:007" or
        "vault-007"). date_from and date_to bound the epoch
        dates, as "YYYY-MM-DD" strings; they go on the wire as
        the from and to query parameters. limit is the page
        size, an integer from 1 to 100. offset skips that many
        results, for paging. A bad outcome, limit, or offset
        raises InputRequiredError before any network call.

        The result carries a denominator block (how many verdicts
        match out of how many searched, split complete and
        reject) and a results list. Each result carries the
        outcome, rubric, per-check results, reason excerpt,
        agent, epoch, and a citation with the leaf and root, so
        it can be verified under TVF v0.1. There is no score,
        and no rate without its denominator. Past judging is
        history, not a promise: it does not decide future
        verdicts. A rate limit raises RateLimitError.
        """
        if outcome is not None and outcome not in (
                "complete", "reject"):
            raise InputRequiredError(
                'outcome must be "complete" or "reject", '
                f"got {outcome!r}")
        if limit is not None and (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or not 1 <= limit <= 100):
            raise InputRequiredError(
                "limit must be an integer from 1 to 100, "
                f"got {limit!r}")
        if offset is not None and (
                isinstance(offset, bool)
                or not isinstance(offset, int)
                or offset < 0):
            raise InputRequiredError(
                "offset must be a nonnegative integer, "
                f"got {offset!r}")
        params = []
        for name, value in (("q", q), ("rubric", rubric),
                            ("check", check),
                            ("outcome", outcome),
                            ("agent", agent),
                            ("from", date_from), ("to", date_to),
                            ("limit", limit),
                            ("offset", offset)):
            if value is None:
                continue
            if isinstance(value, str):
                value = value.strip()
                if not value:
                    continue
            params.append((name, value))
        path = "/precedent"
        if params:
            path += "?" + urlencode(params)
        return self._micro_request("GET", path, require_key=False)


    def list_rubrics(self, q=None, author=None, category=None):
        """List published checklists. Free, no API key required.

        A rubric is a checklist: the rules work gets judged
        against. This lists house rubrics (core, retail, b2b,
        labeled house) and author-issued marketplace checklists.
        Publishing is not endorsement. Marketplace rubrics are
        free in this release. House checklists are judgeable
        today. Judging against author checklists is not live
        yet: it opens after the judge update, planned with the
        Dec 21 model window, founder approval pending, and then
        judging against one will cost the normal $2 verdict
        price and the author earns $0 for now.

        q searches title and purpose, author narrows to one
        author slug, category narrows to one category. All
        filters are optional and combine. The result is
        {"rubrics": [...], "count": n}. Each rubric carries id
        ("author/slug@version" for author-issued), author, slug,
        latestVersion, title, purpose, category, priceTier
        ("free"), house, and stats with verdicts, complete,
        reject, appeals, and lastJudgedAt. Counts always carry
        their denominator. There is no score.
        """
        params = []
        for name, value in (("q", q), ("author", author),
                            ("category", category)):
            if value is None:
                continue
            if isinstance(value, str):
                value = value.strip()
                if not value:
                    continue
            params.append((name, value))
        path = "/rubrics"
        if params:
            path += "?" + urlencode(params)
        return self._micro_request("GET", path, require_key=False)

    def get_rubric(self, author, slug=None, version=None):
        """Read one published checklist in full. Free, no API
        key required.

        Pass author and slug, or one id "author/slug" or
        "author/slug@version" as author. version optionally pins
        one published version; without it the latest version is
        returned. The result carries the checks (id,
        description, evidence, rule), the outcome rule, version
        history with content hashes, priceTier ("free"), house
        or author-issued labeling, denominator stats, and a
        precedent filter for past verdicts under this checklist.
        A published version never changes: a change is a new
        version with a new content hash.
        """
        if slug is None:
            if not isinstance(author, str) or "/" not in author:
                raise InputRequiredError(
                    "get_rubric needs author and slug, or one "
                    "id like \"author/slug@1.0.0\"")
            author, _, slug = author.strip().partition("/")
            if "@" in slug:
                slug, _, pinned = slug.partition("@")
                if version is None:
                    version = pinned
        for name, value in (("author", author), ("slug", slug)):
            if not isinstance(value, str) or not value.strip():
                raise InputRequiredError(
                    f"{name} is required and must be a nonempty "
                    "string")
        path = ("/rubrics/" + quote(author.strip(), safe="")
                + "/" + quote(slug.strip(), safe=""))
        if version is not None:
            if not isinstance(version, str) or not version.strip():
                raise InputRequiredError(
                    "version must be a nonempty string when given")
            path += "?" + urlencode(
                [("version", version.strip())])
        return self._micro_request("GET", path, require_key=False)

    def publish_rubric(self, body=None, **fields):
        """Publish your checklist. Requires an API key.

        A rubric is a checklist: the rules work gets judged
        against. Publish it now. House checklists are judgeable today
        at the normal prices. Judging against author checklists
        is not live yet: it opens after the judge update, planned
        with the Dec 21 model window, founder approval pending.
        Marketplace rubrics are free in this release, and when
        author judging opens the buyer will pay the normal $2
        verdict price, the author earns $0 for now and gets
        precedent history under the checklist.
        Publishing is not endorsement, and the listing is
        labeled author-issued, apart from house rubrics.

        Body fields: slug, version, title, purpose, checks (a
        list of {id, description, evidence, rule}), outcomeRule,
        and optional category and license. Pass one dict or
        keyword fields. A published version is locked: a change
        is a new version with a new content hash, and the old
        version stays on the record. The result carries id
        ("author/slug@version"), author, slug, version,
        contentHash, priceTier "free", and house false.
        """
        request = dict(body) if isinstance(body, dict) else body
        if fields:
            if request is None:
                request = {}
            if isinstance(request, dict):
                overlap = sorted(set(request) & set(fields))
                if overlap:
                    raise InputRequiredError(
                        "publish_rubric fields given twice, in "
                        f"body and as keywords: {', '.join(overlap)}")
                request.update(fields)
        problems = _validate_publish_rubric(request)
        if problems:
            raise InputRequiredError("; ".join(problems))
        return self._micro_request("POST", "/rubrics", request)

    def guard_check(self, body, payment_header=None):
        """Runtime Guard decision, $0.02 after 100 free checks."""
        return self._micro_request(
            "POST", "/guard/check", body,
            payment_header=payment_header)

    def spend_check(self, body, payment_header=None):
        """Spending Controls decision, $0.02 after 100 free checks."""
        return self._micro_request(
            "POST", "/spend/check", body,
            payment_header=payment_header)

    def assertion_types(self):
        """List deterministic assertion types. Discovery is free."""
        return self._micro_request(
            "GET", "/assertions/types", require_key=False)

    def assertion(self, body, payment_header=None):
        """Deterministic assertion result, $0.01. Keyless with an
        x402 payment header, or prepaid balance with an API key."""
        return self._micro_request(
            "POST", "/assertions/check", body,
            payment_header=payment_header, require_key=False)

    def fast_verdict_types(self):
        """List fast verdict types. Discovery is free."""
        return self._micro_request(
            "GET", "/fast-verdict/types", require_key=False)

    def fast_verdict(self, body, payment_header=None):
        """Scoped fast verdict, $0.25, jobs worth less than $25.
        Keyless with an x402 payment header, or prepaid balance."""
        return self._micro_request(
            "POST", "/fast-verdict/check", body,
            payment_header=payment_header, require_key=False)

    def check_pack(self, body=None, payment_header=None, **fields):
        """Run one deterministic check pack before an action
        executes. $0.02 per call, keyless with an exact x402
        payment header or prepaid balance with an API key. No free
        quota. POST /checks/pack.

        Pass the request as one dict, or as keyword fields:

            client.check_pack({"pack": "api-webhook-payload",
                               "payload": {...}})
            client.check_pack(pack="sql-data-mutation",
                              sql="SELECT ... LIMIT 100")

        Packs:

        - "api-webhook-payload": check an external mutation payload
          before sending a webhook or API mutation. Required:
          payload. Optional: schema (JSON Schema), recipients with
          allowed_domains, mandate with action, and
          payload_idempotency_key (the idempotency key the payload
          will carry; named apart from the top-level
          idempotency_key, which is the billing replay key).
          Checks: schema_match, idempotency_key,
          recipient_allowlist, injection_scan, mandate_scope.
        - "sql-data-mutation": check a SQL statement before running
          it. Required: sql. Optional: dialect (postgres, mysql,
          sqlite, or generic ANSI by default),
          authorized_mutations, schema (table to column list map),
          sample_rows, restricted_columns, require_limit,
          max_rows, reconciliation. Checks: read_only,
          schema_validity, pii_scan, row_cost_bound,
          reconciliation.

        Returns the bridge response dict: pack_id, pack, passed,
        checks (one entry per check with name, status, detail,
        evidence), request_hash, receipt_hash, checked_at,
        price_cents, billing. Each check status is "pass", "fail",
        "skipped" (its inputs were absent, never a silent pass), or
        "uncertain". Overall passed is true only when no check
        failed, none is uncertain, and at least one check passed.
        Uncertain is charged, the work ran. A validation error is
        free and raises InputRequiredError; needing payment raises
        MicroPaymentRequiredError with the 402 challenge on
        .response.

        The rules checked against (schema, allowlist, mandate,
        database schema map) are supplied by the caller. Tribunl
        checks the payload or statement against them and does not
        know whether they are the right rules. The injection scan
        is a pattern heuristic. There is no live database, no
        execution, and row bounds are structural. Sample rows are
        scanned in memory and never stored. A pack pass is not a
        verdict and carries no leaf or root. Advisory only: the
        caller decides whether to execute.
        """
        request = dict(body) if isinstance(body, dict) else body
        if fields:
            if request is None:
                request = {}
            if isinstance(request, dict):
                overlap = sorted(set(request) & set(fields))
                if overlap:
                    raise InputRequiredError(
                        "check_pack fields given twice, in body and "
                        f"as keywords: {', '.join(overlap)}")
                request.update(fields)
        problems = _validate_check_pack(request)
        if problems:
            raise InputRequiredError("; ".join(problems))
        return self._micro_request(
            "POST", "/checks/pack", request,
            payment_header=payment_header, require_key=False)

    # -- one call ------------------------------------------------------

    def evaluate(self, brief, deliverable, job_type="research",
                 sources=None, job_value_usd=None, rubric=None,
                 poll_interval=None, poll_timeout=None):
        """Submit a job and poll until a verdict (or payment).

        rubric optionally names a published marketplace
        checklist, "author/slug@version". A rubric is a
        checklist: the rules work gets judged against. Judging
        against a free marketplace checklist costs the normal
        $2 verdict price, and the bridge pins the checklist
        content hash at order time.

        Returns a Verdict, or a PaymentRequired when the job needs
        payment first. Raises InputRequiredError, JudgingFailedError,
        TaskCanceledError, AuthenticationError, RateLimitError, or
        PollTimeoutError as described on poll().
        """
        task_id = self.submit(brief, deliverable,
                              job_type=job_type, sources=sources,
                              job_value_usd=job_value_usd,
                              rubric=rubric)
        return self.poll(task_id, poll_interval=poll_interval,
                         poll_timeout=poll_timeout)

    # -- pay on complete ------------------------------------------------

    def pay_on_complete(self, brief, deliverable, release,
                        job_value_usd=None, checklist="core-research",
                        sources=None, finality="appeal-window",
                        appeal_waived=False, agreement_id=None,
                        idempotency_key=None, rail=None,
                        rail_job_id=None, buyer=None, seller=None,
                        poll_interval=None, poll_timeout=None,
                        now=None):
        """Pay on Complete: judge the delivered work, run your
        release callback exactly once on a final complete verdict,
        never on reject. The rail or the parties hold the funds.
        Tribunl never holds funds, never signs payments, and takes
        no cut of the job value. The verdict fee is the usual
        price, $2 core and retail, $25 B2B.

        checklist is locked before judging: a house name
        ("core-research", "core-code", "core-data", "retail",
        "b2b", or the bare job types) or an author checklist id
        "author/slug@version". Unknown names are a validation
        error, never a silent default. job_value_usd is required,
        at least $25 for core and retail.

        release is your own rail code. It receives a
        ReleaseContext with the idempotency key to pass to your
        rail, the agreement id, and the receipt. It runs at most
        once per agreement. A synchronous callback is the norm;
        a callback returning an awaitable is awaited when no
        event loop is running in this thread.

        Finality defaults to "appeal-window": a complete verdict
        inside the 48 hour appeal window returns state
        "pending-finality" and release does not run yet. Call
        result.finalize() after the appeal deadline, or with a
        real appeal waiver, or call pay_on_complete again with
        the same idempotency key after the deadline. Finality
        "immediate" is explicit opt-in chosen at agreement time:
        it releases on complete, and a later appeal can change
        the record and reputation, not money already released.

        Fail closed: reject, judge error, timeout, unsigned
        verdict, unknown verdict value, and payment required for
        the verdict fee all return state "held" with a named
        reason in the receipt, release never runs. Validation
        errors raise InputRequiredError before judging. If the
        release callback raises, state is "release-failed", the
        wrapper does not retry, and a duplicate call does not
        re-run release: retry on your rail with the same
        idempotency key. Duplicate and concurrent calls with the
        same idempotency key on one client judge once and release
        at most once. The dedupe key defaults to agreement_id,
        else a hash of checklist, brief, deliverable, and job
        value. The API key comes from client config or
        TRIBUNL_API_KEY only and never appears in the result,
        receipt, or error text.

        now is a clock override for tests: a callable returning
        epoch seconds or a datetime.
        """
        checklist_name = checklist.strip() \
            if isinstance(checklist, str) else checklist
        house_job_type = HOUSE_CHECKLISTS.get(checklist_name) \
            if isinstance(checklist_name, str) else None
        is_author = isinstance(checklist_name, str) and bool(
            _RUBRIC_ID_RE.match(checklist_name))
        problems = []
        if not house_job_type and not is_author:
            problems.append(
                "checklist must be a house name ("
                + ", ".join(HOUSE_CHECKLISTS)
                + ") or an author checklist id like "
                f"\"author/slug@1.0.0\", got {checklist!r}")
        if not callable(release):
            problems.append(
                "release is required: pass your pay function as "
                "release")
        if finality not in ("appeal-window", "immediate"):
            problems.append(
                "finality must be \"appeal-window\" or "
                f"\"immediate\", got {finality!r}")
        job_type = house_job_type or "research"
        problems.extend(_validate_job(
            brief, deliverable, job_type, sources, job_value_usd))
        if problems:
            raise InputRequiredError("; ".join(problems))

        deliverable_hash = "0x" + keccak256(
            deliverable.encode()).hex()
        value_text = str(int(job_value_usd)) \
            if float(job_value_usd).is_integer() \
            else repr(float(job_value_usd))
        key = (idempotency_key.strip()
               if isinstance(idempotency_key, str)
               and idempotency_key.strip() else None) or \
            (agreement_id.strip()
             if isinstance(agreement_id, str)
             and agreement_id.strip() else None) or \
            "0x" + keccak256("\n".join(
                [checklist_name, brief, deliverable,
                 value_text]).encode()).hex()

        with self._pay_on_complete_lock:
            entry = self._pay_on_complete_cache.get(key)
            if entry is None:
                entry = {"done": threading.Event(), "result": None}
                self._pay_on_complete_cache[key] = entry
                owner = True
            else:
                owner = False
        if not owner:
            entry["done"].wait()
            prior = entry["result"]
            if prior.state == "pending-finality":
                return prior.finalize(
                    appeal_waived=bool(appeal_waived))
            return prior
        try:
            result = self._run_pay_on_complete(
                brief=brief, deliverable=deliverable,
                release=release, job_value_usd=job_value_usd,
                checklist=checklist_name, job_type=job_type,
                is_author=is_author, sources=sources,
                finality=finality, appeal_waived=bool(appeal_waived),
                agreement_id=agreement_id, idempotency_key=key,
                deliverable_hash=deliverable_hash, rail=rail,
                rail_job_id=rail_job_id, buyer=buyer, seller=seller,
                poll_interval=poll_interval,
                poll_timeout=poll_timeout, now=now)
            entry["result"] = result
            return result
        finally:
            entry["done"].set()

    def _run_pay_on_complete(self, brief, deliverable, release,
                             job_value_usd, checklist, job_type,
                             is_author, sources, finality,
                             appeal_waived, agreement_id,
                             idempotency_key, deliverable_hash,
                             rail, rail_job_id, buyer, seller,
                             poll_interval, poll_timeout, now):
        def now_seconds():
            if now is None:
                return time.time()
            value = now()
            if isinstance(value, datetime):
                if value.tzinfo is None:
                    value = value.replace(tzinfo=timezone.utc)
                return value.timestamp()
            return float(value)

        def scrub(text):
            if self.api_key and isinstance(text, str):
                return text.replace(self.api_key, "[redacted]")
            return text

        def scrub_deep(value):
            if isinstance(value, str):
                return scrub(value)
            if isinstance(value, list):
                return [scrub_deep(item) for item in value]
            if isinstance(value, dict):
                return {k: scrub_deep(v) for k, v in value.items()}
            return value

        agreement = agreement_id.strip() \
            if isinstance(agreement_id, str) \
            and agreement_id.strip() else idempotency_key
        receipt = {
            "specVersion": PAY_ON_COMPLETE_SPEC_VERSION,
            "agreementId": agreement,
            "idempotencyKey": idempotency_key,
            "rail": rail,
            "railJobId": rail_job_id,
            "buyer": buyer,
            "seller": seller,
            "verdictId": None,
            "taskId": None,
            "jobId": None,
            "verdict": None,
            "state": "held",
            "reason": None,
            "checklistId": checklist,
            "checklistHash": None,
            "deliverableHash": deliverable_hash,
            "evidenceRef": None,
            "leaf": None,
            "receiptUrl": None,
            "signer": None,
            "judgedAt": None,
            "appealDeadline": None,
            "finality": finality,
            "releaseState": "held",
            "jobValueUsd": job_value_usd,
            "failedChecks": [],
        }
        state_box = {"verdict": None, "payment_required": None,
                     "release_result": None, "error": None,
                     "release_attempted": False, "result": None}
        release_lock = threading.Lock()

        def build(state):
            receipt["state"] = state
            receipt["releaseState"] = state
            result = PayOnCompleteResult(
                state=state,
                verdict=state_box["verdict"],
                payment_required=state_box["payment_required"],
                receipt=receipt,
                release_result=state_box["release_result"],
                error=state_box["error"],
                finalize_impl=finalize)
            state_box["result"] = result
            return result

        def run_release():
            with release_lock:
                if state_box["release_attempted"]:
                    return build(receipt["state"])
                state_box["release_attempted"] = True
            try:
                value = release(ReleaseContext(
                    idempotency_key=idempotency_key,
                    agreement_id=agreement,
                    receipt=receipt))
                if inspect.isawaitable(value):
                    value = asyncio.run(value)
                state_box["release_result"] = value
                state_box["error"] = None
                receipt["reason"] = None
                return build("released")
            except Exception as exc:
                state_box["error"] = scrub(
                    str(exc) or exc.__class__.__name__)
                receipt["reason"] = "release-failed"
                return build("release-failed")

        def finalize(appeal_waived=False):
            current = state_box["result"]
            if current is None or \
                    current.state != "pending-finality":
                return current
            deadline = _parse_iso_seconds(receipt["appealDeadline"])
            waived = bool(appeal_waived) or appeal_waived_input
            if not waived and not (
                    deadline is not None
                    and now_seconds() >= deadline):
                return current
            return run_release()

        appeal_waived_input = appeal_waived

        try:
            outcome = self.evaluate(
                brief, deliverable, job_type=job_type,
                sources=sources, job_value_usd=job_value_usd,
                rubric=checklist if is_author else None,
                poll_interval=poll_interval,
                poll_timeout=poll_timeout)
        except Exception as exc:
            state_box["error"] = scrub(
                str(exc) or exc.__class__.__name__)
            receipt["reason"] = "timeout" \
                if isinstance(exc, PollTimeoutError) else "error"
            return build("held")
        if isinstance(outcome, PaymentRequired):
            state_box["payment_required"] = outcome
            receipt["taskId"] = outcome.task_id
            receipt["verdictId"] = outcome.task_id
            receipt["reason"] = "payment-required"
            state_box["error"] = (
                "payment required for the verdict fee before "
                "judging")
            return build("held")

        # The API key never appears in the result: scrub any
        # upstream echo of it from the verdict payload.
        outcome.summary = scrub(outcome.summary)
        outcome.data = scrub_deep(outcome.data)
        outcome.evidence_bundle = scrub_deep(
            outcome.evidence_bundle)
        outcome.leaf = scrub(outcome.leaf)
        outcome.receipt_url = scrub(outcome.receipt_url)
        state_box["verdict"] = outcome
        data = outcome.data if isinstance(outcome.data, dict) else {}
        bundle = outcome.evidence_bundle \
            if isinstance(outcome.evidence_bundle, dict) else {}

        def text_or_none(value):
            return value if isinstance(value, str) and value else None

        receipt["taskId"] = outcome.task_id
        receipt["jobId"] = outcome.job_id
        receipt["verdictId"] = outcome.task_id
        receipt["leaf"] = outcome.leaf
        receipt["receiptUrl"] = outcome.receipt_url
        receipt["evidenceRef"] = outcome.receipt_url or outcome.leaf
        receipt["checklistHash"] = (
            text_or_none(data.get("checklistHash"))
            or text_or_none(data.get("rubricHash"))
            or text_or_none(bundle.get("checklistHash")))
        receipt["signer"] = (
            text_or_none(data.get("tvfSigner"))
            or text_or_none(bundle.get("tvfSigner"))
            or text_or_none(bundle.get("evaluator")))
        receipt["judgedAt"] = text_or_none(bundle.get("judgedAt"))
        judged = _parse_iso_seconds(receipt["judgedAt"])
        receipt["appealDeadline"] = (
            text_or_none(data.get("appealDeadline"))
            or _iso_z((judged if judged is not None
                       else now_seconds())
                      + APPEAL_WINDOW_SECONDS))
        checks = bundle.get("checks")
        receipt["failedChecks"] = scrub_deep([
            check for check in checks
            if isinstance(check, dict)
            and check.get("result") != "pass"
        ]) if isinstance(checks, list) else []
        for field in ("rail", "railJobId", "buyer", "seller",
                      "agreementId", "idempotencyKey"):
            receipt[field] = scrub(receipt[field])

        if outcome.verdict not in ("complete", "reject"):
            receipt["reason"] = "unknown-verdict"
            state_box["error"] = scrub(
                f"unknown verdict value {outcome.verdict!r}: "
                "holding")
            return build("held")
        receipt["verdict"] = outcome.verdict
        if outcome.verdict == "reject":
            receipt["reason"] = "reject"
            return build("held")
        if not outcome.leaf or not receipt["signer"]:
            receipt["reason"] = "unsigned-verdict"
            state_box["error"] = (
                "complete verdict is missing its leaf or signer: "
                "holding")
            return build("held")
        deadline = _parse_iso_seconds(receipt["appealDeadline"])
        window_open = (
            finality == "appeal-window"
            and not appeal_waived
            and deadline is not None
            and now_seconds() < deadline)
        if window_open:
            receipt["reason"] = "appeal-window"
            return build("pending-finality")
        return run_release()

    # -- verification --------------------------------------------------

    def verify(self, verdict=None, leaf=None, bundle=None,
               proof=None, check_registry=True,
               mainnet_registry=None, sepolia_registry=None,
               mainnet_rpc_url=None, sepolia_rpc_url=None):
        """Verify a Verdict (module-level verify() does the same).

        Accepts a Verdict (or its dict form), or a leaf string plus
        a bundle dict. Recomputes the leaf from the evidence bundle
        and compares it with the reported leaf, and checks the
        attestation quote hash is not all zeros. Also reads the
        epoch root from the VerdictRegistry, mainnet first with
        Sepolia fallback for pre-cutover epochs, and attempts a
        feed lookup for the verdict's judged date; those parts are
        informational and never change valid, except that a
        supplied Merkle proof that fails against the registry root
        makes valid false. Registry config passed here overrides
        the client config; both override the pinned constants.
        """
        return verify(
            verdict=verdict, leaf=leaf, bundle=bundle, proof=proof,
            check_registry=check_registry,
            mainnet_registry=(mainnet_registry
                              if mainnet_registry is not None
                              else self.mainnet_registry),
            sepolia_registry=(sepolia_registry
                              if sepolia_registry is not None
                              else self.sepolia_registry),
            mainnet_rpc_url=(mainnet_rpc_url
                             if mainnet_rpc_url is not None
                             else self.mainnet_rpc_url),
            sepolia_rpc_url=(sepolia_rpc_url
                             if sepolia_rpc_url is not None
                             else self.sepolia_rpc_url))


# --- module-level convenience functions ------------------------------

def evaluate(brief, deliverable, job_type="research", sources=None,
             job_value_usd=None, rubric=None, api_key=None,
             base_url=None,
             poll_interval=DEFAULT_POLL_INTERVAL,
             poll_timeout=DEFAULT_POLL_TIMEOUT):
    """Submit a job and poll until a verdict (or payment).

    See TribunlClient.evaluate for the return value and errors.
    """
    client = TribunlClient(api_key=api_key, base_url=base_url,
                           poll_interval=poll_interval,
                           poll_timeout=poll_timeout)
    return client.evaluate(brief, deliverable, job_type=job_type,
                           sources=sources,
                           job_value_usd=job_value_usd,
                           rubric=rubric,
                           poll_interval=poll_interval,
                           poll_timeout=poll_timeout)


def pay_on_complete(brief, deliverable, release, job_value_usd=None,
                    checklist="core-research", sources=None,
                    finality="appeal-window", appeal_waived=False,
                    agreement_id=None, idempotency_key=None,
                    rail=None, rail_job_id=None, buyer=None,
                    seller=None, api_key=None, base_url=None,
                    poll_interval=DEFAULT_POLL_INTERVAL,
                    poll_timeout=DEFAULT_POLL_TIMEOUT, now=None):
    """Pay on Complete in one call. See
    TribunlClient.pay_on_complete for the contract.

    Dedupe across duplicate calls lives on the client, so code
    that may call twice with the same idempotency key should
    keep one TribunlClient and call its pay_on_complete method.
    """
    client = TribunlClient(api_key=api_key, base_url=base_url,
                           poll_interval=poll_interval,
                           poll_timeout=poll_timeout)
    return client.pay_on_complete(
        brief, deliverable, release, job_value_usd=job_value_usd,
        checklist=checklist, sources=sources, finality=finality,
        appeal_waived=appeal_waived, agreement_id=agreement_id,
        idempotency_key=idempotency_key, rail=rail,
        rail_job_id=rail_job_id, buyer=buyer, seller=seller,
        poll_interval=poll_interval, poll_timeout=poll_timeout,
        now=now)


def _micro_client(api_key, base_url):
    return TribunlClient(api_key=api_key, base_url=base_url)


def guard_check(body, api_key=None, base_url=None, payment_header=None):
    return _micro_client(api_key, base_url).guard_check(
        body, payment_header=payment_header)


def spend_check(body, api_key=None, base_url=None, payment_header=None):
    return _micro_client(api_key, base_url).spend_check(
        body, payment_header=payment_header)


def assertion(body, api_key=None, base_url=None, payment_header=None):
    return _micro_client(api_key, base_url).assertion(
        body, payment_header=payment_header)


def fast_verdict(body, api_key=None, base_url=None, payment_header=None):
    return _micro_client(api_key, base_url).fast_verdict(
        body, payment_header=payment_header)


def check_pack(body=None, api_key=None, base_url=None,
               payment_header=None, **fields):
    """Run one deterministic check pack, $0.02. Keyless with an
    exact x402 payment header, or prepaid balance with an API key.
    See TribunlClient.check_pack."""
    return _micro_client(api_key, base_url).check_pack(
        body, payment_header=payment_header, **fields)


def check_balance(api_key=None, base_url=None):
    return _micro_client(api_key, base_url).check_balance()


def reputation(agent_id, api_key=None, base_url=None, history=None):
    """Read one agent's public reputation record. Free, no API key
    required. See TribunlClient.reputation."""
    return _micro_client(api_key, base_url).reputation(
        agent_id, history=history)


def precedent(q=None, rubric=None, check=None, outcome=None,
              agent=None, date_from=None, date_to=None, limit=None,
              offset=None, api_key=None, base_url=None):
    """Search past verdicts like case law. Free, no API key
    required. TVF v0.1 is the statute, Tribunl Precedent is the
    case law. See TribunlClient.precedent."""
    return _micro_client(api_key, base_url).precedent(
        q=q, rubric=rubric, check=check, outcome=outcome,
        agent=agent, date_from=date_from, date_to=date_to,
        limit=limit, offset=offset)


def list_rubrics(q=None, author=None, category=None,
                 api_key=None, base_url=None):
    """List published checklists. Free, no API key required.
    A rubric is a checklist: the rules work gets judged against.
    See TribunlClient.list_rubrics."""
    return _micro_client(api_key, base_url).list_rubrics(
        q=q, author=author, category=category)


def get_rubric(author, slug=None, version=None,
               api_key=None, base_url=None):
    """Read one published checklist in full. Free, no API key
    required. See TribunlClient.get_rubric."""
    return _micro_client(api_key, base_url).get_rubric(
        author, slug=slug, version=version)


def publish_rubric(body=None, api_key=None, base_url=None,
                   **fields):
    """Publish your checklist. Requires an API key. Marketplace
    rubrics are free: the author earns $0 for now and gets
    precedent history. See TribunlClient.publish_rubric."""
    return _micro_client(api_key, base_url).publish_rubric(
        body, **fields)

def resume(task_id, api_key=None, base_url=None,
           poll_interval=DEFAULT_POLL_INTERVAL,
           poll_timeout=DEFAULT_POLL_TIMEOUT):
    """Resume polling a task parked at auth-required (after the
    caller has paid) or input-required. Same return value and
    errors as TribunlClient.poll: a Verdict, or a PaymentRequired
    when the task still needs payment."""
    client = TribunlClient(api_key=api_key, base_url=base_url,
                           poll_interval=poll_interval,
                           poll_timeout=poll_timeout)
    return client.resume(task_id, poll_interval=poll_interval,
                         poll_timeout=poll_timeout)


def _feed_root_listed(judged_at):
    """True when the public feed lists a root for the verdict's
    judged date, False when the feed loads but the date is absent,
    None when the feed cannot be fetched. Informational only."""
    if not judged_at:
        return None
    date = judged_at[:10]
    request = Request(FEED_URL, method="GET")
    try:
        with urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8", "replace")
    except Exception:
        return None
    return date in body


# --- VerdictRegistry reads (mainnet first, Sepolia fallback) -------
# getRoot(uint32 epochId) returns the epoch's Merkle root, or zero
# when nothing was published for that epoch. Epochs are UTC days
# as YYYYMMDD. From REGISTRY_CUTOVER_EPOCH the mainnet registry
# is authoritative and Sepolia is never substituted for it.
# Before the cutover the Sepolia registry is authoritative:
# mainnet is still read first, then Sepolia, and a Sepolia root
# wins over any mainnet root for the same pre-cutover epoch.

class _RegistryReadError(Exception):
    """One registry read failed (RPC, wrong chain, bad reply).
    Internal: verify() reports it, it does not raise it."""


def _validate_registry_address(value, name):
    if (not isinstance(value, str)
            or not re.fullmatch(r"0x[0-9a-fA-F]{40}", value.strip())
            or int(value.strip(), 16) == 0):
        raise RegistryConfigError(
            f"{name} registry address is not explicitly configured "
            f"as a nonzero 0x address, got {value!r}; refusing to "
            f"guess a VerdictRegistry address")
    return value.strip()


def _validate_rpc_url(value, name):
    if (not isinstance(value, str)
            or not re.match(r"https?://\S+$", value.strip())):
        raise RegistryConfigError(
            f"{name} RPC URL is not explicitly configured as an "
            f"http(s) URL, got {value!r}; refusing to guess")
    return value.strip()


def _registry_configs(mainnet_registry=None, sepolia_registry=None,
                      mainnet_rpc_url=None, sepolia_rpc_url=None):
    """Resolve explicit registry config. None selects the pinned
    module constant; anything else must be valid as given."""
    return (
        {"name": "mainnet", "chain_id": BASE_MAINNET_CHAIN_ID,
         "registry": _validate_registry_address(
             VERDICT_REGISTRY_MAINNET if mainnet_registry is None
             else mainnet_registry, "mainnet"),
         "rpc_url": _validate_rpc_url(
             DEFAULT_MAINNET_RPC_URL if mainnet_rpc_url is None
             else mainnet_rpc_url, "mainnet")},
        {"name": "sepolia", "chain_id": BASE_SEPOLIA_CHAIN_ID,
         "registry": _validate_registry_address(
             VERDICT_REGISTRY_SEPOLIA if sepolia_registry is None
             else sepolia_registry, "sepolia"),
         "rpc_url": _validate_rpc_url(
             DEFAULT_SEPOLIA_RPC_URL if sepolia_rpc_url is None
             else sepolia_rpc_url, "sepolia")},
    )


def _rpc_call(rpc_url, method, params):
    payload = {"jsonrpc": "2.0", "id": 1, "method": method,
               "params": params}
    request = Request(rpc_url, data=json.dumps(payload).encode(),
                      method="POST",
                      headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=10) as response:
            reply = json.loads(response.read().decode())
    except Exception as e:
        raise _RegistryReadError(f"{method} failed: {e}") from e
    if not isinstance(reply, dict) or "result" not in reply:
        raise _RegistryReadError(
            f"{method} returned no result: {reply!r}")
    return reply["result"]


def _registry_get_root(config, epoch):
    """getRoot(epoch) on one registry, as a 0x root string (zero
    hash when unpublished). The RPC chain id is checked first, so
    a root is never read from the wrong chain. Raises
    _RegistryReadError on any failure."""
    chain = _rpc_call(config["rpc_url"], "eth_chainId", [])
    try:
        chain_id = int(chain, 16)
    except (TypeError, ValueError) as e:
        raise _RegistryReadError(
            f"eth_chainId returned {chain!r}") from e
    if chain_id != config["chain_id"]:
        raise _RegistryReadError(
            f"RPC chain id {chain_id} is not the expected "
            f"{config['name']} chain {config['chain_id']}; "
            f"refusing to read a root from the wrong chain")
    selector = keccak256(b"getRoot(uint32)")[:4].hex()
    data = "0x" + selector + epoch.to_bytes(32, "big").hex()
    result = _rpc_call(
        config["rpc_url"], "eth_call",
        [{"to": config["registry"], "data": data}, "latest"])
    if (not isinstance(result, str) or len(result) < 66
            or not re.fullmatch(r"0x[0-9a-fA-F]+", result)):
        raise _RegistryReadError(
            f"getRoot({epoch}) returned {result!r}")
    return "0x" + result[-64:].lower()


def _epoch_id(judged_at):
    """Epoch id (YYYYMMDD int) for a judgedAt timestamp, or None
    when the date cannot be read. Never guesses a date."""
    if not isinstance(judged_at, str):
        return None
    match = re.match(r"(\d{4})-(\d{2})-(\d{2})", judged_at)
    if not match:
        return None
    year, month, day = (int(part) for part in match.groups())
    try:
        datetime(year, month, day, tzinfo=timezone.utc)
    except ValueError:
        return None
    return year * 10000 + month * 100 + day


def registry_root_for_epoch(epoch, mainnet_registry=None,
                            sepolia_registry=None,
                            mainnet_rpc_url=None,
                            sepolia_rpc_url=None):
    """Read one epoch's root, mainnet registry first.

    Epochs from REGISTRY_CUTOVER_EPOCH on are read from mainnet
    only: mainnet is authoritative there and a Sepolia mirror is
    never substituted. Pre-cutover epochs fall back to Sepolia,
    which is authoritative for them, so a Sepolia root wins over
    a mainnet root for the same epoch; a mainnet-only root is
    still reported, marked not authoritative.

    Returns a dict: epoch, registry_root (chosen root or None),
    registry_source ("mainnet", "sepolia", or None),
    registry_chain_id, registry_address, registry_authoritative
    (the chosen or consulted registry is the authoritative one
    for this epoch), root_published (True, False when the
    authoritative registry holds no root, None when the read
    failed), mainnet_root, sepolia_root (each root or None; zero
    roots are reported as None), and registry_errors.

    Raises RegistryConfigError when an explicitly passed registry
    address or RPC URL is empty or malformed. RPC failures are
    reported in registry_errors, never raised.
    """
    mainnet, sepolia = _registry_configs(
        mainnet_registry, sepolia_registry,
        mainnet_rpc_url, sepolia_rpc_url)
    result = {
        "epoch": epoch,
        "registry_root": None,
        "registry_source": None,
        "registry_chain_id": None,
        "registry_address": None,
        "registry_authoritative": False,
        "root_published": None,
        "mainnet_root": None,
        "sepolia_root": None,
        "registry_errors": {},
    }
    if not isinstance(epoch, int) or isinstance(epoch, bool):
        result["registry_errors"]["epoch"] = (
            f"epoch {epoch!r} is not a YYYYMMDD integer; "
            f"refusing to guess")
        return result

    def read(config):
        try:
            root = _registry_get_root(config, epoch)
        except _RegistryReadError as e:
            result["registry_errors"][config["name"]] = str(e)
            return None, False
        return (None if root == ZERO_HASH else root), True

    def choose(config, root, authoritative, published):
        result["registry_root"] = root
        result["registry_source"] = config["name"]
        result["registry_chain_id"] = config["chain_id"]
        result["registry_address"] = config["registry"]
        result["registry_authoritative"] = authoritative
        result["root_published"] = published

    mainnet_root, mainnet_ok = read(mainnet)
    result["mainnet_root"] = mainnet_root
    if epoch >= REGISTRY_CUTOVER_EPOCH:
        choose(mainnet, mainnet_root, True,
               True if mainnet_root else
               False if mainnet_ok else None)
        return result
    sepolia_root, sepolia_ok = read(sepolia)
    result["sepolia_root"] = sepolia_root
    if sepolia_root:
        choose(sepolia, sepolia_root, True, True)
    elif mainnet_root:
        choose(mainnet, mainnet_root, False, True)
    elif sepolia_ok:
        choose(sepolia, None, True, False)
    elif mainnet_ok:
        choose(mainnet, None, False, None)
    return result


def _merkle_proof_valid(leaf, proof, root):
    """Sorted-pair Merkle inclusion check, the tree the daily
    roots are built with: parent = keccak256(min || max). Proof
    siblings may carry a 0x prefix or not. Returns None when no
    proof or no root was supplied, False for a malformed or
    failing proof."""
    if proof is None or root is None:
        return None
    if not isinstance(proof, (list, tuple)):
        return False
    try:
        current = bytes.fromhex(leaf.lower().removeprefix("0x"))
        if len(current) != 32:
            return False
        for sibling in proof:
            if not isinstance(sibling, str):
                return False
            sib = bytes.fromhex(
                sibling.lower().removeprefix("0x"))
            if len(sib) != 32:
                return False
            low, high = sorted((current, sib))
            current = keccak256(low + high)
    except (AttributeError, ValueError):
        return False
    return "0x" + current.hex() == root.lower()


def verify(verdict=None, leaf=None, bundle=None, proof=None,
           check_registry=True, mainnet_registry=None,
           sepolia_registry=None, mainnet_rpc_url=None,
           sepolia_rpc_url=None):
    """Verify a verdict and return a result dict::

        {
            "valid": bool,              # leaf matches, quote present,
                                        # and proof (if given) holds
            "leaf_matches": bool,       # recomputed leaf equals reported
            "attestation_present": bool,# quote hash is present, not zeros
            "leaf": str,                # reported leaf
            "job_id": int,
            "judged_at": str,
            "epoch": int or None,       # judged day as YYYYMMDD
            "feed_root_listed": bool or None,
            "registry_root": str or None,
            "registry_source": "mainnet" or "sepolia" or None,
            "registry_chain_id": int or None,
            "registry_address": str or None,
            "registry_authoritative": bool,
            "root_published": bool or None,
            "mainnet_root": str or None,
            "sepolia_root": str or None,
            "registry_errors": dict,
            "merkle_proof_valid": bool or None,
        }

    Accepts a Verdict (or its dict form) as `verdict`, or a leaf
    string as `verdict` (or `leaf`) plus an evidence bundle dict as
    `bundle`. The epoch root is read from the VerdictRegistry,
    mainnet first (chain 8453), with Sepolia fallback (chain
    84532) for epochs before the Dec 14, 2026 cutover; from the
    cutover mainnet is authoritative and Sepolia is never
    substituted. Registry addresses default to the pinned
    VERDICT_REGISTRY_MAINNET / VERDICT_REGISTRY_SEPOLIA constants
    and can be set explicitly; an empty or malformed explicit
    address raises RegistryConfigError rather than being guessed.
    Pass check_registry=False to skip the registry reads.

    `feed_root_listed` and the registry fields are informational:
    a root is published after judging, so an unpublished or
    unreadable root never changes `valid`. The one exception is
    `proof` (or a bundle "merkleProof" / "proof" list): when a
    proof is supplied and a registry root was read, a proof that
    does not fold to that root makes `valid` false.
    """
    if isinstance(verdict, str):
        leaf = verdict
        verdict = None
    if verdict is not None:
        if isinstance(verdict, Verdict):
            data = verdict.data or {}
            reported_leaf = verdict.leaf or data.get("leaf")
            bundle = verdict.evidence_bundle or data.get(
                "evidenceBundle") or bundle
        elif isinstance(verdict, dict):
            data = verdict.get("data") or {}
            reported_leaf = verdict.get("leaf") or data.get("leaf")
            bundle = verdict.get("evidence_bundle") or data.get(
                "evidenceBundle") or bundle
        else:
            raise TribunlError(
                "verify expects a Verdict, a dict, or a leaf string "
                "plus a bundle")
    else:
        reported_leaf = leaf
    if not isinstance(bundle, dict):
        raise TribunlError(
            "verify needs an evidence bundle: pass a Verdict or a "
            "leaf string plus a bundle dict")
    if reported_leaf is None:
        reported_leaf = bundle.get("leaf")
    if proof is None:
        proof = bundle.get("merkleProof", bundle.get("proof"))
    leaf_matches = False
    try:
        recomputed = "0x" + leaf_for_bundle(bundle).hex()
        leaf_matches = (isinstance(reported_leaf, str)
                        and recomputed.lower() == reported_leaf.lower())
    except Exception:
        leaf_matches = False
    quote = bundle.get("attestationQuoteHash")
    attestation_present = (isinstance(quote, str) and len(quote) == 66
                           and quote.startswith("0x")
                           and quote.lower() != ZERO_HASH)
    judged_at = bundle.get("judgedAt")
    job_id = bundle.get("jobId")
    if isinstance(job_id, float) and job_id.is_integer():
        job_id = int(job_id)
    epoch = _epoch_id(judged_at)
    if check_registry:
        registry = registry_root_for_epoch(
            epoch, mainnet_registry=mainnet_registry,
            sepolia_registry=sepolia_registry,
            mainnet_rpc_url=mainnet_rpc_url,
            sepolia_rpc_url=sepolia_rpc_url)
    else:
        registry = {
            "epoch": epoch, "registry_root": None,
            "registry_source": None, "registry_chain_id": None,
            "registry_address": None,
            "registry_authoritative": False,
            "root_published": None, "mainnet_root": None,
            "sepolia_root": None, "registry_errors": {},
        }
    proof_valid = _merkle_proof_valid(
        reported_leaf, proof, registry["registry_root"])
    return {
        "valid": bool(leaf_matches and attestation_present
                      and proof_valid is not False),
        "leaf_matches": leaf_matches,
        "attestation_present": attestation_present,
        "leaf": reported_leaf,
        "job_id": job_id,
        "judged_at": judged_at,
        "epoch": epoch,
        "feed_root_listed": _feed_root_listed(judged_at),
        "registry_root": registry["registry_root"],
        "registry_source": registry["registry_source"],
        "registry_chain_id": registry["registry_chain_id"],
        "registry_address": registry["registry_address"],
        "registry_authoritative": registry["registry_authoritative"],
        "root_published": registry["root_published"],
        "mainnet_root": registry["mainnet_root"],
        "sepolia_root": registry["sepolia_root"],
        "registry_errors": registry["registry_errors"],
        "merkle_proof_valid": proof_valid,
    }


# --- Tribunl Verdict Format (TVF) v0.1 reference verifier ----------
# MIT licensed. Anyone can issue a TVF verdict, anyone can verify
# one, and trust in an issuer is a separate decision from format
# verification. Leaf encoding v1 is pinned forever: new fields go
# in the verdict payload and its evidenceHash, the leaf formula
# does not change, and historical Tribunl bundles (pre-standard,
# no tvfVersion) stay verifiable as grandfathered leaf v1 rows.
#
# Verification steps, each reported pass, fail, or skipped, never
# one opaque boolean only:
#   1 structure          tvfVersion, required fields, field types
#   2 evidence_hash      canonical JSON recompute, keccak256
#   3 outcome_rule       complete means every check pass, reject
#                        means at least one check fail
#   4 rubric_content     contentHash against a supplied rubric
#                        document (never fetched by default)
#   5 signature          secp256k1 EIP-712 or EIP-191, or
#                        Ed25519, when present
#   6 leaf               leaf v1 recompute against the anchor leaf
#   7 merkle_proof       proof folds to the anchor root
#   8 root               expected root, or registry read when asked
#   9 trust              optional trust list plus key
#                        declaration, rotation, and revocation
#                        records, separate from format
#
# Attestation says where judging ran, not that the outcome is
# correct. Complete means the checks passed under the named
# rubric. Conformant does not mean endorsed. There is no score
# in TVF, and no aggregate rate without its denominator.

TVF_VERSION = "0.1"
TVF_LEAF_VERSION = 1
TVF_OUTCOMES = ("complete", "reject")
TVF_CHECK_RESULTS = ("pass", "fail", "not_run")
TVF_ATTESTATION_TYPES = ("tee-tdx", "tee-sgx", "none", "other")
TVF_CONFORMANCE_LEVELS = (
    "TVF Verifier",
    "TVF Issuer L1",
    "TVF Issuer L2",
    "TVF Issuer L3 Attested",
    "TVF Registry",
)
TVF_MAX_PAYLOAD_BYTES = 1_048_576
TVF_SIGNATURE_ALGS = ("secp256k1-eip712", "secp256k1-eip191",
                      "ed25519")
TVF_KEY_RECORD_TYPES = ("tvf-key-declaration",
                        "tvf-key-rotation",
                        "tvf-key-revocation")
_TVF_CUSTODY_TYPES = ("cvm-derived", "bridge-secret", "offline",
                      "cloud-kms", "other")
_TVF_KNOWN_LEGACY_RUBRICS = (
    "0.1", "0.2", "retail-0.1", "b2b-0.1", "exec-0.1")
_HASH_RE = re.compile(r"0x[0-9a-fA-F]{64}")
_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{40}")
_DECIMAL_RE = re.compile(r"(0|[1-9][0-9]*)(\.[0-9]+)?")


def canonical_json(obj, legacy=False) -> bytes:
    """TVF canonical JSON: keys sorted ascending, separators
    (',', ':'), UTF-8 with non-ASCII emitted as UTF-8 bytes, no
    trailing newline, arrays keep order. With legacy=True, the
    historical bridge form (JSON unicode escapes), so legacy
    bundle evidenceHash values recompute exactly as issued."""
    return json.dumps(obj, sort_keys=True,
                      separators=(",", ":"),
                      ensure_ascii=legacy).encode()


def _tvf_payload(verdict: dict) -> dict:
    """The hashed payload. TVF v0.1 excludes evidenceHash, the
    signature (which signs the hash), and the anchor (added when
    the verdict enters an epoch root, after judging). Legacy
    bundles exclude evidenceHash, the historical formula, plus
    anchor fields a wrapper may have merged in (leaf, root,
    proof, rootStatus), which historical bundles never carried."""
    if "tvfVersion" in verdict:
        excluded = ("evidenceHash", "signature", "anchor")
    else:
        excluded = ("evidenceHash", "signature", "anchor", "leaf",
                    "root", "proof", "merkleProof", "rootStatus")
    return {k: v for k, v in verdict.items() if k not in excluded}


def evidence_hash(verdict: dict) -> str:
    """Recompute evidenceHash under the declared hash profile.
    Native tvf-0.1: keccak256 of the canonical payload (see
    _tvf_payload). Legacy legacy-bundle-v1: keccak256 of the
    canonical legacyBundle without its evidenceHash, the exact
    historical formula. A bare legacy bundle hashes the same
    way."""
    bundle = verdict.get("legacyBundle")
    if verdict.get("hashProfile") == "legacy-bundle-v1" \
            and isinstance(bundle, dict):
        payload = {k: v for k, v in bundle.items()
                   if k != "evidenceHash"}
        return "0x" + keccak256(
            canonical_json(payload, legacy=True)).hex()
    legacy = "tvfVersion" not in verdict
    return "0x" + keccak256(canonical_json(
        _tvf_payload(verdict), legacy=legacy)).hex()


def merkle_root(leaves) -> str:
    """Epoch root over leaf v1 hashes. Tree rules, pinned by the
    live feed vectors: leaves sorted ascending as byte strings,
    duplicate leaves kept as separate positions, parent =
    keccak256(min || max) sorted pair, an odd node is promoted
    unchanged to the next level. One leaf is its own root."""
    level = sorted(bytes.fromhex(str(x).lower().removeprefix("0x"))
                   for x in leaves)
    if not level:
        raise TribunlError("merkle_root needs at least one leaf")
    if any(len(x) != 32 for x in level):
        raise TribunlError("every leaf must be 32 bytes")
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                low, high = sorted((level[i], level[i + 1]))
                nxt.append(keccak256(low + high))
            else:
                nxt.append(level[i])
        level = nxt
    return "0x" + level[0].hex()


def merkle_proof(leaves, leaf) -> list:
    """Inclusion proof for one leaf in the epoch tree: sibling
    hashes as 0x strings, bottom level first. Levels where the
    node is the odd promoted node contribute no sibling."""
    target = bytes.fromhex(str(leaf).lower().removeprefix("0x"))
    level = sorted(bytes.fromhex(str(x).lower().removeprefix("0x"))
                   for x in leaves)
    if target not in level:
        raise TribunlError("leaf is not in the leaf set")
    proof = []
    index = level.index(target)
    while len(level) > 1:
        sibling = index + 1 if index % 2 == 0 else index - 1
        if sibling < len(level):
            proof.append("0x" + level[sibling].hex())
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                low, high = sorted((level[i], level[i + 1]))
                nxt.append(keccak256(low + high))
            else:
                nxt.append(level[i])
        level = nxt
        index //= 2
    return proof


def verify_merkle_proof(leaf, proof, root) -> bool:
    """Fold a proof to a root. A plain sibling hash uses the
    sorted-pair rule (the Tribunl epoch tree). A sibling given
    as {"hash": ..., "side": "left"|"right"} uses ordered
    pairing, left || right, for issuers whose tree is positional.
    Malformed input is False, never an exception."""
    if not isinstance(proof, (list, tuple)):
        return False
    try:
        current = bytes.fromhex(str(leaf).lower().removeprefix("0x"))
        if len(current) != 32:
            return False
        for entry in proof:
            if isinstance(entry, dict):
                sibling = bytes.fromhex(
                    str(entry.get("hash", "")).lower()
                    .removeprefix("0x"))
                side = entry.get("side")
                if len(sibling) != 32 or side not in ("left", "right"):
                    return False
                pair = ((sibling, current) if side == "left"
                        else (current, sibling))
                current = keccak256(pair[0] + pair[1])
            else:
                sibling = bytes.fromhex(
                    str(entry).lower().removeprefix("0x"))
                if len(sibling) != 32:
                    return False
                low, high = sorted((current, sibling))
                current = keccak256(low + high)
    except (ValueError, AttributeError):
        return False
    return isinstance(root, str) and "0x" + current.hex() == root.lower()


def tvf_signature_message(verdict: dict) -> bytes:
    """The exact bytes an issuer signs: "TVF/0.1" || issuer.id ||
    evidenceHash bytes, domain separated by format version and
    issuer id so a signature cannot replay across formats or
    issuers. Key handling stays with the issuer; sign_verdict()
    signs with a caller-supplied key and stores nothing."""
    issuer = verdict.get("issuer") or {}
    issuer_id = issuer.get("id", "") if isinstance(issuer, dict) else ""
    try:
        hash_bytes = bytes.fromhex(
            str(verdict.get("evidenceHash", "")).lower()
            .removeprefix("0x"))
    except ValueError:
        hash_bytes = b""
    return b"TVF/0.1" + issuer_id.encode() + hash_bytes


# secp256k1 public key recovery (EIP-191), pure Python.
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
           0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _secp_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and (y1 + y2) % _SECP_P == 0:
        return None
    if a == b:
        slope = (3 * x1 * x1) * pow(2 * y1, -1, _SECP_P) % _SECP_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _SECP_P) % _SECP_P
    x3 = (slope * slope - x1 - x2) % _SECP_P
    return x3, (slope * (x1 - x3) - y1) % _SECP_P


def _secp_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _secp_add(result, addend)
        addend = _secp_add(addend, addend)
        k >>= 1
    return result


def _secp256k1_recover_address(message: bytes, signature_hex: str,
                               digest=None):
    """EIP-191 personal-sign recovery, or recovery over a raw
    32-byte digest when digest is given (EIP-712). Returns the
    signer address lowercase, or None for a malformed
    signature."""
    try:
        raw = bytes.fromhex(signature_hex.lower().removeprefix("0x"))
    except (ValueError, AttributeError):
        return None
    if len(raw) != 65:
        return None
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:64], "big")
    v = raw[64]
    recid = v - 27 if v in (27, 28) else v
    if recid not in (0, 1, 2, 3) or not (1 <= r < _SECP_N) \
            or not (1 <= s < _SECP_N):
        return None
    x = r + (recid // 2) * _SECP_N
    if x >= _SECP_P:
        return None
    alpha = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    beta = pow(alpha, (_SECP_P + 1) // 4, _SECP_P)
    if beta * beta % _SECP_P != alpha:
        return None
    y = beta if beta % 2 == recid % 2 else _SECP_P - beta
    if digest is None:
        digest = keccak256(b"\x19Ethereum Signed Message:\n"
                           + str(len(message)).encode() + message)
    z = int.from_bytes(digest, "big")
    r_inv = pow(r, -1, _SECP_N)
    point = _secp_mul(r_inv, _secp_add(
        _secp_mul(s, (x, y)), _secp_mul((-z) % _SECP_N, _SECP_G)))
    if point is None:
        return None
    pub = point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()


def _tvf_eip712_digest(verdict: dict) -> bytes:
    """EIP-712 digest for alg secp256k1-eip712. Domain: name
    "Tribunl Verdict Format", version "0.1", chainId from
    signature.chainId, else anchor.chainId, else 8453. Struct:
    VerdictEvidence(string issuerId, bytes32 evidenceHash)."""
    issuer = verdict.get("issuer") or {}
    issuer_id = issuer.get("id", "") if isinstance(issuer, dict) else ""
    signature = verdict.get("signature") or {}
    anchor = verdict.get("anchor") or {}
    chain_id = signature.get("chainId") or anchor.get("chainId") \
        or BASE_MAINNET_CHAIN_ID
    domain_type = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId)")
    domain = keccak256(
        domain_type
        + keccak256(b"Tribunl Verdict Format")
        + keccak256(b"0.1")
        + int(chain_id).to_bytes(32, "big"))
    struct_type = keccak256(
        b"VerdictEvidence(string issuerId,bytes32 evidenceHash)")
    try:
        hash_bytes = bytes.fromhex(
            str(verdict.get("evidenceHash", "")).lower()
            .removeprefix("0x"))
    except ValueError:
        hash_bytes = bytes(32)
    struct = keccak256(struct_type
                       + keccak256(issuer_id.encode())
                       + hash_bytes)
    return keccak256(b"\x19\x01" + domain + struct)


# Ed25519 verification (RFC 8032), pure Python.
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, -1, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = x * _ED_I % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY = 4 * pow(5, -1, _ED_Q) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)


def _ed_add(a, b):
    x1, y1 = a
    x2, y2 = b
    denom = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + denom, -1, _ED_Q) % _ED_Q
    y3 = (y1 * y2 + x1 * x2) * pow(1 - denom, -1, _ED_Q) % _ED_Q
    return x3, y3


def _ed_mul(k, point):
    result = (0, 1)
    addend = point
    while k:
        if k & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return result


def _ed_decode(raw: bytes):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    if y >= _ED_Q:
        return None
    x = _ed_xrecover(y)
    if x % 2 != sign:
        x = _ED_Q - x
    return x, y


def _ed25519_verify(public_key_hex: str, message: bytes,
                    signature_hex: str) -> bool:
    import hashlib
    try:
        pub = bytes.fromhex(public_key_hex.lower().removeprefix("0x"))
        sig = bytes.fromhex(signature_hex.lower().removeprefix("0x"))
    except (ValueError, AttributeError):
        return False
    if len(pub) != 32 or len(sig) != 64:
        return False
    point_a = _ed_decode(pub)
    point_r = _ed_decode(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if point_a is None or point_r is None or s >= _ED_L:
        return False
    h = int.from_bytes(
        hashlib.sha512(sig[:32] + pub + message).digest(), "little")
    return _ed_mul(s, _ED_B) == _ed_add(point_r, _ed_mul(h, point_a))


def _is_hash(value) -> bool:
    return isinstance(value, str) and bool(_HASH_RE.fullmatch(value))


def _is_address(value) -> bool:
    return (isinstance(value, str) and bool(_ADDR_RE.fullmatch(value))
            and int(value, 16) != 0)


def _parse_judged_at(value):
    """RFC 3339 UTC timestamp to (unix seconds, fractional flag),
    or None. Tribunl judgedAt is whole seconds ending in Z."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return int(parsed.timestamp()), bool(parsed.microsecond)


# --- Issuer signing (caller-supplied key) and key records ---------
# sign_verdict() is for other issuers signing in their own
# infrastructure. The key is an argument, never read from the
# environment, never stored, never logged, and never echoed in an
# error. No Tribunl key ships in this package. Signing is
# deterministic (RFC 6979 for secp256k1, RFC 8032 for Ed25519) and
# low-s, so the same verdict and key always produce the same
# signature object.
#
# Key records are the public declaration, rotation, and revocation
# artefacts from spec sections 6, 10, and 12:
#   tvf-key-declaration  issuerId, signer, alg, effectiveFrom,
#                        custody, status active
#   tvf-key-rotation     issuerId, previousSigner, signer (new),
#                        alg, effectiveAt, previousKeyStatus
#                        retired or revoked, reason
#   tvf-key-revocation   issuerId, signer (the revoked key), alg,
#                        effectiveAt, reason, replacementSigner
# A record carries a signatures list of {role, alg, signer,
# signature} entries over key_record_message(): the canonical
# record without its signatures, domain separated. Roles in use:
# issuer-signer (the declared or new key), previous-signer (the
# outgoing key on a rotation), founder-countersigner (an offline
# declaration-only key countersigning the declaration). Record
# signatures use secp256k1-eip191 or ed25519; EIP-712 typed data
# is pinned for verdict evidence only, not for key records.

def _coerce_private_key(private_key, alg):
    """Caller key to an int (secp256k1) or 32 seed bytes
    (Ed25519). Accepts an int, 32 bytes, or a 64-hex string with
    or without 0x. The key value never appears in errors."""
    if isinstance(private_key, bool):
        raise TribunlError("private_key must be an int, 32 bytes, "
                           "or a 64-character hex string")
    raw = None
    if isinstance(private_key, int):
        if alg == "ed25519":
            raise TribunlError(
                "Ed25519 private_key must be the 32-byte seed, "
                "as bytes or a 64-character hex string")
        value = private_key
    elif isinstance(private_key, (bytes, bytearray)):
        raw = bytes(private_key)
        if len(raw) != 32:
            raise TribunlError("private_key bytes must be 32 bytes")
        value = int.from_bytes(raw, "big")
    elif isinstance(private_key, str):
        text = private_key.strip().lower().removeprefix("0x")
        if len(text) != 64:
            raise TribunlError(
                "private_key hex string must be 64 hex characters")
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raise TribunlError(
                "private_key hex string is not valid hex") from None
        value = int.from_bytes(raw, "big")
    else:
        raise TribunlError("private_key must be an int, 32 bytes, "
                           "or a 64-character hex string")
    if alg == "ed25519":
        if raw is None:
            raw = value.to_bytes(32, "big")
        return raw
    if not 1 <= value < _SECP_N:
        raise TribunlError(
            "secp256k1 private_key is outside the valid range")
    return value


def _secp256k1_address(private_value: int) -> str:
    point = _secp_mul(private_value, _SECP_G)
    pub = (point[0].to_bytes(32, "big")
           + point[1].to_bytes(32, "big"))
    return "0x" + keccak256(pub)[-20:].hex()


def _rfc6979_k(private_value: int, digest: bytes, extra=b"") -> int:
    """Deterministic nonce per RFC 6979 with HMAC-SHA256."""
    bx = private_value.to_bytes(32, "big")
    bh = (int.from_bytes(digest, "big") % _SECP_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    for suffix in (b"\x00", b"\x01"):
        k = hmac.new(k, v + suffix + bx + bh + extra,
                     hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < _SECP_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _secp256k1_sign_digest(private_value: int, digest: bytes) -> str:
    """65-byte r || s || v signature hex over a 32-byte digest,
    low-s, v 27 or 28."""
    z = int.from_bytes(digest, "big")
    attempt = 0
    while True:
        extra = attempt.to_bytes(1, "big") if attempt else b""
        nonce = _rfc6979_k(private_value, digest, extra)
        point = _secp_mul(nonce, _SECP_G)
        r = point[0] % _SECP_N
        if r:
            s = pow(nonce, -1, _SECP_N) * (
                z + r * private_value) % _SECP_N
            if s:
                break
        attempt += 1
    recid = point[1] % 2
    if s > _SECP_N // 2:
        s = _SECP_N - s
        recid ^= 1
    return "0x" + (r.to_bytes(32, "big")
                   + s.to_bytes(32, "big")
                   + bytes([27 + recid])).hex()


def _ed25519_sign(seed: bytes, message: bytes):
    """RFC 8032 signing. Returns (public key hex, signature hex)."""
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254

    def encode(point):
        raw = bytearray(point[1].to_bytes(32, "little"))
        raw[31] |= (point[0] & 1) << 7
        return bytes(raw)

    pub = encode(_ed_mul(a, _ED_B))
    r = int.from_bytes(
        hashlib.sha512(digest[32:] + message).digest(),
        "little") % _ED_L
    point_r = encode(_ed_mul(r, _ED_B))
    k = int.from_bytes(
        hashlib.sha512(point_r + pub + message).digest(),
        "little") % _ED_L
    s = (r + k * a) % _ED_L
    return ("0x" + pub.hex(),
            "0x" + (point_r + s.to_bytes(32, "little")).hex())


def sign_verdict(verdict, private_key, alg="secp256k1-eip712",
                 chain_id=None) -> dict:
    """Sign a native TVF v0.1 verdict with a caller-supplied key.

    Returns a new verdict dict carrying the signature object
    {alg, signer, signature, chainId for EIP-712}; the input is
    not modified and the key is never stored or logged. The
    evidenceHash is recomputed from the payload first: a verdict
    whose stated evidenceHash does not recompute is refused, and
    a verdict without one gets the recomputed value. Legacy
    bundles and the legacy-bundle-v1 transcription profile are
    refused: signing them would attest a wrapper the hash does
    not cover. Issue a native tvf-0.1 payload instead.

    alg is secp256k1-eip712 (recommended, the spec section 6
    typed data; chain_id defaults to 8453 and is always written
    into the signature object so verification needs no guessing),
    secp256k1-eip191, or ed25519 (private_key is the 32-byte
    seed). private_key accepts an int, 32 bytes, or a 64-hex
    string. For secp256k1, a verdict whose issuer.address names
    a different address than the key is refused, because the
    result would fail verifier step 5.
    """
    if not isinstance(verdict, dict):
        raise TribunlError("sign_verdict needs a verdict object")
    if alg not in TVF_SIGNATURE_ALGS:
        raise TribunlError(
            "alg must be one of %s" % ", ".join(TVF_SIGNATURE_ALGS))
    if "tvfVersion" not in verdict:
        raise TribunlError(
            "sign_verdict signs native TVF verdicts only; a "
            "legacy bundle has no tvfVersion and its hash does "
            "not cover issuer or subject")
    if verdict.get("hashProfile") == "legacy-bundle-v1":
        raise TribunlError(
            "sign_verdict refuses the legacy-bundle-v1 "
            "transcription profile; sign a native tvf-0.1 "
            "payload, where issuer and subject are inside the "
            "hashed payload")
    issuer = verdict.get("issuer")
    if not isinstance(issuer, dict) \
            or not isinstance(issuer.get("id"), str) \
            or not issuer["id"]:
        raise TribunlError("verdict issuer.id must be a non-empty "
                           "string before signing")
    signed = copy.deepcopy(verdict)
    signed.pop("signature", None)
    recomputed = evidence_hash(signed)
    stated = signed.get("evidenceHash")
    if stated is not None and (
            not isinstance(stated, str)
            or stated.lower() != recomputed.lower()):
        raise TribunlError(
            "evidenceHash %s does not recompute from the payload "
            "(got %s); refusing to sign" % (stated, recomputed))
    signed["evidenceHash"] = recomputed
    key = _coerce_private_key(private_key, alg)
    if alg == "ed25519":
        signer, signature = _ed25519_sign(
            key, tvf_signature_message(signed))
        signed["signature"] = {"alg": alg, "signer": signer,
                               "signature": signature}
        return signed
    signer = _secp256k1_address(key)
    declared = issuer.get("address")
    if declared is not None and (
            not isinstance(declared, str)
            or declared.lower() != signer.lower()):
        raise TribunlError(
            "issuer.address %s does not match the signing key "
            "address %s; refusing to sign a verdict that would "
            "fail signature verification" % (declared, signer))
    if alg == "secp256k1-eip712":
        resolved_chain = BASE_MAINNET_CHAIN_ID \
            if chain_id is None else chain_id
        if isinstance(resolved_chain, bool) \
                or not isinstance(resolved_chain, int) \
                or resolved_chain <= 0:
            raise TribunlError("chain_id must be a positive integer")
        probe = dict(signed)
        probe["signature"] = {"alg": alg, "signer": signer,
                              "chainId": resolved_chain}
        digest = _tvf_eip712_digest(probe)
        signed["signature"] = {
            "alg": alg, "signer": signer,
            "signature": _secp256k1_sign_digest(key, digest),
            "chainId": resolved_chain}
    else:
        message = tvf_signature_message(signed)
        digest = keccak256(b"\x19Ethereum Signed Message:\n"
                           + str(len(message)).encode() + message)
        signed["signature"] = {
            "alg": alg, "signer": signer,
            "signature": _secp256k1_sign_digest(key, digest)}
    return signed


def _parse_timestamp(value):
    """RFC 3339 timestamp or YYYY-MM-DD date to unix seconds,
    or None. Dates read as midnight UTC."""
    parsed = _parse_judged_at(value)
    if parsed is not None:
        return parsed[0]
    if isinstance(value, str):
        try:
            day = datetime.strptime(value.strip(), "%Y-%m-%d")
        except ValueError:
            return None
        return int(day.replace(tzinfo=timezone.utc).timestamp())
    return None


def _normalize_signer(value, alg):
    """Lowercase signer for an alg, or None when malformed."""
    if not isinstance(value, str):
        return None
    if alg == "ed25519":
        text = value.strip().lower()
        if _HASH_RE.fullmatch(text):
            return text
        return None
    if _is_address(value):
        return value.lower()
    return None


def parse_key_record(record) -> dict:
    """Parse and validate a TVF key declaration, rotation, or
    revocation record (dict or JSON string). Returns a normalized
    copy: signers lowercased, the effective time also carried as
    effective_unix seconds. Raises TribunlError naming every
    problem when the record is malformed. Unknown extra fields
    are preserved, so records can grow without breaking parsers.
    Parsing checks shape only; verify_key_record() checks the
    record signatures."""
    if isinstance(record, (str, bytes)):
        try:
            record = json.loads(record)
        except (ValueError, TypeError) as exc:
            raise TribunlError(
                "key record is not valid JSON: %s" % exc) from None
    if not isinstance(record, dict):
        raise TribunlError("key record must be a JSON object")
    problems = []
    record_type = record.get("recordType")
    if record_type not in TVF_KEY_RECORD_TYPES:
        problems.append(
            "recordType must be one of %s"
            % ", ".join(TVF_KEY_RECORD_TYPES))
    if record.get("tvfVersion", TVF_VERSION) != TVF_VERSION:
        problems.append(
            "tvfVersion %r is not supported (supports %s)"
            % (record.get("tvfVersion"), TVF_VERSION))
    issuer_id = record.get("issuerId")
    if not isinstance(issuer_id, str) or not issuer_id:
        problems.append("issuerId must be a non-empty string")
    alg = record.get("alg", "secp256k1-eip712")
    if alg not in TVF_SIGNATURE_ALGS:
        problems.append("alg must be one of %s"
                        % ", ".join(TVF_SIGNATURE_ALGS))
        alg = "secp256k1-eip712"
    chain_id = record.get("chainId")
    if chain_id is not None and (
            isinstance(chain_id, bool)
            or not isinstance(chain_id, int) or chain_id <= 0):
        problems.append("chainId must be a positive integer")
    normalized = copy.deepcopy(record)
    normalized["alg"] = alg
    signer = _normalize_signer(record.get("signer"), alg)
    if signer is None:
        problems.append(
            "signer must be %s"
            % ("a 0x 32-byte Ed25519 public key"
               if alg == "ed25519" else "a nonzero EVM address"))
    else:
        normalized["signer"] = signer
    effective_field = "effectiveFrom" \
        if record_type == "tvf-key-declaration" else "effectiveAt"
    effective = record.get(effective_field)
    if effective is None:
        effective = record.get(
            "effectiveAt" if effective_field == "effectiveFrom"
            else "effectiveFrom")
    effective_unix = _parse_timestamp(effective)
    if effective_unix is None:
        problems.append(
            "%s must be an RFC 3339 UTC timestamp" % effective_field)
    else:
        normalized[effective_field] = effective
        normalized["effective_unix"] = effective_unix
    if record_type == "tvf-key-declaration":
        status = record.get("status", "active")
        if status not in ("active", "retired", "revoked"):
            problems.append(
                "status must be active, retired, or revoked")
        normalized["status"] = status
    if record_type == "tvf-key-rotation":
        previous = _normalize_signer(
            record.get("previousSigner"), alg)
        if previous is None:
            problems.append(
                "previousSigner must be %s"
                % ("a 0x 32-byte Ed25519 public key"
                   if alg == "ed25519" else "a nonzero EVM address"))
        else:
            normalized["previousSigner"] = previous
            if signer is not None and previous == signer:
                problems.append(
                    "rotation previousSigner and signer must differ")
        previous_status = record.get("previousKeyStatus", "retired")
        if previous_status not in ("retired", "revoked"):
            problems.append(
                "previousKeyStatus must be retired or revoked")
        normalized["previousKeyStatus"] = previous_status
        if previous_status == "revoked" and not (
                isinstance(record.get("reason"), str)
                and record["reason"]):
            problems.append(
                "a rotation revoking the previous key needs a "
                "reason")
    if record_type == "tvf-key-revocation":
        if not (isinstance(record.get("reason"), str)
                and record["reason"]):
            problems.append("revocation needs a reason")
        replacement = record.get("replacementSigner")
        if replacement is not None:
            replacement = _normalize_signer(replacement, alg)
            if replacement is None:
                problems.append(
                    "replacementSigner is malformed for alg %s" % alg)
            else:
                normalized["replacementSigner"] = replacement
    custody = record.get("custody")
    if custody is not None:
        if not isinstance(custody, dict):
            problems.append("custody must be an object")
        elif custody.get("type") is not None \
                and custody["type"] not in _TVF_CUSTODY_TYPES:
            problems.append(
                "custody.type must be one of %s"
                % ", ".join(_TVF_CUSTODY_TYPES))
    signatures = record.get("signatures", [])
    if not isinstance(signatures, list):
        problems.append("signatures must be a list")
        signatures = []
    for i, entry in enumerate(signatures):
        if not isinstance(entry, dict):
            problems.append("signatures[%d] must be an object" % i)
            continue
        if not isinstance(entry.get("role"), str) \
                or not entry["role"]:
            problems.append(
                "signatures[%d].role must be a non-empty string" % i)
        entry_alg = entry.get("alg")
        if entry_alg not in ("secp256k1-eip191", "ed25519"):
            problems.append(
                "signatures[%d].alg must be secp256k1-eip191 or "
                "ed25519; EIP-712 typed data is pinned for verdict "
                "evidence only" % i)
        elif _normalize_signer(entry.get("signer"),
                               entry_alg) is None:
            problems.append(
                "signatures[%d].signer is malformed for alg %s"
                % (i, entry_alg))
        if not isinstance(entry.get("signature"), str) \
                or not entry["signature"]:
            problems.append(
                "signatures[%d].signature must be a non-empty "
                "string" % i)
    if problems:
        raise TribunlError(
            "invalid key record: " + "; ".join(problems))
    normalized["signatures"] = signatures
    return normalized


def parse_key_declaration(record) -> dict:
    """parse_key_record() narrowed to declarations: raises
    TribunlError when the record is a rotation or revocation."""
    parsed = parse_key_record(record)
    if parsed["recordType"] != "tvf-key-declaration":
        raise TribunlError(
            "recordType %s is not a tvf-key-declaration"
            % parsed["recordType"])
    return parsed


def key_record_message(record: dict) -> bytes:
    """The exact bytes a key record signature covers: the
    domain separator plus the canonical JSON of the record
    without its signatures list (and without the parser-added
    effective_unix), so countersignatures can be added in any
    order and each one covers the same record."""
    body = {k: v for k, v in record.items()
            if k not in ("signatures", "effective_unix")}
    return b"TVF/0.1/key-record\x00" + canonical_json(body)


def sign_key_record(record, private_key, role,
                    alg="secp256k1-eip191") -> dict:
    """Sign a key declaration, rotation, or revocation record
    with a caller-supplied key under the given role, returning a
    new record with the signature entry appended (an existing
    entry with the same role and signer is replaced). The input
    is not modified and the key is never stored or logged. This
    is the countersigning helper: a founder declaration key signs
    with role founder-countersigner, the declared key itself with
    role issuer-signer, an outgoing key with previous-signer."""
    if not isinstance(role, str) or not role:
        raise TribunlError("role must be a non-empty string")
    if alg not in ("secp256k1-eip191", "ed25519"):
        raise TribunlError(
            "key record signatures use secp256k1-eip191 or "
            "ed25519; EIP-712 typed data is pinned for verdict "
            "evidence only")
    parsed = parse_key_record(record)
    body = {k: v for k, v in copy.deepcopy(record).items()
            if k != "effective_unix"} \
        if isinstance(record, dict) else copy.deepcopy(parsed)
    body.pop("effective_unix", None)
    message = key_record_message(body)
    key = _coerce_private_key(private_key, alg)
    if alg == "ed25519":
        signer, signature = _ed25519_sign(key, message)
    else:
        signer = _secp256k1_address(key)
        digest = keccak256(b"\x19Ethereum Signed Message:\n"
                           + str(len(message)).encode() + message)
        signature = _secp256k1_sign_digest(key, digest)
    entries = [entry for entry in body.get("signatures", [])
               if not (isinstance(entry, dict)
                       and entry.get("role") == role
                       and str(entry.get("signer", "")).lower()
                       == signer.lower())]
    entries.append({"role": role, "alg": alg, "signer": signer,
                    "signature": signature})
    body["signatures"] = entries
    return body


def verify_key_record(record) -> dict:
    """Verify a key record: shape via parse_key_record(), then
    every signature entry over key_record_message(). A signature
    whose role names a specific key (issuer-signer,
    previous-signer) must also come from that key. Returns a
    JSON-serializable dict: valid (signed and every signature
    checks out), signed, per-signature results, problems, and
    the normalized record when it parses. An unsigned record is
    reported signed False, not as a forgery: it rests on its
    publication channel alone."""
    try:
        parsed = parse_key_record(record)
    except TribunlError as exc:
        return {"valid": False, "signed": False, "signatures": [],
                "problems": [str(exc)], "record": None}
    original = record if isinstance(record, dict) else parsed
    message = key_record_message(original)
    problems = []
    results = []
    expected_by_role = {
        "issuer-signer": parsed["signer"],
        "previous-signer": parsed.get("previousSigner"),
    }
    for entry in parsed["signatures"]:
        alg = entry["alg"]
        signer = _normalize_signer(entry["signer"], alg)
        if alg == "ed25519":
            ok = _ed25519_verify(signer, message,
                                 entry["signature"])
        else:
            recovered = _secp256k1_recover_address(
                message, entry["signature"])
            ok = bool(recovered and recovered == signer)
        expected = expected_by_role.get(entry["role"])
        if ok and expected is not None \
                and signer.lower() != expected.lower():
            ok = False
            problems.append(
                "signature role %s must come from %s, not %s"
                % (entry["role"], expected, signer))
        if not ok and not any(
                signer in problem for problem in problems):
            problems.append(
                "signature by %s (role %s) does not verify"
                % (signer, entry["role"]))
        results.append({"role": entry["role"], "alg": alg,
                        "signer": signer, "valid": bool(ok)})
    signed = bool(results)
    return {"valid": bool(signed and all(
                entry["valid"] for entry in results)),
            "signed": signed, "signatures": results,
            "problems": problems, "record": parsed}


def _scan_numbers(obj, path, problems, warnings, tvf):
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            problems.append("%s is not a finite number" % path)
        elif tvf:
            problems.append(
                "%s is a JSON float; floats must not appear in a "
                "native TVF hashed payload, money and measured "
                "values travel as decimal strings" % path)
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            _scan_numbers(value, "%s.%s" % (path, key),
                          problems, warnings, tvf)
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            _scan_numbers(value, "%s[%d]" % (path, i),
                          problems, warnings, tvf)


def _check_entries(verdict, problems):
    checks = verdict.get("checks")
    if not isinstance(checks, list) or not checks:
        problems.append("checks must be a non-empty list")
        return []
    seen = set()
    for i, check in enumerate(checks):
        if not isinstance(check, dict):
            problems.append("checks[%d] must be an object" % i)
            continue
        if not isinstance(check.get("id"), str) or not check["id"]:
            problems.append("checks[%d].id must be a non-empty string" % i)
        elif check["id"] in seen:
            problems.append("check id %r repeats" % check["id"])
        else:
            seen.add(check["id"])
        if check.get("result") not in TVF_CHECK_RESULTS:
            problems.append(
                "checks[%d].result must be pass, fail, or not_run" % i)
        if not isinstance(check.get("detail"), str) \
                or not check["detail"]:
            problems.append(
                "checks[%d].detail must be a non-empty string" % i)
        refs = check.get("evidenceRefs")
        if refs is not None and not (
                isinstance(refs, list)
                and all(isinstance(r, str) and r for r in refs)):
            problems.append(
                "checks[%d].evidenceRefs must be a list of hash or "
                "URL strings" % i)
    return checks


def _structure(verdict):
    """Step 1. Returns (problems, warnings, legacy)."""
    problems, warnings = [], []
    legacy = "tvfVersion" not in verdict
    outcome = verdict.get("outcome", verdict.get("verdict"))
    if outcome not in TVF_OUTCOMES:
        problems.append(
            "outcome must be complete or reject, got %r; uncertain "
            "belongs to scoped checks, not full verdicts" % (outcome,))
    if not _is_hash(verdict.get("evidenceHash")):
        problems.append("evidenceHash must be a 0x 32-byte hash")
    if _parse_judged_at(verdict.get("judgedAt")) is None:
        problems.append("judgedAt must be an RFC 3339 UTC timestamp")
    _check_entries(verdict, problems)
    if legacy:
        _scan_numbers(verdict, "verdict", problems, warnings, False)
    else:
        native = {k: v for k, v in verdict.items()
                  if k != "legacyBundle"}
        _scan_numbers(native, "verdict", problems, warnings, True)
        if isinstance(verdict.get("legacyBundle"), dict):
            _scan_numbers(verdict["legacyBundle"], "legacyBundle",
                          problems, warnings, False)
    try:
        size = len(canonical_json(verdict))
        if size > TVF_MAX_PAYLOAD_BYTES:
            problems.append(
                "verdict payload is %d canonical bytes, over the "
                "%d byte cap" % (size, TVF_MAX_PAYLOAD_BYTES))
    except (TypeError, ValueError) as exc:
        problems.append("verdict is not canonical JSON: %s" % exc)

    if legacy:
        warnings.append(
            "pre-standard bundle: no tvfVersion, subject, signature, "
            "or rubric contentHash; grandfathered leaf v1 row")
        job_id = verdict.get("jobId")
        if isinstance(job_id, float) and job_id.is_integer():
            job_id = int(job_id)
        if not isinstance(job_id, int) or isinstance(job_id, bool):
            problems.append("jobId must be an integer")
        if not _is_address(verdict.get("evaluator")):
            problems.append("evaluator must be a nonzero EVM address")
        rubric = verdict.get("rubricVersion")
        if not isinstance(rubric, str) or not rubric:
            problems.append("rubricVersion must be a non-empty string")
        elif rubric not in _TVF_KNOWN_LEGACY_RUBRICS:
            warnings.append("unknown legacy rubricVersion %r" % rubric)
        if not _is_hash(verdict.get("attestationQuoteHash")):
            problems.append(
                "attestationQuoteHash must be a 0x 32-byte hash")
        return problems, warnings, legacy

    if verdict.get("tvfVersion") != TVF_VERSION:
        problems.append(
            "tvfVersion %r is not supported by this verifier "
            "(supports %s)" % (verdict.get("tvfVersion"), TVF_VERSION))
    if verdict.get("leafVersion", TVF_LEAF_VERSION) != TVF_LEAF_VERSION:
        problems.append(
            "leafVersion %r is not supported (leaf v1 is pinned)"
            % (verdict.get("leafVersion"),))
    if verdict.get("hashAlg") != "keccak256":
        problems.append("hashAlg is required and must be keccak256 "
                        "in TVF v0.1")
    if verdict.get("hashProfile") not in ("tvf-0.1",
                                          "legacy-bundle-v1"):
        problems.append("hashProfile is required and must be "
                        "tvf-0.1 or legacy-bundle-v1")
    if verdict.get("hashProfile") == "legacy-bundle-v1":
        bundle = verdict.get("legacyBundle")
        if not isinstance(bundle, dict):
            problems.append("legacy-bundle-v1 profile requires the "
                            "exact legacyBundle object")
        else:
            if verdict.get("outcome") != bundle.get("verdict"):
                problems.append("outcome mirror does not match "
                                "legacyBundle.verdict")
            if verdict.get("checks") != bundle.get("checks"):
                problems.append("checks mirror does not match "
                                "legacyBundle.checks")
            if verdict.get("judgedAt") != bundle.get("judgedAt"):
                problems.append("judgedAt mirror does not match "
                                "legacyBundle.judgedAt")
            if verdict.get("evidenceHash") != bundle.get(
                    "evidenceHash"):
                problems.append("evidenceHash does not match "
                                "legacyBundle.evidenceHash")
    if not isinstance(verdict.get("verdictId"), str) \
            or not verdict["verdictId"]:
        problems.append("verdictId must be a non-empty issuer-scoped "
                        "string, recommended <issuerId>:<jobId>")
    issuer = verdict.get("issuer")
    if not isinstance(issuer, dict) \
            or not isinstance(issuer.get("id"), str) \
            or not issuer["id"]:
        problems.append("issuer.id must be a non-empty string (URI "
                        "or erc8004:<chainId>:<agentId>)")
    elif issuer.get("address") is not None \
            and not _is_address(issuer["address"]):
        problems.append("issuer.address must be a nonzero EVM address")
    subject = verdict.get("subject")
    if not isinstance(subject, dict) \
            or not isinstance(subject.get("id"), str) \
            or not subject["id"]:
        problems.append("subject.id must be a non-empty string")
    elif subject.get("granularity") not in ("individual",
                                            "grouped"):
        problems.append("subject.granularity is required and must "
                        "be individual or grouped")
    elif subject.get("granularity") == "grouped" and not (
            isinstance(subject.get("groupMembers"), list)
            and len(subject["groupMembers"]) >= 2):
        problems.append("grouped subject needs groupMembers with "
                        "at least two member ids")
    rubric = verdict.get("rubric")
    if not isinstance(rubric, dict) \
            or not isinstance(rubric.get("id"), str) \
            or not rubric["id"] \
            or not isinstance(rubric.get("version"), str) \
            or not rubric["version"]:
        problems.append("rubric needs id and version strings")
    elif rubric.get("contentHash") is not None \
            and not _is_hash(rubric["contentHash"]):
        problems.append("rubric.contentHash must be a 0x 32-byte hash")
    attestation = verdict.get("attestation")
    if not isinstance(attestation, dict) \
            or attestation.get("type") not in TVF_ATTESTATION_TYPES:
        problems.append("attestation.type must be one of %s"
                        % (", ".join(TVF_ATTESTATION_TYPES),))
    elif attestation["type"] != "none" \
            and not _is_hash(attestation.get("quoteHash")):
        problems.append("attestation.quoteHash must be a 0x 32-byte "
                        "hash for an attested verdict")
    for field in ("priceUsd", "jobValueUsd"):
        value = verdict.get(field)
        if value is not None and not (
                isinstance(value, str) and _DECIMAL_RE.fullmatch(value)):
            problems.append("%s must be a decimal string" % field)
    for field in ("deliverableHash", "briefHash"):
        value = verdict.get(field)
        if value is not None and not _is_hash(value):
            problems.append("%s must be a 0x 32-byte hash" % field)
    if verdict.get("relationship") is not None and verdict[
            "relationship"] not in ("self", "affiliate",
                                    "independent", "unknown"):
        problems.append("relationship must be self, affiliate, "
                        "independent, or unknown")
    if verdict.get("extensions") is not None and not isinstance(
            verdict["extensions"], dict):
        problems.append("extensions must be an object; unknown "
                        "extensions are ignored by verifiers")
    signature = verdict.get("signature")
    if signature is not None:
        if not isinstance(signature, dict) \
                or signature.get("alg") not in (
                    "secp256k1-eip191", "secp256k1-eip712",
                    "ed25519") \
                or not isinstance(signature.get("signer"), str) \
                or not isinstance(signature.get("signature"), str):
            problems.append("signature needs alg "
                            "secp256k1-eip191, secp256k1-eip712, "
                            "or ed25519, signer, and signature")
    anchor = verdict.get("anchor")
    if anchor is not None:
        if not isinstance(anchor, dict):
            problems.append("anchor must be an object")
        else:
            for field in ("leafVersion", "leaf", "epochId", "root",
                          "proof", "status"):
                if anchor.get(field) is None:
                    problems.append("anchor.%s is required when an "
                                    "anchor is present" % field)
            if anchor.get("leafVersion", TVF_LEAF_VERSION) \
                    != TVF_LEAF_VERSION:
                problems.append("anchor.leafVersion must be 1; "
                                "leaf v1 is pinned forever")
            if anchor.get("proof") is not None and not (
                    isinstance(anchor["proof"], list) and all(
                        _is_hash(x) for x in anchor["proof"])):
                problems.append("anchor.proof must be a list of "
                                "0x 32-byte sibling hashes")
            if anchor.get("leaf") is not None \
                    and not _is_hash(anchor["leaf"]):
                problems.append("anchor.leaf must be a 0x 32-byte hash")
            if anchor.get("root") is not None \
                    and not _is_hash(anchor["root"]):
                problems.append("anchor.root must be a 0x 32-byte hash")
            if anchor.get("registry") is not None \
                    and not _is_address(anchor["registry"]):
                problems.append("anchor.registry must be an EVM address")
            if anchor.get("chainId") is not None and not (
                    isinstance(anchor["chainId"], int)
                    and not isinstance(anchor["chainId"], bool)):
                problems.append("anchor.chainId must be an integer")
            if anchor.get("status") is not None and anchor[
                    "status"] not in ("built", "published"):
                problems.append("anchor.status must be built or "
                                "published")
    return problems, warnings, legacy


def _anchor_of(verdict):
    anchor = verdict.get("anchor")
    if isinstance(anchor, dict):
        return dict(anchor)
    anchor = {}
    if verdict.get("leaf") is not None:
        anchor["leaf"] = verdict["leaf"]
    if verdict.get("root") is not None:
        anchor["root"] = verdict["root"]
    proof = verdict.get("proof", verdict.get("merkleProof"))
    if proof is not None:
        anchor["proof"] = proof
    if verdict.get("rootStatus") is not None:
        anchor["status"] = verdict["rootStatus"]
    return anchor


def _issuer_id(verdict):
    issuer = verdict.get("issuer")
    if isinstance(issuer, dict) and isinstance(issuer.get("id"), str):
        return issuer["id"]
    if isinstance(verdict.get("evaluator"), str):
        return verdict["evaluator"]
    return None


def _key_record_summary(checked):
    """One record, summarized for trust reporting."""
    parsed = checked["record"]
    if parsed is None:
        return {"valid": False, "signed": False,
                "problems": checked["problems"]}
    return {
        "record_type": parsed["recordType"],
        "issuer_id": parsed["issuerId"],
        "signer": parsed["signer"],
        "previous_signer": parsed.get("previousSigner"),
        "alg": parsed["alg"],
        "effective_from": parsed.get("effectiveFrom"),
        "effective_at": parsed.get("effectiveAt"),
        "status": parsed.get("status")
        or parsed.get("previousKeyStatus"),
        "signed": checked["signed"],
        "signatures_valid": checked["valid"],
        "signature_roles": [entry["role"]
                            for entry in checked["signatures"]],
        "problems": checked["problems"],
    }


def verify_trust(verdict_or_issuer_id, trust_list,
                 key_records=None) -> dict:
    """Trust decision, separate from format verification. A trust
    list is the verifier's own opinion: entries are issuer id
    strings or objects with id (or issuerId), level, since, and
    notes. Anyone can issue; being absent from one list says
    nothing about format validity.

    Declaration-aware since 0.1.7: a trust entry may also carry
    signer, signingSince, keyDeclaration (a URL string, reported
    but never fetched, or an inline record object), and
    keyRecords (inline declaration, rotation, and revocation
    records). Records can also be passed directly as key_records.
    Step 9 then checks the verdict signer against the declared
    key and the judgedAt time against the record timeline:
    a verdict signed by an undeclared key, signed before its
    declaration took effect, unsigned on or after signingSince,
    or signed by a revoked key on or after the revocation
    effective time is not trusted, even when the signature
    mathematics in step 5 passes. A retired key signing after
    its rotation effective time, a historical unsigned verdict
    from before signingSince, and an unsigned declaration record
    are warnings, not failures. Trust never changes format
    validity either way."""
    verdict = verdict_or_issuer_id \
        if isinstance(verdict_or_issuer_id, dict) else None
    issuer_id = _issuer_id(verdict) if verdict is not None \
        else verdict_or_issuer_id
    checked = trust_list is not None or key_records is not None
    result = {"checked": checked, "trusted": None,
              "issuer_id": issuer_id, "entry": None,
              "separate_from_format": True,
              "warnings": [], "problems": [],
              "declaration": {
                  "checked": False, "status": "not_checked",
                  "signer": None, "declared_signer": None,
                  "signing_since": None, "declaration_url": None,
                  "records": [], "warnings": []}}
    if not checked:
        return result
    entries = []
    if trust_list is not None:
        entries = trust_list.get("issuers", []) \
            if isinstance(trust_list, dict) else trust_list
    entry = None
    removed = False
    if trust_list is not None:
        result["trusted"] = False
        for candidate in entries or []:
            entry_id = candidate if isinstance(candidate, str) else (
                candidate.get("id") or candidate.get("issuerId")
                if isinstance(candidate, dict) else None)
            if issuer_id is not None and entry_id is not None and (
                    entry_id == issuer_id
                    or entry_id.lower() == str(issuer_id).lower()):
                entry = candidate
                removed = isinstance(candidate, dict) \
                    and candidate.get("status") == "removed"
                result["entry"] = candidate
                result["trusted"] = not removed
                break
    entry = entry if isinstance(entry, dict) else {}

    # Gather declaration material: explicit records first, then
    # records embedded in the trust entry. A keyDeclaration URL
    # is reported, never fetched: verification stays offline.
    raw_records = list(key_records or [])
    for field in ("keyRecords", "key_records"):
        embedded = entry.get(field)
        if isinstance(embedded, list):
            raw_records.extend(embedded)
    declaration_url = None
    for field in ("keyDeclaration", "key_declaration"):
        value = entry.get(field)
        if isinstance(value, dict):
            raw_records.append(value)
        elif isinstance(value, str) and value:
            declaration_url = value
    embedded_list = entry.get("keyDeclarations")
    if isinstance(embedded_list, list):
        for value in embedded_list:
            if isinstance(value, dict):
                raw_records.append(value)
            elif isinstance(value, str) and value \
                    and declaration_url is None:
                declaration_url = value

    signature = verdict.get("signature") if verdict else None
    verdict_signer = signature.get("signer") \
        if isinstance(signature, dict) else None
    if isinstance(verdict_signer, str):
        verdict_signer = verdict_signer.lower()
    else:
        verdict_signer = None
    judged = _parse_judged_at(verdict.get("judgedAt")) \
        if verdict else None
    judged_unix = judged[0] if judged else None
    signing_since = entry.get("signingSince") \
        or entry.get("signing_since")
    signing_since_unix = _parse_timestamp(signing_since) \
        if signing_since else None
    declared_entry_signer = entry.get("signer")
    if isinstance(declared_entry_signer, str):
        declared_entry_signer = declared_entry_signer.lower()
    else:
        declared_entry_signer = None

    declaration = result["declaration"]
    declaration["signer"] = verdict_signer
    declaration["declared_signer"] = declared_entry_signer
    declaration["signing_since"] = signing_since
    declaration["declaration_url"] = declaration_url
    warnings = declaration["warnings"]
    problems = result["problems"]

    parsed_records = []
    for raw in raw_records:
        checked_record = verify_key_record(raw)
        declaration["records"].append(
            _key_record_summary(checked_record))
        parsed = checked_record["record"]
        if parsed is None:
            problems.append(
                "key record does not parse: "
                + "; ".join(checked_record["problems"]))
            continue
        if issuer_id is not None and parsed["issuerId"] != issuer_id \
                and parsed["issuerId"].lower() \
                != str(issuer_id).lower():
            warnings.append(
                "key record for issuer %s ignored for issuer %s"
                % (parsed["issuerId"], issuer_id))
            continue
        if checked_record["signed"] \
                and not checked_record["valid"]:
            problems.append(
                "key record signature does not verify: "
                + "; ".join(checked_record["problems"]))
        parsed_records.append((parsed, checked_record))

    has_declaration_info = bool(
        parsed_records or declared_entry_signer or signing_since
        or declaration_url)
    declaration["checked"] = has_declaration_info
    if not has_declaration_info:
        declaration["status"] = "no_declaration" \
            if trust_list is not None else "not_checked"
        result["warnings"] = list(warnings)
        return result

    declaring = []   # (signer, effective_unix, record, checked)
    retiring = []    # (signer, effective_unix, status, record)
    for parsed, checked_record in parsed_records:
        if parsed["recordType"] == "tvf-key-declaration":
            declaring.append((parsed["signer"],
                              parsed["effective_unix"],
                              parsed, checked_record))
            if parsed.get("status") in ("retired", "revoked"):
                retiring.append((parsed["signer"],
                                 parsed["effective_unix"],
                                 parsed["status"], parsed))
        elif parsed["recordType"] == "tvf-key-rotation":
            declaring.append((parsed["signer"],
                              parsed["effective_unix"],
                              parsed, checked_record))
            retiring.append((parsed["previousSigner"],
                             parsed["effective_unix"],
                             parsed["previousKeyStatus"], parsed))
        elif parsed["recordType"] == "tvf-key-revocation":
            retiring.append((parsed["signer"],
                             parsed["effective_unix"],
                             "revoked", parsed))
    if signing_since_unix is None and declaring:
        signing_since_unix = min(item[1] for item in declaring)
        declaration["signing_since"] = signing_since or next(
            (item[2].get("effectiveFrom")
             or item[2].get("effectiveAt")
             for item in declaring
             if item[1] == signing_since_unix), None)

    status = "declared"
    matched_declaration = None
    if verdict_signer is not None:
        for signer, effective_unix, parsed, checked_record \
                in declaring:
            if signer.lower() == verdict_signer:
                matched_declaration = (effective_unix, parsed,
                                       checked_record)
                declaration["declared_signer"] = signer
                break
        for signer, effective_unix, key_status, parsed \
                in retiring:
            if signer.lower() != verdict_signer:
                continue
            if key_status == "revoked":
                if judged_unix is None \
                        or judged_unix >= effective_unix:
                    problems.append(
                        "verdict signer %s was revoked effective "
                        "%s; signatures from a revoked key at or "
                        "after the effective time are not trusted"
                        % (verdict_signer,
                           parsed.get("effectiveAt")
                           or parsed.get("effectiveFrom")))
                    status = "revoked"
                else:
                    warnings.append(
                        "verdict signer %s was later revoked "
                        "effective %s; this verdict was judged "
                        "before the effective time"
                        % (verdict_signer,
                           parsed.get("effectiveAt")
                           or parsed.get("effectiveFrom")))
                    if status == "declared":
                        status = "revoked_after_judging"
            elif judged_unix is not None \
                    and judged_unix >= effective_unix:
                warnings.append(
                    "verdict signed by retired key %s after its "
                    "rotation effective time %s; pre-rotation "
                    "signatures remain verifiable, with this "
                    "warning"
                    % (verdict_signer,
                       parsed.get("effectiveAt")
                       or parsed.get("effectiveFrom")))
                if status == "declared":
                    status = "retired_warning"
        if matched_declaration is not None:
            effective_unix, parsed, checked_record = \
                matched_declaration
            if judged_unix is not None \
                    and judged_unix < effective_unix:
                problems.append(
                    "verdict judged at %s, before the signer "
                    "declaration took effect at %s"
                    % (verdict.get("judgedAt"),
                       parsed.get("effectiveFrom")
                       or parsed.get("effectiveAt")))
                status = "before_effective"
            if not checked_record["signed"]:
                warnings.append(
                    "key declaration for %s is unsigned; it rests "
                    "on its publication channel alone"
                    % verdict_signer)
                if status == "declared":
                    status = "declared_unsigned"
        elif declaring:
            problems.append(
                "verdict signer %s is not declared by any key "
                "declaration or rotation record for this issuer"
                % verdict_signer)
            status = "undeclared_signer"
        elif declared_entry_signer \
                and declared_entry_signer != verdict_signer:
            problems.append(
                "verdict signer %s does not match the trust list "
                "declared signer %s"
                % (verdict_signer, declared_entry_signer))
            status = "undeclared_signer"
        elif declared_entry_signer == verdict_signer:
            status = "declared"
        else:
            status = "no_declaration"
            warnings.append(
                "no key declaration supplied for signer %s; "
                "revocation records were checked, declaration "
                "was not" % verdict_signer)
        if declared_entry_signer \
                and declared_entry_signer != verdict_signer \
                and matched_declaration is not None:
            warnings.append(
                "trust list signer %s differs from the declared "
                "verdict signer %s; the trust list entry may be "
                "stale after a rotation"
                % (declared_entry_signer, verdict_signer))
    else:
        # No verdict signature to check against the declaration.
        if signing_since_unix is not None \
                and judged_unix is not None \
                and judged_unix >= signing_since_unix:
            problems.append(
                "verdict is unsigned but judged at %s, on or "
                "after signingSince %s; signed issuance is "
                "expected from that time"
                % (verdict.get("judgedAt") if verdict else None,
                   declaration["signing_since"]))
            status = "unsigned_after_signing_since"
        elif signing_since_unix is not None \
                and judged_unix is not None:
            warnings.append(
                "historical unsigned verdict from before "
                "signingSince %s; it verifies by evidence hash, "
                "leaf, and root, and is not a signed verdict"
                % declaration["signing_since"])
            status = "historical_unsigned"
        elif declaring or declared_entry_signer:
            status = "declared"
        elif declaration_url:
            status = "declaration_url_not_fetched"
            warnings.append(
                "key declaration at %s was not fetched; "
                "verification is offline, pass the record "
                "itself as key_records to check it"
                % declaration_url)
    if declaration_url and not parsed_records \
            and verdict_signer is not None \
            and status == "no_declaration":
        status = "declaration_url_not_fetched"
        warnings.append(
            "key declaration at %s was not fetched; verification "
            "is offline, pass the record itself as key_records "
            "to check it" % declaration_url)
    declaration["status"] = status
    if problems:
        result["trusted"] = False
    elif result["trusted"] is None and parsed_records:
        # Records supplied without a trust list: declaration
        # checks passed, but listing is still the verifier's
        # own opinion, so trusted stays None.
        pass
    result["warnings"] = list(warnings)
    return result


def verify_verdict(verdict, trust_list=None, rubric_document=None,
                   expected_root=None, check_registry=False,
                   key_records=None,
                   mainnet_registry=None, sepolia_registry=None,
                   mainnet_rpc_url=None, sepolia_rpc_url=None) -> dict:
    """TVF v0.1 reference verification, offline by default.

    Accepts a TVF verdict dict, a legacy Tribunl evidence bundle
    dict (grandfathered, leaf v1), a wrapper dict carrying
    evidenceBundle or bundle plus leaf, proof, or root, or a JSON
    string of any of those (duplicate keys are refused).

    Optional inputs: trust_list for the separate trust decision
    (entries may carry signer, signingSince, and keyDeclaration
    fields), key_records for declaration, rotation, and
    revocation records checked in step 9, rubric_document to
    check rubric.contentHash (never fetched),
    expected_root to compare with the anchor root, and
    check_registry=True to read the epoch root from the
    VerdictRegistry, Base mainnet first with Sepolia fallback
    before the Dec 14, 2026 cutover. An unreadable registry
    skips the root step, it does not fail the verdict.

    Returns a JSON-serializable dict: valid (format steps only,
    trust never included), format, steps (each pass, fail, or
    skipped with detail), problems, warnings, conformance
    (issuer_level L1, L2, L3, or None, its label, and what is
    missing for the next level), trust, leaf, root, epoch, and
    the recomputed evidence hash.
    """
    steps = {}

    def step(name, status, detail):
        steps[name] = {"status": status, "detail": detail}

    duplicate_keys = []
    if isinstance(verdict, (str, bytes)):
        def no_duplicates(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    duplicate_keys.append(key)
                obj[key] = value
            return obj
        try:
            verdict = json.loads(verdict,
                                 object_pairs_hook=no_duplicates)
        except (ValueError, TypeError) as exc:
            verdict = {}
            duplicate_keys.append("unparseable JSON: %s" % exc)
    if not isinstance(verdict, dict):
        verdict = {}
        duplicate_keys.append("verdict must be a JSON object")
    inner = verdict.get("evidenceBundle") or verdict.get("bundle")
    if isinstance(inner, dict) and "tvfVersion" not in verdict \
            and "outcome" not in verdict and "verdict" not in verdict:
        merged = dict(inner)
        for key in ("leaf", "root", "proof", "merkleProof",
                    "rootStatus"):
            if verdict.get(key) is not None:
                merged.setdefault(key, verdict[key])
        verdict = merged

    problems, warnings, legacy = _structure(verdict)
    if duplicate_keys:
        problems = ["duplicate or invalid JSON keys: %s"
                    % ", ".join(sorted(set(duplicate_keys)))] + problems
    outcome = verdict.get("outcome", verdict.get("verdict"))
    anchor = _anchor_of(verdict)
    step("structure", "fail" if problems else "pass",
         "; ".join(problems) if problems else
         ("legacy bundle structure valid" if legacy
          else "TVF v0.1 structure valid"))

    recomputed_hash = None
    if _is_hash(verdict.get("evidenceHash")):
        try:
            recomputed_hash = evidence_hash(verdict)
        except (TypeError, ValueError):
            recomputed_hash = None
    if recomputed_hash is None:
        step("evidence_hash", "fail",
             "evidenceHash missing, malformed, or payload not "
             "canonical JSON")
    elif recomputed_hash.lower() == verdict["evidenceHash"].lower():
        step("evidence_hash", "pass",
             "evidenceHash recomputes from canonical payload")
    else:
        step("evidence_hash", "fail",
             "evidenceHash %s does not recompute (got %s)"
             % (verdict["evidenceHash"], recomputed_hash))

    checks = verdict.get("checks") if isinstance(
        verdict.get("checks"), list) else []
    results = [c.get("result") for c in checks
               if isinstance(c, dict)]
    if outcome == "complete" and results \
            and all(r == "pass" for r in results):
        step("outcome_rule", "pass",
             "complete and every check passes")
    elif outcome == "reject" and "fail" in results:
        step("outcome_rule", "pass",
             "reject and at least one check fails")
    else:
        step("outcome_rule", "fail",
             "complete requires every check pass; reject requires "
             "at least one check fail (outcome %r, results %s)"
             % (outcome, results))

    if rubric_document is not None and isinstance(
            rubric_document.get("checks"), list):
        doc_ids = [c.get("id") for c in rubric_document["checks"]
                   if isinstance(c, dict)]
        verdict_ids = [c.get("id") for c in checks
                       if isinstance(c, dict)]
        if doc_ids and verdict_ids != doc_ids \
                and steps["outcome_rule"]["status"] == "pass":
            step("outcome_rule", "fail",
                 "check ids %s do not match the rubric document "
                 "checks in order %s" % (verdict_ids, doc_ids))

    rubric = verdict.get("rubric") if isinstance(
        verdict.get("rubric"), dict) else {}
    content_hash = rubric.get("contentHash")
    if rubric_document is not None and content_hash:
        actual = "0x" + keccak256(
            canonical_json(rubric_document)).hex()
        step("rubric_content",
             "pass" if actual.lower() == content_hash.lower()
             else "fail",
             "rubric document hash %s against contentHash %s"
             % (actual, content_hash))
    elif rubric_document is not None:
        step("rubric_content", "skipped",
             "rubric document supplied but verdict carries no "
             "rubric.contentHash")
        warnings.append("no rubric.contentHash to check")
    elif content_hash:
        step("rubric_content", "skipped",
             "contentHash present; rubric document not supplied "
             "and never fetched by default")
    else:
        step("rubric_content", "skipped", "no rubric.contentHash")

    signature = verdict.get("signature")
    signature_verified = False
    if not isinstance(signature, dict):
        step("signature", "skipped",
             "no issuer signature; required for Issuer L2")
    else:
        message = tvf_signature_message(verdict)
        alg = signature.get("alg")
        signer = signature.get("signer", "")
        if alg in ("secp256k1-eip191", "secp256k1-eip712"):
            recovered = _secp256k1_recover_address(
                message, signature.get("signature", ""),
                digest=_tvf_eip712_digest(verdict)
                if alg == "secp256k1-eip712" else None)
            issuer = verdict.get("issuer") or {}
            expected_signer = issuer.get("address") \
                if isinstance(issuer, dict) else None
            signature_verified = bool(
                recovered and recovered == str(signer).lower()
                and (expected_signer is None
                     or recovered == expected_signer.lower()))
            step("signature",
                 "pass" if signature_verified else "fail",
                 "recovered signer %s, declared signer %s"
                 % (recovered, signer))
        elif alg == "ed25519":
            signature_verified = _ed25519_verify(
                signer, message, signature.get("signature", ""))
            step("signature",
                 "pass" if signature_verified else "fail",
                 "Ed25519 signature against declared signer key")
        else:
            step("signature", "fail", "unsupported alg %r" % (alg,))

    judged = _parse_judged_at(verdict.get("judgedAt"))
    job_id = verdict.get("jobId")
    if isinstance(job_id, float) and job_id.is_integer():
        job_id = int(job_id)
    if not isinstance(job_id, int) or isinstance(job_id, bool):
        verdict_id = verdict.get("verdictId")
        tail = str(verdict_id).rsplit(":", 1)[-1] \
            if isinstance(verdict_id, str) else ""
        job_id = int(tail) if tail.isdigit() else None
    issuer = verdict.get("issuer") if isinstance(
        verdict.get("issuer"), dict) else {}
    evaluator = issuer.get("address") or verdict.get("evaluator")
    recomputed_leaf = None
    if job_id is not None and _is_address(evaluator) \
            and _is_hash(verdict.get("evidenceHash")) \
            and judged is not None and outcome in TVF_OUTCOMES:
        try:
            recomputed_leaf = "0x" + leaf_hash(
                job_id, outcome, verdict["evidenceHash"], evaluator,
                judged[0]).hex()
        except (ValueError, OverflowError):
            recomputed_leaf = None
    reported_leaf = anchor.get("leaf")
    if reported_leaf is None:
        step("leaf", "skipped",
             "no anchor leaf reported; recomputed leaf v1 is %s"
             % recomputed_leaf)
    elif recomputed_leaf is None:
        step("leaf", "fail",
             "anchor leaf present but leaf v1 cannot recompute "
             "(needs integer jobId, evaluator address, "
             "evidenceHash, judgedAt)")
    elif recomputed_leaf.lower() == str(reported_leaf).lower():
        step("leaf", "pass", "leaf v1 recomputes to the anchor leaf")
    else:
        step("leaf", "fail",
             "leaf v1 recomputes to %s, anchor reports %s"
             % (recomputed_leaf, reported_leaf))

    registry = None
    root = anchor.get("root")
    # The epoch is declared in the anchor. Verifiers must not
    # derive it from judgedAt: epochs are review dates and
    # bundles are often judged later.
    epoch = anchor.get("epochId")
    if not isinstance(epoch, int) or isinstance(epoch, bool):
        epoch = None
    registry_skip = None
    if check_registry and epoch is None:
        registry_skip = ("no anchor.epochId declared; the epoch "
                         "is never derived from judgedAt")
    elif check_registry and anchor.get("registry") is not None \
            and anchor["registry"].lower() not in (
                VERDICT_REGISTRY_MAINNET.lower(),
                VERDICT_REGISTRY_SEPOLIA.lower()):
        registry_skip = ("anchor registry %s is not the Tribunl "
                         "VerdictRegistry; this verifier reads "
                         "only that registry on chain 8453 and "
                         "84532" % anchor["registry"])
    elif check_registry:
        registry = registry_root_for_epoch(
            epoch, mainnet_registry=mainnet_registry,
            sepolia_registry=sepolia_registry,
            mainnet_rpc_url=mainnet_rpc_url,
            sepolia_rpc_url=sepolia_rpc_url)
        if root is None:
            root = registry["registry_root"]

    proof = anchor.get("proof")
    if proof is None or root is None:
        step("merkle_proof", "skipped",
             "no Merkle proof or no root to fold it to")
    elif verify_merkle_proof(reported_leaf or recomputed_leaf,
                             proof, root):
        step("merkle_proof", "pass", "proof folds to the root")
    else:
        step("merkle_proof", "fail", "proof does not fold to the root")

    if expected_root is not None:
        step("root",
             "pass" if root and root.lower()
             == str(expected_root).lower() else "fail",
             "anchor root %s against expected root %s"
             % (root, expected_root))
    elif registry_skip is not None:
        step("root", "skipped", registry_skip)
    elif registry is not None:
        if registry["registry_root"] is None:
            step("root", "skipped",
                 "registry root unreadable or unpublished for "
                 "epoch %s; roots publish after judging" % epoch)
        elif anchor.get("root") is not None:
            step("root",
                 "pass" if anchor["root"].lower()
                 == registry["registry_root"].lower() else "fail",
                 "anchor root against %s registry root %s"
                 % (registry["registry_source"],
                    registry["registry_root"]))
        else:
            step("root", "pass",
                 "epoch root read from %s registry"
                 % registry["registry_source"])
    else:
        step("root", "skipped",
             "root not checked; pass expected_root or "
             "check_registry=True")

    trust = verify_trust(verdict, trust_list,
                         key_records=key_records)
    for warning in trust.get("warnings", []):
        warnings.append("trust: " + warning)
    declaration_status = trust.get("declaration", {}).get("status")
    if not trust["checked"]:
        trust_status = "skipped"
        trust_detail = ("no trust list or key records supplied; "
                        "trust is separate from format "
                        "verification and never changes valid")
    elif trust["trusted"]:
        trust_status = "pass"
        trust_detail = ("issuer listed and declaration checks "
                        "passed (%s); trust is separate from "
                        "format verification and never changes "
                        "valid" % declaration_status)
    elif trust["trusted"] is None:
        trust_status = "pass"
        trust_detail = ("key declaration checks passed (%s); no "
                        "trust list supplied, so listing remains "
                        "the verifier's own decision"
                        % declaration_status)
    else:
        trust_status = "fail"
        reasons = trust.get("problems") or [
            "issuer not listed, or listed as removed"]
        trust_detail = ("; ".join(reasons)
                        + "; trust is separate from format "
                        "verification and never changes valid")
    step("trust", trust_status, trust_detail)

    if judged is not None and judged[1] and reported_leaf:
        warnings.append(
            "judgedAt has fractional seconds; leaf v1 uses whole "
            "seconds, truncation must be the issuer rule")
    attestation = verdict.get("attestation") if isinstance(
        verdict.get("attestation"), dict) else {}
    quote_hash = attestation.get("quoteHash") \
        or verdict.get("attestationQuoteHash")
    attested = bool(
        quote_hash and _is_hash(quote_hash)
        and quote_hash.lower() != ZERO_HASH
        and (legacy or attestation.get("type") in (
            "tee-tdx", "tee-sgx")))
    if quote_hash and _is_hash(quote_hash) \
            and quote_hash.lower() == ZERO_HASH:
        warnings.append(
            "attestation quote hash is zero; legal in examples, "
            "not attested, refused by the root publisher")

    core_pass = all(steps[name]["status"] == "pass" for name in
                    ("structure", "evidence_hash", "outcome_rule"))
    anchored_published = bool(
        steps["leaf"]["status"] == "pass"
        and steps["merkle_proof"]["status"] == "pass"
        and (anchor.get("status") == "published"
             or (registry and registry["root_published"])))
    missing = []
    level = None
    legacy_profile = verdict.get(
        "hashProfile") == "legacy-bundle-v1"
    if core_pass and legacy_profile:
        # Transcription of a pre-standard bundle. The hash covers
        # the bundle, not the wrapper, so wrapper signature and
        # contentHash do not lift it to L2. Honest label below.
        if not signature_verified:
            missing.append("verified issuer signature")
        missing.append("native tvf-0.1 issuance, hash over the "
                       "full verdict payload")
    elif core_pass and not legacy:
        level = "L1"
        if not signature_verified:
            missing.append("verified issuer signature")
        if not content_hash:
            missing.append("rubric.contentHash")
        if not _is_hash(verdict.get("deliverableHash")):
            missing.append("deliverableHash")
        if not missing:
            level = "L2"
            missing = []
            if not attested:
                missing.append("TEE attestation quote hash, nonzero")
            if not anchored_published:
                missing.append(
                    "anchor leaf in a published epoch root, "
                    "with proof")
            if not missing:
                level = "L3"
    elif core_pass and legacy:
        if not signature_verified:
            missing.append("verified issuer signature")
        if not content_hash:
            missing.append("rubric.contentHash")
        if not isinstance(verdict.get("subject"), dict):
            missing.append("subject in the signed payload")
    labels = {
        "L1": "TVF Issuer L1",
        "L2": "TVF Issuer L2",
        "L3": "TVF Issuer L3 Attested",
        None: ("pre-standard, grandfathered leaf v1"
               if (legacy or legacy_profile) and core_pass
               else "not conformant"),
    }
    if (legacy or legacy_profile) and core_pass and attested \
            and anchored_published and not signature_verified:
        labels[None] = "L3-pending-signature"

    valid = core_pass and all(
        steps[name]["status"] != "fail" for name in
        ("rubric_content", "signature", "leaf", "merkle_proof",
         "root"))
    if not valid and level is None:
        labels[None] = "not conformant"
    return {
        "valid": bool(valid),
        "format": "legacy-bundle" if legacy else "TVF",
        "tvf_version": verdict.get("tvfVersion"),
        "leaf_version": TVF_LEAF_VERSION,
        "outcome": outcome,
        "verdict_id": verdict.get("verdictId"),
        "issuer_id": _issuer_id(verdict),
        "subject_id": (verdict.get("subject") or {}).get("id")
        if isinstance(verdict.get("subject"), dict) else None,
        "judged_at": verdict.get("judgedAt"),
        "epoch": epoch,
        "evidence_hash": verdict.get("evidenceHash"),
        "recomputed_evidence_hash": recomputed_hash,
        "leaf": reported_leaf or recomputed_leaf,
        "recomputed_leaf": recomputed_leaf,
        "root": root,
        "attested": attested,
        "steps": steps,
        "problems": problems,
        "warnings": warnings,
        "conformance": {
            "issuer_level": level,
            "issuer_level_label": labels[level],
            "missing_for_next_level": missing,
            "verifier": "TVF Verifier",
        },
        "trust": trust,
        "registry": registry,
    }


def tvf_conformance_level(verdict, **kwargs):
    """Issuer conformance level for one verdict: "L1", "L2",
    "L3", or None when not conformant (legacy bundles included;
    see verify_verdict for the label and what is missing)."""
    return verify_verdict(verdict, **kwargs)["conformance"][
        "issuer_level"]


# Pay on Complete on x402 (tribunl.x402): buyer helper, verdict
# token mint and verify, seller gate. Re-exported here so
# `from tribunl import pay_on_complete_x402` works.
from .x402 import (  # noqa: E402
    VERDICT_TOKEN_HEADER,
    VERDICT_TOKEN_TTL_SECONDS,
    InMemoryNonceStore,
    hs256_signer,
    mint_verdict_token,
    pay_on_complete_x402,
    verdict_token_claims,
    verdict_token_gate,
    verify_verdict_token,
)
