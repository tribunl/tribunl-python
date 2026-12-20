"""Pay on Complete on x402: judge first, pay the seller endpoint
only on a final complete verdict, and let the seller verify a
short-lived verdict token before serving or releasing anything.

x402 is pay per request, not escrow. The buyer agent holds the
funds until complete, then its own wallet signs the x402
payment. Tribunl never holds funds, never signs payments, and
takes no cut of the job value. This module never sees a wallet
key: payment signing is a caller callback, token signing is an
injected signer, and token verification uses public keys or a
shared secret the seller already holds. Stdlib only.

Verdict token format v1, identical to the JS SDK:
    tvt1.<base64url header>.<base64url claims>.<base64url sig>
Header: {"alg": "ES256" | "HS256", "kid": ..., "typ":
"tribunl-verdict-token", "v": 1}. The signature covers the ASCII
bytes of "tvt1.<header>.<claims>". ES256 signatures are raw
r||s (64 bytes). Claims bind the verdict to one agreement,
checklist, deliverable hash, amount, asset, network, payee, and
resource, with a nonce (jti), issue time, and expiry (1 hour
default). A token is only minted for a signed complete verdict.
Reject never mints.

Seller gate: verify_verdict_token fails closed on every
problem: malformed token, unknown key, bad signature, expired
token, binding mismatch, non-complete verdict, pending appeal
finality (unless the seller opts out), and nonce replay. A
retry with the same idempotency key is a safe duplicate; the
same nonce under a different key is a replay and is denied.
"""

import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.request
from datetime import datetime, timezone

VERDICT_TOKEN_HEADER = "x-tribunl-verdict-token"
VERDICT_TOKEN_TTL_SECONDS = 3600

__all__ = [
    "VERDICT_TOKEN_HEADER",
    "VERDICT_TOKEN_TTL_SECONDS",
    "InMemoryNonceStore",
    "verdict_token_claims",
    "mint_verdict_token",
    "hs256_signer",
    "verify_verdict_token",
    "verdict_token_gate",
    "pay_on_complete_x402",
]


def _b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text):
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _json_part(value):
    return _b64url_encode(
        json.dumps(value, separators=(",", ":"), sort_keys=True)
        .encode("utf-8"))


def _now_seconds(now):
    if now is None:
        return int(time.time())
    value = now()
    if isinstance(value, datetime):
        return int(value.timestamp())
    return int(value)


class InMemoryNonceStore:
    """Replay store with expiry pruning. Persist across restarts
    in production by supplying your own get/set store."""

    def __init__(self):
        self._seen = {}

    def get(self, jti):
        return self._seen.get(jti)

    def set(self, jti, entry):
        now = int(time.time())
        self._seen = {
            key: value for key, value in self._seen.items()
            if value["exp"] >= now
        }
        self._seen[jti] = entry


def verdict_token_claims(receipt, amount, asset, network, payee,
                         resource, issuer="thetribunl.com",
                         ttl_seconds=VERDICT_TOKEN_TTL_SECONDS,
                         nonce=None, appeal_waived=False, now=None):
    """Build verdict token claims from a Release Signal receipt
    dict. Raises ValueError unless the verdict is a signed
    complete: reject, held, and unsigned outcomes never mint."""
    if receipt.get("verdict") != "complete":
        raise ValueError(
            "verdict token requires a complete verdict, got "
            f"{receipt.get('verdict')!r}")
    if not receipt.get("leaf") or not receipt.get("signer"):
        raise ValueError(
            "verdict token requires a signed verdict (leaf and signer)")
    amount_text = str(amount)
    if not amount_text.isdigit() or int(amount_text) <= 0:
        raise ValueError(
            "amount must be a positive atomic-unit integer string")
    for field, value in (("asset", asset), ("network", network),
                         ("payee", payee), ("resource", resource)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} is required")
    if not (1 <= ttl_seconds <= 86400):
        raise ValueError("ttl_seconds must be between 1 and 86400")
    issued = _now_seconds(now)
    return {
        "iss": issuer,
        "sub": receipt["agreementId"],
        "jti": nonce or _b64url_encode(secrets.token_bytes(16)),
        "iat": issued,
        "exp": issued + ttl_seconds,
        "verdict": "complete",
        "agreementId": receipt["agreementId"],
        "idempotencyKey": receipt["idempotencyKey"],
        "checklistId": receipt["checklistId"],
        "checklistHash": receipt.get("checklistHash"),
        "deliverableHash": receipt["deliverableHash"],
        "leaf": receipt["leaf"],
        "signer": receipt["signer"],
        "verdictId": receipt.get("verdictId"),
        "jobId": receipt.get("jobId"),
        "amount": str(int(amount_text)),
        "asset": asset,
        "network": network,
        "payee": payee,
        "resource": resource,
        "finality": receipt["finality"],
        "appealDeadline": receipt.get("appealDeadline"),
        "appealWaived": bool(appeal_waived),
    }


def hs256_signer(secret):
    """HS256 signer for shared-secret deployments. The returned
    callable signs the ASCII signing input and returns bytes."""
    key = secret.encode("utf-8") if isinstance(secret, str) else secret

    def sign(signing_input):
        return hmac.new(key, signing_input.encode("ascii"),
                        hashlib.sha256).digest()

    return sign


def mint_verdict_token(claims, kid, alg, sign):
    """Mint a verdict token with an injected signer. sign takes
    the ASCII signing input and returns signature bytes. For
    ES256, sign with your P-256 private key and return raw
    r||s (64 bytes)."""
    if alg not in ("ES256", "HS256"):
        raise ValueError("alg must be ES256 or HS256")
    header = {"alg": alg, "kid": kid,
              "typ": "tribunl-verdict-token", "v": 1}
    signing_input = f"tvt1.{_json_part(header)}.{_json_part(claims)}"
    signature = sign(signing_input)
    return f"{signing_input}.{_b64url_encode(signature)}"


# --- ES256 (P-256) verification, pure stdlib ---------------------

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _ec_add(point_a, point_b):
    if point_a is None:
        return point_b
    if point_b is None:
        return point_a
    x1, y1 = point_a
    x2, y2 = point_b
    if x1 == x2 and (y1 + y2) % _P256_P == 0:
        return None
    if point_a == point_b:
        slope = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) % _P256_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P256_P) % _P256_P
    x3 = (slope * slope - x1 - x2) % _P256_P
    y3 = (slope * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _ec_mul(scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        scalar >>= 1
    return result


def _es256_verify(public_key_jwk, signing_input, signature):
    try:
        if len(signature) != 64:
            return False
        x = int.from_bytes(_b64url_decode(public_key_jwk["x"]), "big")
        y = int.from_bytes(_b64url_decode(public_key_jwk["y"]), "big")
        if not (0 <= x < _P256_P and 0 <= y < _P256_P):
            return False
        if (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P != 0:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        if not (1 <= r < _P256_N and 1 <= s < _P256_N):
            return False
        digest = int.from_bytes(
            hashlib.sha256(signing_input.encode("ascii")).digest(), "big")
        w = pow(s, -1, _P256_N)
        point = _ec_add(
            _ec_mul(digest * w % _P256_N, (_P256_GX, _P256_GY)),
            _ec_mul(r * w % _P256_N, (x, y)))
        return point is not None and point[0] % _P256_N == r
    except Exception:
        return False


def _verify_signature(alg, key, signing_input, signature):
    try:
        if alg == "HS256" and key.get("alg") == "HS256":
            expected = hs256_signer(key["secret"])(signing_input)
            return hmac.compare_digest(expected, signature)
        if alg == "ES256" and key.get("alg") == "ES256":
            return _es256_verify(key["publicKeyJwk"], signing_input,
                                 signature)
        return False
    except Exception:
        return False


def _binding_matches(claims, expected):
    def eq(claim_value, expected_value):
        if expected_value is None:
            return True
        return (isinstance(claim_value, str)
                and claim_value.lower() == str(expected_value).lower())

    if not eq(claims.get("agreementId"), expected.get("agreementId")):
        return False
    if not eq(claims.get("checklistId"), expected.get("checklistId")):
        return False
    if not eq(claims.get("checklistHash"), expected.get("checklistHash")):
        return False
    if not eq(claims.get("deliverableHash"),
              expected.get("deliverableHash")):
        return False
    if not eq(claims.get("asset"), expected.get("asset")):
        return False
    if not eq(claims.get("network"), expected.get("network")):
        return False
    if not eq(claims.get("payee"), expected.get("payee")):
        return False
    if (expected.get("resource") is not None
            and claims.get("resource") != expected["resource"]):
        return False
    if expected.get("amount") is not None:
        amount = str(expected["amount"])
        if not amount.isdigit():
            return False
        if int(claims.get("amount", "0")) != int(amount):
            return False
    return True


def _deny(reason, claims=None):
    return {"ok": False, "reason": reason, "claims": claims,
            "duplicate": False}


def verify_verdict_token(token, keys, expected=None, require_final=True,
                         nonce_store=None, idempotency_key=None,
                         now=None):
    """Verify a verdict token. Fails closed: any problem denies.
    Returns {"ok", "reason", "claims", "duplicate"}. Checks, in
    order: shape, key, signature, verdict, expiry, binding,
    finality, replay. keys maps kid to {"alg": "ES256",
    "publicKeyJwk": {...}} or {"alg": "HS256", "secret": ...}.
    expected binds agreement, checklist, deliverable hash,
    amount, asset, network, payee, and resource. require_final
    defaults True: a complete verdict still inside its appeal
    window is denied as pending-finality."""
    if not isinstance(token, str) or not token.strip():
        return _deny("missing-token")
    parts = token.strip().split(".")
    if len(parts) != 4 or parts[0] != "tvt1":
        return _deny("malformed-token")
    try:
        header = json.loads(_b64url_decode(parts[1]))
        claims = json.loads(_b64url_decode(parts[2]))
        signature = _b64url_decode(parts[3])
    except Exception:
        return _deny("malformed-token")
    if (not isinstance(header, dict)
            or header.get("typ") != "tribunl-verdict-token"
            or header.get("v") != 1
            or header.get("alg") not in ("ES256", "HS256")
            or not isinstance(header.get("kid"), str)
            or not isinstance(claims, dict)
            or not isinstance(claims.get("jti"), str)
            or not isinstance(claims.get("exp"), (int, float))
            or not isinstance(claims.get("iat"), (int, float))):
        return _deny("malformed-token")
    key = keys.get(header["kid"])
    if not key or key.get("alg") != header["alg"]:
        return _deny("unknown-key", claims)
    signing_input = ".".join(parts[:3])
    if not _verify_signature(header["alg"], key, signing_input, signature):
        return _deny("bad-signature", claims)
    if (claims.get("verdict") != "complete" or not claims.get("leaf")
            or not claims.get("signer")):
        return _deny("verdict-not-complete", claims)
    now_seconds = _now_seconds(now)
    if claims["exp"] <= now_seconds:
        return _deny("expired-token", claims)
    if claims["iat"] > now_seconds + 300:
        return _deny("token-not-yet-valid", claims)
    if expected and not _binding_matches(claims, expected):
        return _deny("binding-mismatch", claims)
    if require_final and claims.get("finality") != "immediate":
        deadline = claims.get("appealDeadline")
        deadline_seconds = None
        if isinstance(deadline, str):
            try:
                parsed = datetime.fromisoformat(
                    deadline.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                deadline_seconds = parsed.timestamp()
            except ValueError:
                deadline_seconds = None
        final = bool(claims.get("appealWaived")) or (
            deadline_seconds is not None
            and deadline_seconds <= now_seconds)
        if not final:
            return _deny("pending-finality", claims)
    if nonce_store is not None:
        prior = nonce_store.get(claims["jti"])
        if prior:
            same_key = (idempotency_key is not None
                        and prior.get("idempotencyKey") == idempotency_key)
            if not same_key:
                return _deny("replay", claims)
            return {"ok": True, "reason": None, "claims": claims,
                    "duplicate": True}
        nonce_store.set(claims["jti"], {
            "idempotencyKey": idempotency_key or claims.get("idempotencyKey"),
            "exp": claims["exp"],
        })
    return {"ok": True, "reason": None, "claims": claims,
            "duplicate": False}


def verdict_token_gate(keys, expected=None, require_final=True,
                       nonce_store=None, now=None):
    """Seller gate: build a checker for request headers. Serve
    or release only when the returned check is ok. Headers may
    be a dict (case-insensitive) or an email.message.Message."""
    def check(headers, request_idempotency_key=None):
        token = None
        if hasattr(headers, "get"):
            token = headers.get(VERDICT_TOKEN_HEADER)
            if token is None and isinstance(headers, dict):
                for name, value in headers.items():
                    if name.lower() == VERDICT_TOKEN_HEADER:
                        token = value
                        break
        if isinstance(token, (list, tuple)):
            token = token[0] if token else None
        return verify_verdict_token(
            token, keys, expected=expected,
            require_final=require_final, nonce_store=nonce_store,
            idempotency_key=request_idempotency_key, now=now)

    return check


def _default_fetch(url, headers=None):
    request = urllib.request.Request(url, headers=headers or {},
                                     method="GET")
    try:
        with urllib.request.urlopen(request) as response:
            return (response.status, dict(response.headers),
                    response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as error:
        return (error.code, dict(error.headers or {}),
                error.read().decode("utf-8", "replace"))


def _parse_challenge(headers, body_text):
    lowered = {name.lower(): value for name, value in headers.items()}
    candidates = []
    header = (lowered.get("payment-required")
              or lowered.get("x-payment-required"))
    if header:
        try:
            candidates.append(json.loads(_b64url_decode(header.strip())))
        except Exception:
            pass
    if body_text:
        try:
            candidates.append(json.loads(body_text))
        except Exception:
            pass
    for candidate in candidates:
        if isinstance(candidate, dict) and isinstance(
                candidate.get("accepts"), list):
            return candidate["accepts"]
    return []


def _accept_matches(accept, amount, asset, network, payee):
    accept_amount = accept.get("amount", accept.get("maxAmountRequired"))
    return (
        isinstance(accept_amount, str)
        and accept_amount.isdigit()
        and int(accept_amount) == int(amount)
        and isinstance(accept.get("asset"), str)
        and accept["asset"].lower() == asset.lower()
        and isinstance(accept.get("network"), str)
        and accept["network"].lower() == network.lower()
        and isinstance(accept.get("payTo"), str)
        and accept["payTo"].lower() == payee.lower()
    )


def pay_on_complete_x402(client, brief, deliverable, seller_url, amount,
                         asset, network, payee, sign_payment,
                         verdict_token, job_value_usd=None,
                         checklist="core-research", sources=None,
                         finality="appeal-window", appeal_waived=False,
                         agreement_id=None, idempotency_key=None,
                         rail_job_id=None, buyer=None, seller=None,
                         poll_interval=None, poll_timeout=None,
                         now=None, fetch=None):
    """Buyer helper: judge the delivered work, and only on a
    final complete verdict pay the seller endpoint over x402
    with the verdict token attached. Reject, error, timeout,
    unsigned, and pending-finality send no payment. The 402
    challenge must match the agreed amount, asset, network, and
    payee exactly, or the release fails closed and nothing is
    signed.

    sign_payment(challenge) signs with your own wallet and
    returns the PAYMENT-SIGNATURE header value; the SDK never
    signs payments and never sees a wallet key.
    verdict_token(receipt) provides the token: fetch it from
    the issuer, or mint it with mint_verdict_token. fetch(url,
    headers) returns (status, headers dict, body text) and
    defaults to urllib."""
    if not isinstance(seller_url, str) or not seller_url.strip():
        raise ValueError("seller_url is required")
    amount_text = str(amount)
    if not amount_text.isdigit() or int(amount_text) <= 0:
        raise ValueError(
            "amount must be a positive atomic-unit integer string")
    for field, value in (("asset", asset), ("network", network),
                         ("payee", payee)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} is required")
    if not callable(sign_payment):
        raise ValueError(
            "sign_payment is required: your wallet signs, the SDK "
            "never does")
    if not callable(verdict_token):
        raise ValueError("verdict_token provider is required")
    fetch_impl = fetch or _default_fetch

    def release(context):
        status, headers, body = fetch_impl(seller_url, {})
        if status != 402:
            raise RuntimeError(
                f"seller endpoint answered {status}, expected an "
                "x402 402 challenge; no payment signed")
        accepts = _parse_challenge(headers, body)
        accept = next(
            (candidate for candidate in accepts
             if isinstance(candidate, dict) and _accept_matches(
                 candidate, amount_text, asset, network, payee)),
            None)
        if accept is None:
            raise RuntimeError(
                "x402 challenge does not match the agreed amount, "
                "asset, network, and payee; no payment signed")
        token = verdict_token(context.receipt)
        if not isinstance(token, str) or not token.strip():
            raise RuntimeError(
                "verdict token provider returned no token; no "
                "payment signed")
        payment_signature = sign_payment({
            "accept": accept,
            "sellerUrl": seller_url,
            "idempotencyKey": context.idempotency_key,
            "receipt": context.receipt,
        })
        if not isinstance(payment_signature, str) \
                or not payment_signature.strip():
            raise RuntimeError(
                "sign_payment returned no payment header; nothing sent")
        paid_status, paid_headers, paid_body = fetch_impl(seller_url, {
            "PAYMENT-SIGNATURE": payment_signature,
            VERDICT_TOKEN_HEADER: token,
            "Idempotency-Key": context.idempotency_key,
        })
        if not (200 <= paid_status < 300):
            raise RuntimeError(
                f"seller endpoint answered {paid_status} after "
                "payment; check the rail with idempotency key "
                f"{context.idempotency_key} before retrying")
        lowered = {name.lower(): value
                   for name, value in paid_headers.items()}
        return {
            "status": paid_status,
            "paymentResponse": (lowered.get("payment-response")
                                or lowered.get("x-payment-response")),
            "body": paid_body,
        }

    return client.pay_on_complete(
        brief, deliverable, release, job_value_usd=job_value_usd,
        checklist=checklist, sources=sources, finality=finality,
        appeal_waived=appeal_waived, agreement_id=agreement_id,
        idempotency_key=idempotency_key, rail="x402",
        rail_job_id=rail_job_id, buyer=buyer,
        seller=seller or payee, poll_interval=poll_interval,
        poll_timeout=poll_timeout, now=now)
