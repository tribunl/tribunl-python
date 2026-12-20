"""Pay on Complete on Virtuals ACP: Tribunl as third-party
evaluator on other people's escrow jobs. Mirrors the JS SDK
acp module exactly.

Roles. The buyer creates an ACP job naming Tribunl's wallet as
evaluator and locks the checklist hash into the job requirement
before funding. The provider submits the deliverable. The
evaluator judges through Tribunl and calls the ACP session's
complete() only on a final signed complete verdict, reject()
only on a final signed reject verdict. ACP escrow then releases
to the provider or refunds the buyer under ACP's own rules.

Money rules. The adapter never holds funds and never signs.
Every ACP action runs through caller-supplied callbacks signed
by the caller's own wallet. No take rate: the verdict fee is
the existing flat price, never a cut of escrow. Any ACP
protocol or evaluator fee split is ACP's, set by ACP, and is
not part of this adapter.

Finality. Both ACP terminal actions are final on-chain, so
both wait for the 48 hour appeal window by default until
finalize() after the deadline or with a real appeal waiver.
Finality "immediate" is explicit opt-in at agreement time.

Fail closed. Binding mismatch, judge error, timeout, unsigned
verdict, unknown verdict, and payment required all hold: no
complete, no reject, reason named. No verdict, no terminal
action.
"""

import json
import re
import time
from datetime import datetime, timezone

from . import keccak256

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _hash(text):
    return "0x" + keccak256(text.encode("utf-8")).hex()


def _address(name, value):
    if not isinstance(value, str) or not _ADDRESS_RE.match(value):
        raise ValueError("%s must be a 0x address, got %r" % (name, value))
    return value.lower()


def create_acp_pay_on_complete_job(create_job, provider_address,
                                  evaluator_address, brief,
                                  amount_atomic, asset, network,
                                  job_value_usd, expired_at,
                                  checklist="core-research",
                                  checklist_hash=None, sources=None,
                                  finality="appeal-window",
                                  idempotency_key=None,
                                  send_requirement=None):
    """Buyer helper: lock the checklist into the requirement,
    then create the ACP job naming the evaluator. Funding stays
    the buyer's own ACP call; the adapter never funds.
    create_job(params dict) -> job id, signed by your wallet.
    """
    checklist = (checklist or "").strip()
    if not checklist:
        raise ValueError("checklist is required")
    if not (brief or "").strip():
        raise ValueError("brief is required")
    if not re.fullmatch(r"[0-9]+", amount_atomic or "") \
            or amount_atomic == "0":
        raise ValueError("amount_atomic must be a positive integer string")
    if not job_value_usd or job_value_usd <= 0:
        raise ValueError("job_value_usd must be positive")
    provider = _address("provider_address", provider_address)
    evaluator = _address("evaluator_address", evaluator_address)
    if provider == evaluator:
        raise ValueError("evaluator must be independent of the provider")
    if finality not in ("appeal-window", "immediate"):
        raise ValueError('finality must be "appeal-window" or "immediate"')
    agreement = {
        "version": "0.1",
        "rail": "acp",
        "checklist": checklist,
        "checklistHash": checklist_hash or _hash(checklist),
        "briefHash": _hash(brief),
        "amountAtomic": amount_atomic,
        "asset": asset,
        "network": network,
        "provider": provider,
        "evaluator": evaluator,
        "finality": finality,
        "idempotencyKey": (idempotency_key or "").strip() or _hash(
            "\n".join([provider, evaluator, checklist, brief,
                       amount_atomic])),
    }
    requirement = {"payOnComplete": agreement, "brief": brief}
    if sources is not None:
        requirement["sources"] = sources
    job_id = create_job({
        "providerAddress": provider,
        "evaluatorAddress": evaluator,
        "expiredAt": expired_at,
        "description": (
            "Pay on Complete: independent Tribunl verdict against "
            "checklist %s (%s) decides release. Complete releases "
            "escrow, reject refunds under ACP rules."
            % (checklist, agreement["checklistHash"])),
    })
    if send_requirement is not None:
        send_requirement(job_id, requirement)
    return {"jobId": job_id, "agreement": agreement,
            "requirement": requirement}


def submit_acp_deliverable(session, agreement, deliverable):
    """Provider helper: submit the deliverable bound to the
    agreement. session.submit(str) is signed by your wallet."""
    if not (deliverable or "").strip():
        raise ValueError("deliverable is required")
    deliverable_hash = _hash(deliverable)
    session.submit(json.dumps({
        "payOnComplete": {
            "version": "0.1",
            "checklistHash": agreement["checklistHash"],
            "deliverableHash": deliverable_hash,
            "idempotencyKey": agreement["idempotencyKey"],
        },
        "deliverable": deliverable,
    }))
    return {"deliverableHash": deliverable_hash}


class InMemoryAcpActionStore:
    """Dedupe store: one terminal action per job and deliverable."""

    def __init__(self):
        self._map = {}

    def get(self, key):
        return self._map.get(key)

    def set(self, key, result):
        self._map[key] = result


class AcpEvaluatorResult:
    def __init__(self, state, reason, job_id, deliverable_hash,
                 receipt, judge_result, settle=None):
        self.kind = "pay-on-complete-acp"
        self.state = state
        self.reason = reason
        self.job_id = job_id
        self.deliverable_hash = deliverable_hash
        self.receipt = receipt
        self.judge_result = judge_result
        self._settle = settle

    def finalize(self, appeal_waived=False):
        """Run the pending terminal action when final.
        Never re-judges."""
        if self.state != "pending-finality" or self._settle is None:
            return self
        return self._settle(appeal_waived)


def _verdict_reason(judge_result):
    receipt = judge_result.receipt
    parts = ["Tribunl verdict: %s" % (receipt.get("verdict") or "none"),
             ("checklist %s %s" % (receipt.get("checklistId"),
                                   receipt.get("checklistHash") or "")
              ).strip()]
    if receipt.get("leaf"):
        parts.append("leaf %s" % receipt["leaf"])
    if receipt.get("receiptUrl"):
        parts.append("receipt %s" % receipt["receiptUrl"])
    failed = receipt.get("failedChecks") or []
    if failed:
        parts.append("failed: %s" % ", ".join(
            str(c.get("id", "check")) for c in failed))
    return ". ".join(parts)


def evaluate_acp_job(judge, session, job, agreement, brief,
                     deliverable, job_value_usd, sources=None,
                     appeal_waived=False, store=None, now=None):
    """Evaluator helper: verify binding, judge, then complete
    or reject the ACP job only when the signed verdict is
    final. Every failure holds with a named reason and no
    terminal action. judge is a TribunlClient; session has
    complete(reason) and reject(reason), signed by your wallet.
    job is a snapshot dict: jobId, provider, evaluator,
    amountAtomic, asset, network, status.
    """
    job_id = job["jobId"]
    deliverable_hash = _hash(deliverable or "")
    store_key = "%s:%s" % (job_id, deliverable_hash)

    def held(reason):
        return AcpEvaluatorResult("held", reason, job_id,
                                  deliverable_hash, None, None)

    if store is not None:
        prior = store.get(store_key)
        if prior is not None:
            return prior
        if store.get("%s:terminal" % job_id) is not None:
            return held("replay: job already finalized for "
                        "another deliverable")

    mismatches = []
    if (job.get("provider") or "").lower() != agreement["provider"]:
        mismatches.append("provider")
    if (job.get("evaluator") or "").lower() != agreement["evaluator"]:
        mismatches.append("evaluator")
    if job.get("amountAtomic") != agreement["amountAtomic"]:
        mismatches.append("amount")
    if (job.get("asset") or "").lower() != agreement["asset"].lower():
        mismatches.append("asset")
    if job.get("network") != agreement["network"]:
        mismatches.append("network")
    if _hash(brief or "") != agreement["briefHash"]:
        mismatches.append("brief")
    if job.get("status") not in ("funded", "submitted"):
        mismatches.append("status:%s" % job.get("status"))
    if not (deliverable or "").strip():
        mismatches.append("deliverable-empty")
    if mismatches:
        return held("binding-mismatch: %s" % ", ".join(mismatches))

    # Judge first with a no-op release: the ACP terminal action
    # runs in settle(), once, with the receipt in hand.
    judge_result = judge.pay_on_complete(
        brief, deliverable, lambda ctx: None,
        job_value_usd=job_value_usd,
        checklist=agreement["checklist"],
        sources=sources,
        finality=agreement["finality"],
        appeal_waived=appeal_waived,
        agreement_id=agreement["idempotencyKey"],
        idempotency_key="%s:%s" % (agreement["idempotencyKey"], job_id),
        rail="acp",
        rail_job_id=job_id,
        seller=agreement["provider"],
        now=now,
    )

    def now_seconds():
        if now is None:
            return time.time()
        value = now()
        if isinstance(value, datetime):
            return value.timestamp()
        return float(value)

    deadline_raw = judge_result.receipt.get("appealDeadline")
    deadline = None
    if deadline_raw:
        deadline = datetime.fromisoformat(
            deadline_raw.replace("Z", "+00:00")).timestamp()
    is_final = (agreement["finality"] == "immediate" or appeal_waived
                or deadline is None or now_seconds() >= deadline)
    action_done = []

    def finish(state, reason):
        result = AcpEvaluatorResult(
            state, reason, job_id, deliverable_hash,
            judge_result.receipt, judge_result, settle=settle)
        if store is not None and state in ("completed", "rejected"):
            store.set(store_key, result)
            store.set("%s:terminal" % job_id, result)
        return result

    def settle(waived):
        verdict = judge_result.receipt.get("verdict")
        if verdict == "complete":
            ready = judge_result.state == "released"
            if judge_result.state == "pending-finality":
                finalized = judge_result.finalize(
                    appeal_waived=bool(waived))
                ready = finalized.state == "released"
                if not ready:
                    return finish("pending-finality",
                                  "appeal-window-open")
            if not ready:
                return finish("held",
                              judge_result.receipt.get("reason")
                              or "held")
            if action_done:
                return finish("completed", None)
            try:
                session.complete(_verdict_reason(judge_result))
                action_done.append(True)
            except Exception as exc:  # caller rail failure
                return finish("action-failed", str(exc))
            return finish("completed", None)
        if verdict == "reject":
            if not (is_final or waived):
                return finish("pending-finality", "appeal-window-open")
            if action_done:
                return finish("rejected", None)
            try:
                session.reject(_verdict_reason(judge_result))
                action_done.append(True)
            except Exception as exc:
                return finish("action-failed", str(exc))
            return finish("rejected", None)
        return finish("held",
                      judge_result.receipt.get("reason") or "no-verdict")

    return settle(appeal_waived)
