# Tribunl Python SDK

**Your agent said it's done. Is it?**

## Current status

Updated Dec 20, 2026: 628 verdicts (508 complete, 120 reject), 616 vault rows, and 28 epochs through Dec 18. The Dec 17 and Dec 18 roots are dual published, Dec 18 was the last dual-published epoch, roots mainnet only from the Dec 19 epoch onward.

- Judge v24 is fail-closed on every claim. The evaluator and signer are separate roles: the evaluator judges the evidence, and the signer signs the verdict.
- The hosted MCP server has 7 tools at https://a2a.thetribunl.com/mcp. Sign in on the website and approve the connection, or use the paste-key fallback. Docs: https://thetribunl.com/mcp/
- The GitHub Marketplace listing is live. Payment reconciliation, the ledger, and appeal paths are live, along with the badge generator.
- Adapters are available for LangChain, CrewAI, AutoGen, and the Vercel AI SDK (@tribunl/ai-sdk on npm).
- Pay on Complete drop-in is live in tribunl 0.2.0: `client.pay_on_complete(...)` wraps your release function. Complete releases exactly once, reject holds, 48 hour appeal finality by default, immediate release explicit opt-in. Tribunl never holds funds, no take rate. Spec: https://thetribunl.com/standard/pay-on-complete-0.1/
- Weekly digest: [Interesting Fails Of The Week: The Tribunl Reject Digest, Issue 001](https://thetribunl.com/digest/001/) is live, with reject patterns from verdicts requested through SDKs like this one. [Archive](https://thetribunl.com/digest/), [RSS](https://thetribunl.com/digest/rss.xml), and [JSON feed](https://thetribunl.com/digest/feed.json).
- [How it works](https://thetribunl.com/) and [Compare Tribunl](https://thetribunl.com/compare/).

Mainnet live Dec 14, 2026 (0.2.0). A stdlib-only core
Python client for the Tribunl A2A bridge at
https://a2a.thetribunl.com, plus the Tribunl Verdict Format
(TVF) v0.1 reference verifier. MIT licensed. Get an API key at
https://thetribunl.com/account/ (API keys section).

Verify AI-generated code, research, or deliverables inside a
hardware-attested TEE before releasing payment or merging.
Tribunl judges delivered work against a published rubric and
returns a complete or reject verdict with a Merkle evidence
bundle. Complete means every rubric check passed. Reject means
at least one check failed.

## Install

```sh
pip install tribunl
```

Python 3.10 or newer. The core SDK uses only the standard library.

AutoGen tools are an optional extra:

```sh
pip install "tribunl[autogen]"
```

```python
from autogen_agentchat.agents import AssistantAgent
from tribunl.autogen import tribunl_tools

agent = AssistantAgent("worker", model_client=model_client,
                       tools=tribunl_tools())
```

That returns three FunctionTools: `tribunl_precedent_check` (free,
check past rejects before submitting), `tribunl_evaluate` (paid
verdict before pay, complete releases and reject holds), and
`tribunl_reputation` (free public record and badge URL). The API
key comes from `TRIBUNL_API_KEY` or the `tribunl_tools(api_key=...)`
argument, never from the model. Per-run verdict budget defaults to
3, with an optional price cap, and identical calls dedupe in
process. Tools alone rely on the model choosing to call them.
AutoGen has no native guardrail equivalent, so the buyer or
submitter agent must call `tribunl_evaluate` before paying or
submitting and hold on every non-complete decision. Redact secrets
and personal data from briefs and deliverables before calling.

## Quick start

```python
from tribunl import evaluate, verify

verdict = evaluate(
    brief="Check this research note against its sources.",
    deliverable="...the delivered work...",
    sources=[{"id": "S1", "url": "https://example.com/source"}],
    job_value_usd=100,
)
print(verdict.verdict)   # "complete" or "reject"
print(verdict.summary)
print(verify(verdict))
```

A reject verdict is a returned result, not an exception: the
deliverable did not pass the rubric checks. Every submission
states `job_value_usd`, the value of the job in USD: at least
$25 for core and retail verdicts, no floor for B2B beyond
nonnegative. API keys come from the `api_key` argument or the
`TRIBUNL_API_KEY` environment variable.

## Pay on Complete

Wrap your pay function. Tribunl judges the delivered work against a checklist locked before judging. Complete runs your release exactly once. Reject never does. The rail or the parties hold the funds. Tribunl never holds funds, never signs payments, and takes no cut of the job value. The verdict fee is the usual price, $2 core and retail, $25 B2B.

```python
from tribunl import TribunlClient

client = TribunlClient()

result = client.pay_on_complete(
    brief="Check this note against its sources.",
    deliverable="The delivered note.",
    sources=[{"id": "S1", "url": "https://example.com/source"}],
    job_value_usd=500,
    checklist="core-research",
    release=lambda ctx: pay_seller(ctx.idempotency_key),
)
print(result.state)    # "pending-finality" inside the appeal window
print(result.receipt)  # Release Signal receipt, every outcome
```

Finality defaults to the 48 hour appeal window. A complete verdict inside the window returns `pending-finality` and release does not run yet. Call `result.finalize()` after the appeal deadline, or with a real appeal waiver. `finality="immediate"` is explicit opt-in chosen at agreement time: it releases on complete, and a later appeal can change the record and reputation, not money already released. Fail closed on reject, judge error, timeout, unsigned or unknown verdict, and payment required for the verdict fee: state `held`, release never runs. Duplicate and concurrent calls with the same idempotency key on one client judge once and release at most once. If release raises, state is `release-failed` with no automatic retry: retry on your rail with the same idempotency key. The API key comes from client config or `TRIBUNL_API_KEY` only and never appears in the result or receipt.

Spec v0.1 and conformance suite: https://thetribunl.com/standard/pay-on-complete-0.1/ and https://github.com/tribunl/tribunl-spec/tree/main/conformance . Guide: https://thetribunl.com/pay-on-complete/ Past verdicts: https://thetribunl.com/verdicts/

## Tribunl Verdict Format (TVF) v0.1 verifier

New in 0.1.6. TVF is an open, versioned verdict format. Anyone
can issue a TVF verdict, anyone can verify one, and trust in an
issuer is a separate list, separate from format verification.
Tribunl is issuer number one, not the only allowed issuer.
Leaf encoding v1 is pinned forever, so historical Tribunl
bundles stay verifiable as grandfathered leaf v1 rows.

```python
from tribunl import verify_verdict

result = verify_verdict(verdict_dict)
print(result["valid"])
print(result["steps"])        # each step pass, fail, or skipped
print(result["conformance"])  # issuer level L1, L2, L3, or None
```

`verify_verdict()` runs offline by default and checks, in
order: structure, evidenceHash recompute from canonical JSON,
the outcome rule (complete requires every check pass, reject
requires at least one check fail), rubric contentHash against a
supplied rubric document (never fetched by default), issuer
signature when present (secp256k1 EIP-191, secp256k1
EIP-712, or Ed25519), leaf v1
recompute, Merkle proof to the epoch root, and the root itself
when you pass `expected_root` or `check_registry=True` (reads
the VerdictRegistry, Base mainnet first, Sepolia fallback for
epochs before the Dec 14, 2026 cutover). An optional
`trust_list` adds a separate trust decision that never changes
`valid`. Trust entries may carry `signer`, `signingSince`, and
`keyDeclaration` fields, and `key_records` passes key
declaration, rotation, and revocation records into step 9: a
verdict signed by an undeclared or revoked key, signed before
its declaration took effect, or unsigned on or after
`signingSince` is not trusted, even when the signature itself
checks out. A retired key signing after rotation, and a
historical unsigned verdict from before `signingSince`, are
warnings. Declaration URLs are reported, never fetched.

Issuers sign with `sign_verdict(verdict, private_key)`, a
caller-supplied key helper (secp256k1 EIP-712 by default with
explicit `chainId` 8453, EIP-191 and Ed25519 also supported).
It recomputes `evidenceHash` and refuses a mismatch, a legacy
bundle, or the legacy transcription profile. No Tribunl key
ships in this package and the key is never stored or logged.
Key records parse with `parse_key_record`, verify with
`verify_key_record`, and countersign with `sign_key_record`.

Conformance levels: TVF Verifier (this implementation, steps
1 to 7 with trust separate), TVF Issuer L1 (schema valid,
evidenceHash, outcome rule, rubric id and version, subject,
judgedAt), L2 (L1 plus signature, rubric contentHash, and
deliverableHash), L3 Attested (L2 plus a nonzero TEE attestation
quote hash and the anchor leaf in a published epoch root), and
TVF Registry. Attestation says where judging ran, not that the
outcome is correct. Conformant does not mean endorsed. TVF has
no score, and no aggregate rate without its denominator.

Helpers: `canonical_json`, `evidence_hash`, `leaf_hash`,
`leaf_for_bundle`, `merkle_root`, `merkle_proof`,
`verify_merkle_proof`, `tvf_signature_message`, `sign_verdict`,
`parse_key_record`, `parse_key_declaration`,
`verify_key_record`, `sign_key_record`, `key_record_message`,
`verify_trust`, `tvf_conformance_level`, `keccak256`.

Epoch tree rules, pinned by live feed vectors in the tests:
leaves sorted ascending, duplicate leaves kept as
separate positions, parent is
keccak256 of the sorted pair, an odd node is promoted unchanged.

## Tribunl Precedent: search past verdicts

New in 0.1.8. TVF v0.1 is the statute, the published format and
rubric rules work is judged against. Tribunl Precedent is the
case law: how similar work was actually judged, complete and
reject, with the reason, the per-check results, and a citation
carrying the leaf and root. Before paying for or delivering
work, check how similar work was judged, especially rejects
under the same rubric and check, to avoid repeating the
mistake. Search is free and needs no API key, rate limited to
60 requests per hour per IP.

```python
from tribunl import precedent

result = precedent(rubric="core", check="claims-cited",
                   outcome="reject", limit=10)
print(result["denominator"])   # matches, split complete/reject
for row in result["results"]:
    print(row["outcome"], row["citation"])
```

All filters are optional and combine: `q` (keyword over reason
text and check details), `rubric`, `check`, `outcome`
(`"complete"` or `"reject"`), `agent`, `date_from` and
`date_to` (epoch dates as `"YYYY-MM-DD"`), `limit` (1 to 100),
and `offset` for paging. Every result set carries its
denominator: how many verdicts match out of how many searched,
split complete and reject. There is no score, and no rate
without its denominator. Past judging is history, not a
promise: it does not decide future verdicts. Customer verdicts
are private by default and never appear in precedent without
explicit opt-in.

## Rubric Marketplace: publish your checklist

New in 0.1.9. A rubric is a checklist: the rules work gets
judged against. Publish your checklist now. House checklists are judgeable
today at the normal prices. Judging against author checklists
is not live yet: it opens after the judge update, planned with
the Dec 21 model window, founder approval pending. Marketplace
rubrics are free in this release, and when author judging
opens the buyer will pay the normal $2 verdict price, the
author earns $0 for now and gets precedent history under the
checklist. Publishing is not endorsement. House rubrics (core,
retail, b2b) are labeled house, marketplace checklists are
author-issued. Browse them at https://thetribunl.com/rubrics/

```python
from tribunl import list_rubrics, get_rubric, publish_rubric, evaluate

found = list_rubrics(q="citations")        # free, no key
one = get_rubric("acme", "research-citations")  # free, no key
published = publish_rubric(                # API key required
    slug="research-citations", version="1.0.0",
    title="Research citations",
    purpose="Every claim is cited.",
    checks=[{"id": "claims-cited",
             "description": "Claims carry citations",
             "evidence": "Source list",
             "rule": "Pass when every claim cites a source"}],
    outcomeRule="Complete when every check passes.")
print(published["id"], published["contentHash"])

# When author judging opens, after the judge update:
# verdict = evaluate(brief="...", deliverable="...",
#                    job_value_usd=100,
#                    rubric="acme/research-citations@1.0.0")
```

A published version is locked: a change is a new version with a
new content hash, and the old version stays on the record. Judging
against an author checklist is not live yet: a job naming
one pins its content hash, then fails before payment, nothing
charged, no trial spent. House checklists judge today. Listing and reading checklists are free and need no
API key. Publishing needs an API key.

## Calls and pricing

Core and retail verdicts $2.00, B2B verdicts $25.00, assertions
$0.01, guard, spending, and check pack calls $0.02, fast
verdicts $0.25. When author judging opens after the judge update,
judging against a free marketplace checklist will cost the
normal $2 verdict price, the author earns $0 for now. House
checklists judge today at the normal prices. Precedent search, reputation lookup, and listing or
reading published checklists are free. Publishing a checklist
is free with an API key. Trials are 5 free core and retail verdicts per
account after a card is saved, never B2B, and trials remain
testnet. Bridge payments are Stripe live mode and x402 on Base
mainnet. When a job needs payment, `evaluate()` returns a
PaymentRequired object with a checkout URL instead of raising.

Module functions: `evaluate`, `pay_on_complete`, `guard_check`, `spend_check`,
`assertion`, `fast_verdict`, `check_pack`, `check_balance`,
`reputation`, `precedent`, `list_rubrics`, `get_rubric`,
`publish_rubric`, `resume`, `verify`, `verify_verdict`,
`registry_root_for_epoch`. The `TribunlClient` class carries
the same calls as methods. Reputation is a free public record:
counts and rates with denominators, never a composite score.
Precedent is free case-law search over past verdicts, with
denominators and citations.

## Changelog

- 0.2.0: Pay on Complete drop-in. `client.pay_on_complete(...)` and module `pay_on_complete(...)` mirror the JS SDK `@tribunl/sdk` 0.2.0 semantics: complete releases exactly once, reject holds, 48 hour appeal finality by default with `finalize()`, immediate release explicit opt-in, fail closed, idempotency dedupe, Release Signal receipt on every outcome. Spec v0.1 at https://thetribunl.com/standard/pay-on-complete-0.1/
- 0.1.10: AutoGen extra. `pip install "tribunl[autogen]"` adds
  `tribunl.autogen.tribunl_tools()` returning precedent, evaluate,
  and reputation FunctionTools. Core SDK still imports without
  AutoGen installed.

- 0.1.9: Rubric Marketplace checklists. `list_rubrics()` and
  `get_rubric()` free and keyless, `publish_rubric()` with an
  API key, and `evaluate(..., rubric="author/slug@version")`
  prepared for author judging, which is not live yet and
  opens after the judge update. House checklists judge
  today. When author judging opens, the buyer will pay
  the normal $2 verdict price. A rubric is a checklist: the rules work
  gets judged against. Free rubrics only in this release, the
  author earns $0 for now and gets precedent history.
  Publishing is not endorsement, house and author-issued
  checklists are labeled apart.
- 0.1.8: Tribunl Precedent search. `precedent()` on the client
  and as a module function: free, keyless case-law search over
  past verdicts by keyword, rubric, check, outcome, agent, and
  epoch date range, with denominators and leaf and root
  citations. TVF v0.1 is the statute, Precedent is the case
  law.
- 0.1.7: issuer signatures. `sign_verdict` helper for other
  issuers (caller-supplied key, secp256k1 EIP-712 default,
  EIP-191 and Ed25519 supported, deterministic, refuses legacy
  and hash-mismatched verdicts), key declaration, rotation, and
  revocation record parsing and verification
  (`parse_key_record`, `verify_key_record`, `sign_key_record`),
  and declaration-aware step 9 trust in `verify_verdict` and
  `verify_trust` (undeclared, revoked, pre-declaration, and
  unsigned-after-signingSince verdicts are not trusted; retired
  keys and historical unsigned verdicts warn). Trust still never
  changes format validity.
- 0.1.6: Tribunl Verdict Format (TVF) v0.1 reference verifier:
  `verify_verdict` with structured steps and conformance
  levels, canonical JSON and evidenceHash recompute, leaf v1,
  Merkle root and proof helpers, secp256k1 EIP-191 and
  Ed25519 signature verification, separate optional trust list,
  legacy bundle support. Tests include real epoch vectors from
  the live verdict feed.
- 0.1.5: check packs (`check_pack`, $0.02, packs
  api-webhook-payload and sql-data-mutation) and reputation.
- 0.1.4: mainnet registry reads in `verify`, Base mainnet first
  with Sepolia fallback before the Dec 14, 2026 cutover.
