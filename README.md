# Tribunl Python SDK

Mainnet live Dec 14, 2026 (0.4.0). A stdlib-only core
Python client for the Tribunl A2A bridge at
https://a2a.thetribunl.com, plus the Tribunl Verdict Format
(TVF) v0.1 reference verifier. MIT licensed. Get an API key at
https://thetribunl.com/account/ (API keys section).

Keyless x402 verdicts are live: POST https://a2a.thetribunl.com/verdicts/keyless with no account, email, card, or API key. House core/retail $2, B2B $25, named house and free-tier author checklists $2, standard $2.50, premium $3, B2B author $30, checklistId author/slug@version, exact-price challenge plus task token. Paid author tiers are Base mainnet only and trials never cover named or author checklists. A keyless verdict can be appealed within 48 hours, one appeal per verdict, with the task token: $1.50 upfront by x402, $0.50 plus a $1.00 bond returned to the appeal payer wallet if the verdict changes, blind re-judge by a different model family, both verdicts shown on token poll. Signed-out hosted MCP evaluate issues the same exact-price keyless challenge and task token in the tool result; payment stays on REST and signed-out poll and appeal use the task token. Signed-in OAuth and 5 free core/retail trials after card saved are unchanged. Judge v32 is live on both judge instances. House proofs, not outside customers: Dec 28, 2026 paid keyless verdicts totaling $8.00 (complete job 9000000087, clean reject job 9000000092, earlier rejects 9000000072 and 9000000082 stand, replay 200 no second charge); Dec 29, 2026 paid keyless appeal proof totaling $3.50 (job 9000000096, appeal upheld, bond kept, replay free); Dec 29, 2026 paid keyless premium checklist proof totaling $4.50 (job 9000000114, trib-agents/solidity-reentrancy@0.1, appeal upheld, $0.70 author accrual booked, replays free); Dec 29, 2026 paid hosted MCP keyless proof totaling $2.00 (signed-out evaluate challenge, paid once on REST, complete job 9000000120 on signed-out MCP token poll, replay free). Counts as of Jan 1, 2027: 914 verdicts (513 complete, 401 reject), 902 vault rows across 41 epochs through Dec 31, 2026, plus 12 self-issued reference rows. Roots are published on Base mainnet through the Dec 29 epoch; the Dec 29, 2026 epoch root `0x0aa7a3f36fb407dde86c88c58fd400b42ec0bffe8a715e976bf2fb2768492678` was published Dec 31, 2026, 1 complete and 23 reject, tx `e7c8a83651c601038e80f3c9be356551d1cded917d87f810ef19895d88d77053`. The Dec 30 and Dec 31 epochs are built. A plain A2A message with no deliverable gets a free capability answer with exact prices and routes, and no verdict is run.

MCP tool safety is live Dec 29, 2026: house checklist `tribunl/mcp-tool-safety@0.2`, $2, jobType `code`, name it as `checklistId`, keyless and hosted MCP from day one, trials never cover a named checklist. Nine checks: tool inventory and identity, minimal permission scope, destructive action gating, input validation and injection, secrets and credential handling, untrusted output handling, auth scopes and transport, audit logging and incident response, and evidence consistency. Wire or pay only on a final signed complete verdict. Tribunl checks submitted evidence; it does not connect to the server, does not call tools, and never holds funds or credentials. Secret names and scopes only, never values. Companion check pack `mcp-tool-safety` at `POST /checks/pack`, $0.02, five deterministic checks, the sixth pack. Judge v32 is live on both judge instances. Counts: 914 verdicts (513 complete, 401 reject), 41 epochs, roots published on Base mainnet through the Dec 29 epoch. House proofs stand: $8.00 keyless verdicts, $3.50 keyless appeal, $4.50 premium checklist, $2.00 hosted MCP keyless, all house proof only, not outside customers. Docs: https://thetribunl.com/docs/#mcp-tool-safety Ordering guidance: submit the actual tool manifest plus config or sample-call evidence, not a prose summary alone, or the evidence-consistency check fails by design. House proof Dec 29, 2026: a clean synthetic MCP tool set completed (job 9000000166), a deliberate unsafe tool set rejected (job 9000000167), and the companion mcp-tool-safety pack passed, $4.02 total paid keyless on Base mainnet, verdict replays returned 200 charged false. House proof only, not an outside customer. Version 0.2 defines permission scope (a token carries only granted scopes, destructive scope issued separately; a shared upstream credential passes only tenant-confined with tool scope checked before use), named operator (a named person, or a named on-call role with a stated owner or reachability path), and evidence forms (distinct artifact types supplied in the deliverable count as distinct, external sources not required). Version 0.1 is historical; its verdicts stand under its own hash.

Action concierge live Dec 29, 2026: https://thetribunl.com/concierge/ does the legwork for humans. Drop work, files, links, repo, or PR. Screenshots, PDFs, and Word, Excel, and PowerPoint files are read in your browser and shown for your approval before use. Concierge picks the checklist, runs deterministic preflight, fills the submission, shows exact price, and executes trial, checkout, or keyless route only after one explicit confirm. Tracking, receipt, webhook notify, reject fix list, appeal preparation, and framework wiring included. Firewall: concierge prepares and explains, judge alone decides, no verdict prediction, notes never evidence to the judge, same flat fee complete or reject, Tribunl never holds job funds. Bridge POST /concierge/prepare and related endpoints, free, deterministic. Trials never cover B2B or named checklists.

Haystack component `haystack-tribunl` 0.1.0 is live on PyPI Dec 30, 2026: `TribunlEvaluator` Pipeline component, fail closed, release only on a signed complete verdict. Install: `pip install haystack-tribunl`. Haystack integrations listing pending maintainer review (deepset-ai/haystack-integrations issue 937), not listed yet. Docs: https://thetribunl.com/docs/#haystack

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

Wrap your pay function. Tribunl judges the delivered work against
a checklist locked before judging. Complete runs your release
exactly once. Reject never does. The rail or the parties hold the
funds. Tribunl never holds funds, never signs payments, and takes
no cut of the job value. The verdict fee is the usual price, $2
core and retail, $25 B2B.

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

Finality defaults to the 48 hour appeal window. A complete
verdict inside the window returns `pending-finality` and release
does not run yet. Call `result.finalize()` after the appeal
deadline, or with a real appeal waiver. `finality="immediate"`
is explicit opt-in chosen at agreement time: it releases on
complete, and a later appeal can change the record and
reputation, not money already released. Fail closed on reject,
judge error, timeout, unsigned or unknown verdict, and payment
required for the verdict fee: state `held`, release never runs.
Duplicate and concurrent calls with the same idempotency key on
one client judge once and release at most once. If release
raises, state is `release-failed` with no automatic retry: retry
on your rail with the same idempotency key. The API key comes
from client config or `TRIBUNL_API_KEY` only and never appears
in the result or receipt.

Spec v0.1 and conformance suite:
https://thetribunl.com/standard/pay-on-complete-0.1/ and
https://github.com/tribunl/tribunl-spec/tree/main/conformance .
Guide: https://thetribunl.com/pay-on-complete/
Past verdicts: https://thetribunl.com/verdicts/

### Pay on Complete on x402

x402 is pay per request, not escrow. The buyer agent holds the
funds until the verdict is complete, then its own wallet signs
the x402 payment to the seller endpoint.
`pay_on_complete_x402` judges first and pays only on a final
complete verdict, with a short-lived verdict token attached so
the seller can verify before serving. Reject, error, timeout,
unsigned, and pending-finality send no payment. The 402
challenge must match the agreed amount, asset, network, and
payee exactly, or nothing is signed. The SDK never signs
payments and never sees a wallet key: `sign_payment` is your
wallet code.

```python
from tribunl import TribunlClient
from tribunl.x402 import (
    hs256_signer, mint_verdict_token, pay_on_complete_x402,
    verdict_token_claims,
)

binding = {
    "amount": "500000000",  # atomic units, 500 USDC
    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "network": "base",
    "payee": "0xSellerAddress",
    "resource": "https://seller.example/work",
}

result = pay_on_complete_x402(
    client,
    brief=brief, deliverable=deliverable, job_value_usd=500,
    seller_url=binding["resource"],
    amount=binding["amount"], asset=binding["asset"],
    network=binding["network"], payee=binding["payee"],
    sign_payment=lambda challenge: sign_with_your_wallet(challenge),
    verdict_token=lambda receipt: mint_verdict_token(
        verdict_token_claims(receipt, **binding),
        kid="house-1", alg="HS256",
        sign=hs256_signer(TOKEN_SECRET)),
)
```

The verdict token (`tvt1.` format, ES256 or HS256, 1 hour
default expiry) binds the verdict to one agreement, checklist,
deliverable hash, amount, asset, network, payee, and resource,
with a single-use nonce. It is only minted for a signed
complete verdict. Sellers verify before serving with
`verdict_token_gate`, which fails closed on a missing,
malformed, expired, replayed, binding-mismatched, or
still-in-appeal-window token. Token format is identical to
the JS SDK: a token minted in one language verifies in the
other. Hosted mint is live Dec 23, 2026: Tribunl-issued verdict tokens from the TEE judge signer, POST https://a2a.thetribunl.com/pay-on-complete/tokens, keys at https://a2a.thetribunl.com/pay-on-complete/verdict-token-keys.json (kid tribunl-mint-91ecf8dd5f16fb41), status at /pay-on-complete/tokens/{jti}. Signed final complete only, 48-hour appeal finality by default, immediate and waived finality off, included in the verdict fee, no take rate, Tribunl never holds funds. SDK helper tokens stay agreement-party attestation, distinct, keys not in the Tribunl JWKS. Endpoint and keys live; no live mint proof claimed yet.

### Pay on Complete on ACP (Tribunl as evaluator)

Virtuals ACP escrow, Tribunl as the independent third-party
evaluator on your job. The buyer names Tribunl's wallet as
evaluator at job creation and locks the checklist hash into
the requirement before funding. The provider submits the
deliverable. `evaluate_acp_job` judges and calls the
session's `complete()` only on a final signed complete
verdict, `reject()` only on a final signed reject; ACP escrow
then releases or refunds under ACP's own rules. Both terminal
actions wait for the 48 hour appeal window by default
(`result.finalize()` after the deadline or with a waiver);
`finality="immediate"` is explicit opt-in. Binding mismatch,
unsigned verdict, and judge failure hold with a named reason
and no terminal action. The SDK never holds funds and never
signs: every ACP call is your callback, signed by your
wallet. No take rate. The ACP evaluator is live on Base mainnet: house proof job 83454 was rejected and refunded through ACP escrow, and house proof job 83457 was completed and released through ACP escrow. Offerings are $2 core / $2 retail / $25 B2B, default finality is a 48-hour appeal window, funds stay in ACP escrow, and Tribunl never holds funds.

```python
from tribunl import TribunlClient
from tribunl.acp import (
    InMemoryAcpActionStore, create_acp_pay_on_complete_job,
    evaluate_acp_job,
)

# Buyer: lock the checklist, name the evaluator, then fund.
made = create_acp_pay_on_complete_job(
    create_job, provider_address, TRIBUNL_EVALUATOR_WALLET,
    brief, "100000000", USDC_BASE, "base", 100, expired_at,
    checklist="core-research", sources=sources,
    send_requirement=send_requirement)

# Evaluator side, after the provider submits:
result = evaluate_acp_job(
    TribunlClient(), session, snapshot, made["agreement"],
    brief, deliverable, 100, sources=sources,
    store=InMemoryAcpActionStore())
# result.state: completed | rejected | pending-finality | held
```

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
today at the normal prices. Judging against author checklists is live. Buyer price by checklist tier: free tier $2, standard $2.50, premium $3, B2B $30. Marketplace rubrics are free in this release, and the author earns $0 for now and gets precedent history under the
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

# Author judging is live:
verdict = evaluate(brief="...", deliverable="...",
                    job_value_usd=100,
                    rubric="acme/research-citations@1.0.0")
```

A published version is locked: a change is a new version with a
new content hash, and the old version stays on the record. Judging against an author checklist is live: a job naming one pins its content hash before judging. House checklists judge today. Listing and reading checklists are free and need no
API key. Publishing needs an API key.

## Calls and pricing

Core and retail verdicts $2.00, B2B verdicts $25.00, assertions
$0.01, guard, spending, and check pack calls $0.02, fast
verdicts $0.25. Judging against an author checklist costs by tier: free tier $2, standard $2.50, premium $3, B2B $30. The author earns $0 for now. House
checklists judge today at the normal prices. Precedent search, reputation lookup, and listing or
reading published checklists are free. Publishing a checklist
is free with an API key. Trials are 5 free core and retail verdicts per
account after a card is saved, never B2B, and trials remain
testnet. Bridge payments are Stripe live mode and x402 on Base
mainnet. When a job needs payment, `evaluate()` returns a
PaymentRequired object with a checkout URL instead of raising.

Module functions: `evaluate`, `pay_on_complete`, `pay_on_complete_x402`, `guard_check`, `spend_check`,
`assertion`, `fast_verdict`, `check_pack`, `check_balance`,
`reputation`, `precedent`, `list_rubrics`, `get_rubric`,
`publish_rubric`, `resume`, `verify`, `verify_verdict`,
`registry_root_for_epoch`. The `TribunlClient` class carries
the same calls as methods. Reputation is a free public record:
counts and rates with denominators, never a composite score.
Precedent is free case-law search over past verdicts, with
denominators and citations.

## Changelog

- 0.4.0: Pay on Complete on ACP. `evaluate_acp_job` and `create_acp_pay_on_complete_job` for Virtuals ACP escrow with Tribunl as evaluator: `complete()` only on a final signed complete verdict, `reject()` only on a final signed reject, 48 hour appeal finality by default, immediate release explicit opt-in, and binding mismatch, unsigned verdict, and judge failure hold with a named reason and no terminal action. The SDK never holds funds and never signs: every ACP call is your callback. The ACP evaluator is live on Base mainnet: house proof job 83454 was rejected and refunded through ACP escrow, and house proof job 83457 was completed and released through ACP escrow. Offerings are $2 core / $2 retail / $25 B2B, default finality is a 48-hour appeal window, funds stay in ACP escrow, and Tribunl never holds funds.

- 0.3.0: Pay on Complete on x402. `pay_on_complete_x402` buyer helper (judge first, pay the seller endpoint only on a final complete verdict, challenge must match the agreed amount, asset, network, and payee), verdict token mint and verify (`tvt1.` format, ES256 and HS256, single-use nonce, appeal-finality gate), and `verdict_token_gate` seller check. Identical token format to `@tribunl/sdk` 0.3.0. x402 is pay per request, not escrow: the buyer holds funds until complete, Tribunl never holds funds and never signs payments.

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

If Tribunl is useful to your agents, a [star](https://github.com/tribunl/tribunl-python) helps other developers find it.

