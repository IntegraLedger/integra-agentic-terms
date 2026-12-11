---
title: Agreement payments
description: For a payment that is not itself a public proof of H, the buyer's agent approves a small agreement payment that carries H, and transact signs the payment for the resource only after its receipt.
---

This guide is for a developer whose agent pays through a pairing whose payment is not itself a public proof of H. At
the end you know how the agreement payment is chosen, approved, paid and confirmed, what each answer of the agreement
URL does, and how to drive the exchange yourself.

A card charge, a Stripe payment, a Lightning invoice, a checkout in which the buyer signs nothing: these payments do not
put H anywhere public. For such a pairing, the proof of agreement is a second, small payment that does: the
**agreement payment**. The seller names an **agreement URL** in its offer. The agreement payment is a payment like any
other, so the buyer's agent approves it before anything is signed. `transact` then pays it, waits until it is recorded,
and only then signs the payment for the resource. `confirm` and `finish` do none of this; see
[Driving the steps yourself](#driving-the-steps-yourself).

The [pairings reference](../reference/pairings.md) marks each pairing whose payment is not a public proof. In the
protocol package's registry, its data states coverage `none` (`binding.data.coverage === "none"`), and its
`agreementOn` says which agreement it can follow: one on any network, or one on the payment's own network.

## The exchange

```mermaid
sequenceDiagram
    participant Ag as Your agent
    participant G as Buyer gate
    participant S as Seller
    participant A as Agreement URL
    participant W as Your signer
    Ag->>G: transact(offer)
    G->>S: GET the ATR link, compare with H
    G->>A: GET (no payment)
    A-->>G: 402, PAYMENT-REQUIRED for the same H
    G-->>Ag: approve: the agreement payment (nothing signed)
    Ag->>G: transact(offer, { approved })
    G->>S: GET the ATR link, compare with H
    G->>Ag: approver: the agreement payment, act "agreement"
    Ag-->>G: true
    G->>W: sign the approved agreement payment (it carries H)
    W-->>G: signature
    G->>A: GET with PAYMENT-SIGNATURE
    A-->>G: 202, Retry-After (still settling)
    G->>A: the same payment again
    A-->>G: 200, the receipt
    G->>Ag: approver: the payment, act "payment"
    Ag-->>G: true
    G->>W: sign the payment for the resource
```

1. **Compare and check.** The gate fetches and compares the ATR, parses it, holds the option and the request to it, and
   builds the payment for the resource, its summary and its ceiling, as for any pairing. A decline ends here, before
   any agreement is asked or paid: no agreement is paid for a payment the gate would then decline.
2. **Ask.** The gate sends one `GET` to the agreement URL, with no payment, no redirect and a 10-second deadline. This
   request and every paid one ask for `Accept-Encoding: identity`; a `200` or a `402` with any other `Content-Encoding` is
   `agreement-failed`, its body unread.
   - `200`: the agreement URL's word that an agreement is recorded. The body must be the receipt for this H. The gate
     makes no agreement payment and reads none, marks the receipt `unpaid: true` (in Python `unpaid=True`) and goes on to step 7.
   - `202`: another agreement payment for this ATR is settling. The gate declines `agreement-pending` and signs nothing.
   - `402`: the `PAYMENT-REQUIRED` header, padded standard base64 (RFC 4648 section 4) of an x402 document, is the
     agreement's payment request.
   - `402` with no `PAYMENT-REQUIRED` and with MPP agreement challenges for this H (`WWW-Authenticate: Payment`, as
     the protocol package's MPP read finds them): the call returns `AgreementChallenges`, `{ agreementChallenges,
     bytes, h }` (in Python `AgreementChallenges(agreement_challenges, atr_bytes, h)`), the challenges in the seller's
     order, and signs nothing. terms does not send an MPP credential to the agreement URL: your own MPP client pays one
     of them there, and a later call finds the agreement recorded (the `200` above) and pays the charge.
   - anything else: `agreement-failed`.
3. **Choose the option.** The gate reads the request's options in document order and takes the first one your signer
   can pay with one of the agreement pairings you give, at coverage `full` and with an agreement form in its registry
   data (`agreement`), and that the payment's pairing admits by its `agreementOn`: any network, or only the payment's
   own. The agreement pairings are `agreementPairings` in the options of `transact` and `agree` (in Python
   `agreement_pairings=`): the bindings of the x402 pairings the agreement may be paid with, which you import from the
   protocol package's entry points, such as `exactEip3009` from `@integraledger/lcp/x402`. An option's pairing is the
   first of them, in the order given, whose read accepts the request holding only that option. The gate does not read
   the protocol package's `BINDINGS`, so your bundle holds only the pairings you import. `agree` requires them;
   `transact` without them pays no x402 agreement option, and declines `no-payable-option` here. The gate pays an
   agreement only through an x402 pairing, those marked `yes` or `only` under "Pays an agreement" in the
   [pairings reference](../reference/pairings.md); an MPP pairing whose registry data holds an agreement form reads
   `no` there, and is paid as an agreement only by your own MPP client (below). An
   option is payable only if its `maxTimeoutSeconds` is a JSON number with an integral value from 1 to
   2<sup>53</sup> − 1 (`60` and `60.0` are the same value): the gate passes any other over, and declines
   `no-payable-option` when it finds no option it can pay. The request's legal context must advertise the same H:
   another H is `hash-mismatch`, and nothing is signed.
4. **Hand it over for approval.** The call returns `approve`, the agreement payment, and signs nothing:

   | Member | What it is |
   | --- | --- |
   | `url` | The agreement URL. |
   | `option` | The option the gate pays: its `amount` (in the asset's atomic units), `asset`, `payTo` and `network` are the terms the agent approves. |
   | `required` | The agreement URL's payment request, as it served it. |

   Your agent approves it as it approves any payment, or does not. To approve it, call again with `approved` set to
   `approve`, unchanged.
5. **Pay.** With `approved`, the gate first reads its `required` whole, as step 3 reads the agreement URL's request: a
   request the protocol package's read refuses as a whole, for its version, its legal context or agreement URL, or an
   `accepts` that is not a list of at most 32 entries holding an option, is declined `offer-unreadable` with the read's
   code, as the unpaid request declines it, and nothing is fetched or signed. Its `option` must then be one of
   `required.accepts`, compared as the protocol package compares JSON values, by RFC 8785 form: member order does not
   count, and `60.0` is `60`. Any other option is declined `offer-unreadable` with `x402/option-not-in-document`, and
   nothing is fetched or signed. The gate then builds exactly that payment with H and the act `agreement`, holds it to
   its own pairing's ceiling, asks your approver about it with `act` `"agreement"`, and only on `true` hands it to your
   signer (or to `agreementSigner`, where you gave one). It sends it in the `PAYMENT-SIGNATURE` header, with no second
   unpaid request. On a pairing whose agreement has its own single-use value (an EIP-3009 or Permit2 nonce, among
   others), the agreement payment carries that value, the agreement's value of H, where a payment for the resource
   would carry H itself, so the one H cannot be spent as both.
   A signed payment nested past 64 levels, or one JSON cannot write, is declined `signed-not-bound`, "The agreement
   payment is not plain JSON.", and is not sent.
6. **Wait for the receipt.** After a `202`, the gate waits the `Retry-After` seconds (one to nine digits, surrounding
   spaces, tabs, CRs and LFs aside, at least 1; 2 when absent or in any other form, an HTTP-date included) and sends
   **the same payment** again. After a `5xx` or a timeout it does the same after 2 seconds.
   Each paid request has a deadline of the option's `maxTimeoutSeconds` (at most 120) plus 70 seconds; the whole
   exchange ends at `maxTimeoutSeconds` plus 180 seconds, with `agreement-pending`. That bound ends this one attempt
   and nothing else: the payment may settle yet, and a later call without `approved` collects its receipt. Any other
   answer, a redirect included, is `agreement-failed`. Within one call the gate never signs a second agreement
   payment; every call with `approved` signs a new one (see
   [Once the agreement payment is sent](#once-the-agreement-payment-is-sent)). A `200` is the receipt:

```json
{
  "atrHash": "0x8b1e122580ae3f6a8c3d36a24294e1260a87bde70f597279b973e39310072938",
  "agreed": true,
  "network": "eip155:84532",
  "transaction": "0xabababababababababababababababababababababababababababababababab"
}
```

   `atrHash` must be this H, `agreed` must be `true`, and `network` and `transaction` must be strings. Anything else is
   `agreement-failed`, and the payment for the resource is never signed. The receipt is the agreement URL's statement:
   the gate checks its form and that its `atrHash` is H, and does not look up the transaction it names. A receipt
   answered to the first, unpaid request is marked `unpaid: true` (in Python `unpaid=True`): no agreement payment was made or read. The public
   proof is that transaction on `network`, which anyone can read. Where the offer states, in `legalContextAgreement`, a
   transaction other than the receipt's, the payment is declined `agreement-failed` and never signed: the seller would
   not count it. If you sign from `confirm` and `finish`, ask `statesAnotherAgreement(chosen, receipt)` first (in Python
   `states_another_agreement`).

7. **Pay the resource.** Only then does the gate ask your approver about the payment the offer asked for, which it built,
   unsigned, at the comparison, and sign it on `true`. `transact` returns the receipt beside the payment as
   `agreement`.

Every decline after the agreement payment is sent carries it as `moved`: keep it, and call again without `approved` to
learn whether it is recorded (see [Once the agreement payment is sent](#once-the-agreement-payment-is-sent)).

## Ending the exchange

`transact` and `agree` take a `signal`, an `AbortSignal`, in their options. Aborting it ends the agreement exchange at
its next step: a request in flight is abandoned and a wait is cut short.

- Before the agreement payment is sent, the call declines `agreement-failed`. Nothing is sent; the signer may have
  signed it already, and that signature is discarded.
- After it is sent, the call declines `agreement-pending`, with the payment as `moved`.

The signal ends the agreement exchange only. Once the receipt is in hand, the payment for the resource is signed as
usual.

## Once the agreement payment is sent

Once the agreement payment is sent, every decline carries it as `moved`. A decline `agreement-pending` means the
agreement URL has not recorded the payment within this call (a `202`, a `5xx` or a timeout until the exchange's bound),
or your `signal` ended the wait, and it may settle yet: the bound ends that one attempt, and nothing else. A decline
`agreement-failed` means the agreement URL answered the paid request with a redirect, another status, or a `200` that
is not a receipt for H; the payment has left your wallet all the same. Either way, to collect the receipt, call again
without `approved`, at any time and as often as needed, with no clock of your own: while the agreement URL answers the
unpaid request `202`, the gate signs nothing and declines `agreement-pending`, and once it answers `200` with the
receipt, the call goes on. A `402` returns the agreement payment for approval again, and whether to pay a second time
is your agent's decision. Never call again with `approved` for the same agreement: every call with `approved` signs and
sends a new agreement payment.

## Paid after its agreement

A seller may answer first with the agreement alone (the protocol package's profile `legal-context-return.md`): its first
response offers the agreement option and no charge, and each agreement option names, by its `serves`
(`extra.legalContextServes` on x402, the `opaque` member `legalContextServes` of an MPP agreement challenge), the
charges it is for, `<slot>/<i>`, such as `x402/0` or `mpp/1`, the option at that index of the ATR's binding slot: one
name for each binding slot that holds charge options, `x402/<i>` (`accepts`), `mpp/<i>` (`challenges`), `ack/<i>`
(`paymentOptions`), and `acp/<i>`, `ap2/<i>`, `card/<i>` and `ucp/<i>` (`options`). `transact` then:

1. compares and parses the ATR, resolves each served name against its bytes, and holds the buyer's request to its
   request commitment, as for any payment. An agreement option one of whose names is of another slot than the ATR's
   binding slot, or names an index past the options that slot holds, is declined `offer-unreadable` with
   `return/serves-malformed`;
2. for each agreement option in document order and each charge it serves, takes the first charge the pairing reads,
   your account can pay and checks 9 to 11 pass on (its build with H, its summary and its ceiling). Where the slot
   holds the charge without what its read needs, because the seller writes it only when it serves the charge, the
   charge is chosen by the option's own checks and checks 9 to 11 are left to the call that pays it: an
   `x402/exact/lnbtc/payment-hash` option, whose invoice the seller writes after the agreement (the protocol package's
   profile `x402-exact-lnbtc.md`), and every MPP challenge, which the slot holds as issued, without the id and the
   members the seller places when it serves it. On a card or checkout pairing (`card`, `acp`, `ap2`, `ucp` or `ack`),
   given with an x402 or MPP first response, it takes the first served option of the ATR's binding slot that the
   pairing pays for your account, a CAIP-10 account: on `card` the option of the pairing's `scheme`, on `acp` its
   handler option, on `ap2` and `ucp` a checkout (on a booking pairing a booking), on `ack` a payment option on your
   account's network; checks 9 to 11 are left to the call that pays it;
3. pays that agreement option, through the first of your `agreementPairings` whose read accepts it, as soon as your
   approver approves it with `act` `"agreement"`, without returning it to your agent first, and waits for its receipt
   as above. On
   MPP, it follows the agreement URL the agreement challenges carry and reads that resource's one `402`, its
   `PAYMENT-REQUIRED` and every `WWW-Authenticate: Payment` challenge, in the seller's order, and pays an x402
   agreement option there exactly as on x402; where it offers only MPP agreement challenges, it signs nothing and
   returns them, for your own MPP client to pay at the agreement URL;
4. signs no charge, and returns `ToReturn`:

| Member | What it is |
| --- | --- |
| `agreement` | The agreement's receipt, where `transact` paid the agreement; absent (in Python `None`) where it returns MPP agreement challenges. |
| `agreementChallenges` | The agreement resource's MPP agreement challenges, in the seller's order, where it offers no x402 agreement option; else absent. In Python, `agreement_challenges`, `None` when absent. |
| `legalContext` | The `Legal-Context` value the caller sends when it repeats its request: H's LCP string, with `rv`, the return value, where the first response carried one (the profile `legal-context-return.md`, rules 2 and 4). In Python, `legal_context`. |
| `charge` | The charge chosen, `<slot>/<i>`. |
| `bytes` | The ATR's bytes the gate compared. In Python, `atr_bytes`. |
| `h` | Their SHA-256. |

The return value reaches the gate as an input you copy from the first response: `legalContext` (in Python
`legal_context`), its `Legal-Context` header value as received over HTTP, or its
`_meta["com.integraledger.lcp/legal-context"]` over MCP. A value the protocol package's `fromLegalContextHeader`
refuses is declined `offer-unreadable` with its code (`return/header-malformed`), and one whose H is not the ATR's
`hash-mismatch`. Repeat your request with the returned `legalContext`, and call `transact` again with the second
response, which offers the charge: the agreement being recorded, that call pays the charge as any other. A response
that offers no charge the gate can choose is `no-payable-option`.

A card or checkout sale whose agreement the first response offers as an x402 or MPP option is paid by passing the
charge's pairing, such as `card/visa-tap`, to both calls: the first pays the agreement and returns `charge` such as
`card/0`, and the second reads the seller's card document or checkout, which names the agreement URL, and pays the
charge.

## Example

The seller offers an ERC-7710 payment, whose signed form does not carry H, and names an agreement URL beside the link.
The seller builds the agreement URL from a random token, as it builds the link, not from H: unpaid, the agreement URL
answers with a challenge that advertises the link. A delegation signs no end, so the caller raises that pairing's
ceiling to `"no-end"`. The caller pays the agreement with `x402/exact/eip155/eip3009`, the one agreement pairing it
imports. A local stand-in plays the seller and the agreement URL:

```ts
import { transact, type Fetch, type Signature, type Signer, type SigningRequest, type ToSign } from "@integraledger/terms";
import { exactEip3009, exactErc7710 } from "@integraledger/lcp/x402";
import { privateKeyToAccount } from "viem/accounts";

const atr = new TextEncoder().encode(
  '{"atrVersion":"1","id":"0f8fad5b-d9cb-469f-a165-70867728950e","x402":{"z":1.0,"a":"caf\\u00e9"},"seller":{"note":"Café — 30 días ✓"}}',
);
const H = "0x8b1e122580ae3f6a8c3d36a24294e1260a87bde70f597279b973e39310072938";
const link = `https://atr.seller.example/${crypto.randomUUID()}`;
const agreementUrl = `https://api.seller.example/agreement/${crypto.randomUUID()}`;
const option = {
  scheme: "exact",
  network: "eip155:84532",
  asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  payTo: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C",
  maxTimeoutSeconds: 60,
};
const legalContext = { info: { type: "sha256", value: H, legalContextUrl: link }, schema: {} };

// The resource's offer: an ERC-7710 payment, with the agreement URL beside the link.
const offer = {
  x402Version: 2,
  resource: { url: "https://api.seller.example/v1/quote" },
  accepts: [{ ...option, amount: "10000", extra: { name: "USDC", version: "2", assetTransferMethod: "erc7710" } }],
  extensions: {
    legalContext: { ...legalContext, info: { ...legalContext.info, legalContextAgreementUrl: agreementUrl } },
  },
};
// The agreement URL's own payment request: one unit, paid with an EIP-3009 authorization whose nonce is the agreement's
// value of H.
const agreementRequest = {
  x402Version: 2,
  resource: { url: agreementUrl },
  accepts: [{ ...option, amount: "1", extra: { name: "USDC", version: "2" } }],
  extensions: { legalContext },
};

const seen: string[] = [];
const fetch: Fetch = async (url, init) => {
  if (url === link) return new Response(atr);
  if (url !== agreementUrl) return new Response(null, { status: 404 });
  if (init.headers?.["PAYMENT-SIGNATURE"] === undefined) {
    seen.push("agreement URL: 402");
    return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": btoa(JSON.stringify(agreementRequest)) } });
  }
  seen.push("agreement URL: paid, 200");
  return Response.json({ atrHash: H, agreed: true, network: "eip155:84532", transaction: `0x${"ab".repeat(32)}` });
};

// The published Anvil development key. Never use it for real funds.
const wallet = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
const signer: Signer = {
  account: `eip155:84532:${wallet.address}`,
  async sign(request: SigningRequest): Promise<Signature> {
    seen.push(`signer: ${request.kind}`);
    if (request.kind === "eip712") {
      return wallet.signTypedData(request.typedData as Parameters<typeof wallet.signTypedData>[0]);
    }
    if (request.kind === "erc7710") {
      // A delegation from the wallet's own ERC-7710 tooling; placeholder values for this stand-in.
      return { delegationManager: `0x${"11".repeat(20)}`, permissionContext: "0x1234", delegator: wallet.address };
    }
    throw new Error(`unexpected ${request.kind}`);
  },
};

const options = {
  resourceRequest: { method: "GET", target: "/v1/quote", body: new Uint8Array() },
  // Each signing is asked of the approver first: the agreement payment, then the payment for the resource.
  approver: (toSign: ToSign) => {
    seen.push(`approver: ${toSign.act} ${toSign.pairing}, ${toSign.summary.amount} to ${toSign.summary.payees[0]?.account}`);
    return true;
  },
  // A delegation signs no end: admit it for this pairing.
  ceilings: { "x402/exact/eip155/erc7710": "no-end" },
  // The x402 pairings the agreement may be paid with, tried in this order.
  agreementPairings: [exactEip3009],
} as const;

// The first call returns the agreement payment for approval, and signs nothing.
const first = await transact(offer, exactErc7710, signer, fetch, options);
if ("decline" in first) throw new Error(`${first.decline.code}: ${first.decline.detail}`);
if (!("approve" in first)) throw new Error("this pairing pays an agreement first");
const { amount, asset, payTo, network } = first.approve.option;
seen.push(`approve: ${amount} of ${asset} to ${payTo} on ${network}`);

// Your agent approves it like any other payment; the second call carries it back unchanged.
const result = await transact(offer, exactErc7710, signer, fetch, { ...options, approved: first.approve });
if ("decline" in result) throw new Error(`${result.decline.code}: ${result.decline.detail}`);
if ("approve" in result || "charge" in result || "agreementChallenges" in result) {
  throw new Error("the approved agreement payment is paid in this call");
}
console.log(seen.join("\n"));
console.log("receipt for H:", result.agreement?.atrHash === H);
```

```text output
agreement URL: 402
approve: 1 of 0x036CbD53842c5426634e7929541eC2318f3dCF7e to 0x209693Bc6afc0C5328bA36FaF03C514EF312287C on eip155:84532
approver: agreement x402/exact/eip155/eip3009, 1 to 0x209693Bc6afc0C5328bA36FaF03C514EF312287C
signer: eip712
agreement URL: paid, 200
approver: payment x402/exact/eip155/erc7710, 10000 to 0x209693Bc6afc0C5328bA36FaF03C514EF312287C
signer: erc7710
receipt for H: true
```

The first call asked the agreement URL for its payment request and returned it, with no approver or signer call. The
second call asked the approver about the agreement payment, signed it (EIP-712, carrying the agreement's value of H),
and asked about and requested the ERC-7710 delegation only after the receipt.

## Driving the steps yourself

`agree(bytes, url, signer, fetch, { agreementPairings, approved, inputs, ceilings, signal, chosen, charge })` runs
steps 2 to 6 without step 5's approval, for an agent that confirms with `confirm` and finishes with `finish`.
`agreementPairings` is required: the x402 pairings the agreement may be paid with, as in step 3. It holds the
agreement payment to its own pairing's ceiling, `ceilings` raising it, and hands a wallet that picks its expiry the
latest deadline it may sign, as step 5 does, and calls no approver: showing the agreement payment before it is approved
is then your step. Use `transact` where you want the gate to ask your approver too. `confirm` and `finish` neither pay
nor check the agreement; only `transact` and `agree` do. When `chosen.agreement` is set, the pairing's payment is not
itself a public proof of H: do not sign yet. Call
`agree(bytes, chosen.agreement, signer, fetch, { agreementPairings, chosen, charge: binding })`, have your agent
approve the `approve` it returns, call `agree` again with `{ agreementPairings, approved, chosen, charge: binding }`,
and sign `request` only with its `receipt` in hand. Given `chosen`, the charge the agreement is for, exactly as
`confirm` returned it, and `charge`, the binding you passed `confirm`, which is given with `chosen` and only with it,
`agree` pays only an agreement option that charge's pairing admits by its `agreementOn`:

1. `confirm` returns `chosen.agreement`, the URL, beside the request. Do not sign the request yet.
2. Call `agree` with `confirmed.bytes`, that URL, your signer, your agreement pairings, and `chosen` with its binding
   as `charge`. It returns `{ approve, bytes, h }` and signs nothing, or `{ receipt }`, its `unpaid` `true`, where the
   agreement URL answers the unpaid request with a receipt, or, where the agreement URL offers only MPP agreement
   challenges, `{ agreementChallenges, bytes, h }`, signing nothing, for your own MPP client to pay there.
3. Once your agent approves it, call `agree` again with `approved: approve`. It returns `{ receipt }`.
4. Only with the receipt in hand, sign `confirmed.request` and call `finish`. `finish` takes no receipt: it completes
   the payment whether or not the agreement is paid.

For `x402/batch-settlement/cloudflare`, `confirm` returns `request: null`, but its build is the payment: `transact`
returns it as `signed`, and after `confirm` you get it with `finish(bytes, chosen, null, binding)`, once the receipt is
in hand.

To pay the agreement without `agree`, request `chosen.agreement` yourself: it answers `402` with an x402 payment
request. Call `confirm` on that payment request with `act: "agreement"` (in Python `act="agreement"`), through the x402
pairing of the option you pay, and `finish` with the same `act`. The request `confirm` returns is then the agreement
payment, built as `agree` builds it: on a pairing whose agreement has its own single-use value, such as
`x402/exact/eip155/eip3009`, it carries that value in place of H. A pairing whose payment cannot be an agreement is
declined `no-payable-option`, and the option and `resourceRequest` are not held to the ATR's binding slot, which lists
the charge's options. Check that the `h` `confirm` returns is the H of the charge, sign, send the payment `finish`
returns to the agreement URL until it answers `200` with the receipt, and keep it: `check(bytes, payment, binding,
undefined, "agreement")` (in Python `check(atr_bytes, payment, binding, act="agreement")`) reads H from it.

The MCP tools keep the same order: `atr_confirm` returns no `request` until you pass a `receipt` for H, and `atr_agree`
returns the agreement payment to approve before it signs anything, or the agreement resource's MPP agreement challenges
as `agreementChallenges`, signing nothing. As with `transact`, the receipt is the agreement
URL's statement: `atr_confirm` checks its form and that its `atrHash` is H, and does not look up the transaction it
names.

## When the offer names no agreement URL

A pairing whose payment is not a public proof, in an offer with no agreement URL, is declined with
`agreement-not-offered` right after the comparison. Nothing is signed.
