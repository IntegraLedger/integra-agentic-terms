# Changelog

Every notable change to `@integraledger/terms`, and to `@integraledger/terms-mcp` and `integraledger-terms`, which are
released with it under the same version. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The packages are at 0.x: a minor release may change the public API. A change that breaks a caller is marked **Breaking**.

## [0.8.1] - 2026-12-12

### Fixed

- The peer dependency `@integraledger/lcp` is `~0.9.1`, 0.9.1 or a later 0.9.x release, and the package is built and
  tested against 0.9.1, whose vectors its tests run. The gate compares an option with the ATR's binding slot as the
  pairing's `unplaced` gives it. lcp 0.9.0's `unplaced` kept the `legalContextAgreement` a seller writes after H on 41
  of the 61 x402 and MPP pairings, so the gate declined `option-not-in-atr` a charge that stated its agreement on any of
  them, `x402/exact/eip155/gateway-batched` and `mpp/charge/usdc/gateway` among them. lcp 0.9.1 leaves it out on every
  x402 and MPP pairing.
- `integraledger-terms` leaves the agreement out on every x402 and MPP pairing too, as lcp 0.9.1 does.

## [0.8.0] - 2026-12-11

This is a breaking release: the peer `@integraledger/lcp` is `~0.9.0`, and a Polkadot payment takes the runtime its
caller read. Each is marked **Breaking** below.

### Added

- `x402/exact/eip155/tempo-settlement`: the buyer pays an option that asks `extra.tempoSettlementBinding` `"nonce-v1"`
  with an EIP-3009 authorization to Tempo's deposit address, its nonce the protocol package's `tempoSettlementNonce` of
  H and the option's `extra.tempoSettlement`. `settled` shows that the payment reached Tempo's deposit address, and
  nothing more.
- An offer may state `legalContextPosition` and, at coverage `none`, `legalContextAgreement`. An option or challenge
  where one is malformed is not paid, and where no other can be the decline's detail is the protocol package's code
  (`x402/issue-position-malformed`, `x402/agreement-malformed`, `mpp/issue-position-malformed`,
  `mpp/agreement-malformed`). The gate reads no ledger for either.
- A charge whose `legalContextAgreement` states another transaction than the agreement receipt `transact` holds is
  declined `agreement-failed` before it is signed. `statesAnotherAgreement(chosen, receipt)` answers the same for a
  caller that signs from `confirm` and `finish`.

### Changed

- **Breaking:** the peer dependency `@integraledger/lcp` is `~0.9.0`, 0.9.0 or a later 0.9.x release; the package is
  built and tested against 0.9.0, and its tests run that release's vectors.
- **Breaking:** `x402/exact/polkadot/lcp-assets-remark` takes the input `runtime`, the value the protocol package's
  `polkadotRuntime(reader, block)` answered, for whose runtime the call is built; without it the payment is declined
  `offer-unreadable` with `polkadot/input-missing`. The `substrate-call` request names that `runtime`, and the type
  `Inputs` admits it.
- The ATR's `mpp` slot is compared with the challenge as the pairing's `unplaced` gives it, so a challenge that states
  its agreement, which the seller writes after the ATR is made, is held by the slot that lists it.
- A buyer's EVM account whose letters mix cases and are not its EIP-55 checksum is declined with
  `eip155/address-checksum`.
- `mpp/subscription/tempo`: a challenge whose `subscriptionExpires` falls in Unix second 0 is refused, as the Python
  gate refuses it.

## [0.7.0] - 2026-12-10

This is a breaking release: the peer `@integraledger/lcp` is `~0.8.0`, a caller passes `agree` and `transact` the
pairings an agreement may be paid with, and `Chosen.choice` is narrower. Each is marked **Breaking** below.

### Added

- `x402/exact/xrpl` and `mpp/charge/xrpl` pay an issued currency, such as USDC on the XRP Ledger, where every such
  payment was declined `summary-missing`. The summary of an `xrpl-tx` `Payment` reads an issued currency's `Amount`,
  `{currency, issuer, value}`, with a `SendMax` equal to it, the most the payer is debited, as the protocol package's
  builds write them: `amount` and the payee's part are its `value`, a decimal, since an issued currency has no base
  unit, written with no fraction that ends in 0; `asset` is `CUR:issuer`, the currency code as the XRP Ledger names it
  (three characters, or for a nonstandard code 40 hex digits in upper case) and the issuer's classic address, so that
  one issuer's currency is never shown as another's. A value the ledger cannot hold exactly (more than 16 significant
  digits, or below 10^-81 or from 10^96), a value with a sign or an exponent, `XRP` as an issued currency's code, a
  `SendMax` that differs from `Amount` or is absent, and an MPT amount give no summary, and are declined
  `summary-missing`. The profile `buyer-gate.md` (rule 13) gives the row.

### Changed

- **Breaking:** the peer dependency `@integraledger/lcp` is `~0.8.0`, 0.8.0 or a later 0.8.x release; the package is
  built and tested against 0.8.0, and its tests run that release's vectors.
- **Breaking:** `agree` and `transact` take the pairings an agreement payment may be paid with from the caller, and read
  no registry of every pairing, so a buyer's bundle holds only the pairings it pays. `agree`'s `options` is required
  and holds `agreementPairings`, the x402 pairings the agreement may be paid with: bindings the caller imports from the
  protocol package's entry points, each of an x402 pairing the gate has a buyer piece for, tried in the order given.
  With `chosen` it holds `charge`, the binding `chosen` was chosen through. `transact`'s options take
  `agreementPairings` too, read where the pairing paid is paid after its agreement or the first response offers the
  agreement first; without it no x402 agreement option is paid: a payment after its agreement is declined
  `no-payable-option`, and a first response offering x402 agreement options `offer-unreadable`. An
  `agreementPairings` that is not such a list, or `chosen` and `charge` not given together for one pairing, is declined
  `no-payable-option` with `<namespace>/input-malformed` before any fetch.
- **Breaking:** `Chosen.choice` is typed `{ readonly [member: string]: Json }`, the JSON object every pairing's choice
  is, its members named by the pairing: an x402 pairing's `accepted` and `required`, an MPP pairing's `challenge`, a
  protocol group's offer, and the values the build takes beside them (was `Json`). `finish` and `transact` take back
  only a `chosen` whose `choice` is such an object.
- The package imports nothing from `@integraledger/lcp`'s root. It takes `servesOf`, `fromLegalContextHeader`,
  `toLegalContextHeader` and the type `LegalContextReturn` from `@integraledger/lcp/legal-context-return`,
  `MAX_JSON_DEPTH` from `@integraledger/lcp/bounds` and the types `Act`, `Binding` and `Presented` from
  `@integraledger/lcp/registry`, entry points that import no pairing, and every other name from the entry point that
  exports it, `@integraledger/lcp/core` among them.
- `agree` states that the bound on the agreement exchange, the paid option's `maxTimeoutSeconds` plus 180 seconds, is
  one attempt and ends nothing: asked again without `approved`, at any time, it signs nothing while the agreement URL
  answers `202` and returns the receipt once it answers `200`. What the gate does is unchanged.

### Documentation

- The pairing tables are generated from `@integraledger/lcp` 0.8.0's registry: `x402/exact/near` and
  `x402/exact/polkadot/lcp-assets-remark` state what their payments prove as 0.8.0 reads them.
- The upgrading guide is removed; the changelogs record each release.

## [0.6.0] - 2026-12-05

### Added

- `within` takes `approver`, its seventh argument, the `Approver` that is shown every build in a held channel other than
  a voucher of that channel.
- `ToSign.act` has a third value, `"close"`, given by `within` alone: the close of a held channel, which moves no new
  money from the payer.

### Changed

- **Breaking:** the peer dependency `@integraledger/lcp` is `~0.7.0`, 0.7.0 or a later 0.7.x release; the package is
  built and tested against 0.7.0.
- `within` signs with no approver only a voucher of the held channel: a build of one request of the form the pairing's
  in-channel build writes for a voucher, naming the held channel, which the profile `buyer-gate.md` (rule 13) lists by
  pairing. Every other build is shown first, on the x402 channels as on the MPP sessions: the approver is asked once,
  with the batch the signer will be handed and its summary, read with the held opening and the signer's account, and
  with `act` `"close"` where the payment is the channel's close. Without an approver, or with any answer but `true`,
  the build is declined `not-approved` and nothing is signed; one with no summary is declined `summary-missing`. Two
  closes are shown so:
  - a Tempo v2 close (`mpp/session/tempo`), which signs after its final voucher
    `CloseAuthorization(bytes32 channelId,uint96 cumulativeAmount)`, the payer's authorization of the close at that
    cumulative amount: its summary names no `amount`, but `maximum`, the most the payee takes, the payee, the asset, the network, the
    deposit, no validity, and `grant` `{closeAuthorization: {escrow, channelId, cumulativeAmount}, restOfDeposit: {to,
    atLeast}}`;
  - the `x402/batch-settlement/solana` refund taken again, which signs the payer's `request_close` before its voucher:
    its summary names no `amount`, but `maximum`, the voucher's amount, the payees, the asset, the network, the deposit,
    and `grant` `{requestClose: {channel}, restOfDeposit: {to, afterSeconds}}`, the payer and the channel's grace
    period, after which the rest of the deposit is returned to the payer.
- `openChannel` starts the hold of an MPP session's opening at the cumulative amount the opening's own voucher signs,
  `payload.cumulativeAmount`, as both `charged` and `signedMax`, so the first `within` voucher adds the next request's
  amount to the opening's.
- `integraledger-terms` (Python) builds and reads the Tempo session as follows: the opening's voucher is signed at the
  challenge's `amount` (a deposit below it is `mpp/input-malformed`, an amount that is not a decimal
  `mpp/request-malformed`); `funding.validBefore` is the challenge's `expires` or the choice's `now` plus 240 seconds,
  whichever is earlier; the voucher and close credentials carry `source`, the payer's DID; a v2 close has a second
  signing request, the `CloseAuthorization`, whose signature the credential carries as `closeSignature`; and an
  `mpp/session/tempo` opening or an `mpp/charge/tempo/split-memo` charge whose transaction a Tempo T14 configurable
  account signed (type `0x05`) is read as from the account the signature names, its owners' approvals not verified;
  both refuse, `tempo/tx-malformed`, a transaction whose `aa_authorization_list` holds an entry signed `0x05` or with
  a keychain signature of type `0x03`. The TypeScript gate builds and reads these pairings through
  `@integraledger/lcp`, which does each of these from 0.7.0, so the two gates agree on these inputs. See the Python
  package's changelog.

### Fixed

- `integraledger-terms` (Python): `x402/exact/algorand`'s `build` writes the fee payer's fee as no more than 5,000
  microAlgos for each transaction of the group, the stock x402 facilitator's cap; `pairings_of` refuses a Tempo `subscription` challenge whose `subscriptionExpires`
  falls in Unix second 0 or before; `parse_challenges` reads several challenges joined into one `WWW-Authenticate`
  value; the EVM builders, the MPP session voucher's escrow and the `x402/exact/eip155/gateway-batched` addresses among
  them, write an address given in capitals in its EIP-55 form; and `x402/exact/tvm`'s `build` signs `valid_until` with
  the stock client's margin below `maxTimeoutSeconds`. The TypeScript gate takes these pairings from
  `@integraledger/lcp`, which has each of these five from 0.7.0, so the two gates agree on these inputs. See the Python
  package's changelog.

## [0.5.3] - 2026-11-20

### Changed

- The peer dependency on `@integraledger/lcp` is `~0.6.3` (was `~0.6.2`): the gate shows the `approve` call 0.6.3's
  v1 Tempo session build hands the wallet before the `open`, and reads `mpp/subscription/solana` in the form 0.6.3
  reads it.

### Fixed

- The gate shows and signs an `x402/batch-settlement/solana` opening: the profile `buyer-gate.md`, rule 13, fills its
  row, the `batch` of the `open` message and the first voucher, which must be for the `open`'s authorized signer, over
  the channel the `open` opens, with no expiry. The summary holds the voucher's amount, split by the `open`'s
  distribution, the deposit and the mint. Such an opening was declined `summary-missing`.
- The summary of a payment channel's `open` on Solana (`x402/upto/solana`, `mpp/session/solana/memo` and the
  `x402/batch-settlement/solana` opening) shows the channel's payee with the rest of the amount where the
  distribution's basis points sum to less than 10,000, as the payment-channels program pays it; a share of 0 points, or
  points that sum past 10,000, gives no summary. An opening with splits, such as an MPP session challenge's `splits`,
  was declined `summary-missing`.
- The gate shows and signs a Masumi lock of `x402/exact/cardano/lock`: its payee is the seller the option's
  `extra.terms.sellerAddress` names, as lcp's reference names it, with the amount, and its `grant` is `{escrow}`,
  `payTo`, the escrow that holds the deposit. Such a lock was declined `summary-missing`.
- The profile `buyer-gate.md`, rule 8, states how a subscription's expiry is held: on `mpp/subscription/tempo` the
  window is the key authorization's `expiry`, the challenge's `subscriptionExpires`, less the gate's clock, and a
  subscription longer than 600 seconds is paid once `ceilings` raises the pairing's ceiling to that window.
- A Masumi lock's summary shows, in its `grant`, every party that can move the locked funds, and when, as the
  `vested_pay` escrow gates each: the seller after `unlockTime`, the buyer's refund after `submitResultTime`, and the
  deployment's admins, each distinct key hash with its weight and the weight required, after
  `externalDisputeUnlockTime`, the canonical deployment's where the option names none.
- The summary of a payment channel's `open` on Solana (`x402/upto/solana`, `mpp/session/solana/memo` and the
  `x402/batch-settlement/solana` opening) holds `closableBy`: the `open`'s payee and its payer, as the payment-channels
  program lets each close.
- `mpp/session/tempo`'s v1 opening shows the currency's `approve(escrow, deposit)` that precedes the escrow's `open`
  in the `tempo-call` request, as `grant.approve`, `{token, spender, amount}`, and has no summary where that `approve`
  names another token or spender than the `open`'s, or more than its deposit. A v1 escrow takes the deposit with
  `transferFrom`, so an `open` sent alone reverts with `InsufficientAllowance()`.
- `mpp/subscription/solana` follows the protocol package's reading of `@solana/pay-kit` 0.13.1's challenge: the guide
  names `planAddress` and `subscriptionProgram`.

## [0.5.2] - 2026-11-20

### Added

- `transact` pays a card or checkout sale whose agreement the first response offers as an x402 or MPP option (lcp
  profile `legal-context-return.md`, rule 6): given the charge's pairing, of `card`, `acp`, `ap2`, `ucp` or `ack`, with
  that response, it pays the agreement for a served option of the ATR's binding slot that the pairing pays for the
  account and returns `ToReturn` with `charge` such as `card/0`; the second call, with the seller's document served
  after the return, pays the charge. Such a response was declined `offer-unreadable`. `vectors/buyer-gate.json` holds
  `serves-card-charge` and `serves-card-unserved`, which both languages run.

### Changed

- The peer dependency on `@integraledger/lcp` is `~0.6.2` (was `~0.6.0`): the gate reads an agreement option's served
  names with 0.6.2's `servesOf`, which reads `<slot>/<i>` for every ATR binding slot that holds charge options:
  `ack/<i>`, `acp/<i>`, `ap2/<i>`, `card/<i>` and `ucp/<i>` beside `x402/<i>` and `mpp/<i>`.
- On the return after an agreement, `transact` resolves each agreement option's served names against the ATR's bytes
  once it has fetched and parsed them (lcp profile `legal-context-return.md`, rule 6): an option naming a slot that is
  not the ATR's binding slot, or an index not below the number of charge options that slot holds, is declined
  `offer-unreadable` with `return/serves-malformed` before any charge is chosen. `vectors/buyer-gate.json` holds a card
  sale's pair, `serves-card` and `serves-not-in-atr`, which both languages run.

## [0.5.1] - 2026-11-18

### Added

- `ceilings` in `agree`'s options (`AgreeOptions`), which raises the agreement payment's pairing's ceiling as
  `transact`'s does.
- `act` in `confirm`'s and `finish`'s options (`ConfirmOptions`, `FinishOptions`): `"payment"`, the default, or
  `"agreement"`, which builds and completes the agreement payment as `agree` does, for a caller that pays the agreement
  by hand. On `x402/exact/eip155/eip3009`, `x402/exact/eip155/permit2`, `x402/exact/casper` and `x402/exact/starknet`
  the agreement payment carries the agreement's own value of H, which a payment built as `"payment"` does not. A pairing
  whose payment cannot be an agreement is declined `no-payable-option`.
- `unpaid` in `AgreementReceipt`: `true` where the agreement URL answered the first, unpaid request with the receipt,
  so that the gate made no agreement payment and read none (the profile's new rule 18). `agree` returns such a receipt
  as `receipt`, and `transact` as `agreement`; it no longer reads as an agreement the gate saw recorded.

### Fixed

- The gate holds the option chosen to the ATR's binding slot on every protocol the profile's rule 6 names, as it did on
  x402 and MPP alone: the `options` of `acp`, `ap2`, `card` and `ucp` and the `paymentOptions` of `ack`. An option the
  slot does not list is declined `option-not-in-atr` before anything is signed. On `card`, whose documents do not show
  the seller's checkout id, a listed option of the pairing's `scheme` holds it. `vectors/buyer-gate.json` holds a
  declining and an accepted case for each of the five.
- `agree` holds the agreement payment to its summary and its own pairing's ceiling before it is signed, as `transact`
  does and the profile's rule 12 states: a request it has no summary for is declined `summary-missing`, one payable
  past the ceiling `past-ceiling` or `no-end`, and a wallet that picks its expiry (Aptos, Cardano, Sui, Polkadot) is
  handed the latest deadline it may sign and held to it. An agreement payment payable longer than 600 seconds is now
  paid only once `ceilings` raises its pairing. `agree` still calls no approver.

### Documentation

- The profile's rule 13 and the pages state why `within` holds a voucher to no summary or ceiling of its own: a voucher
  signs no deadline and pays only from the deposit of its opening, which the gate holds to its summary and ceiling
  before it is signed, and the hold keeps no copy of the opening's request.

## 0.5.0 - 2026-11-18

The gate now checks what the buyer signs before it signs, and asks an approver first. The checks, their order and the
decline each answers are fixed, for both languages, by the profile `profiles/buyer-gate.md`, and its vectors by
`vectors/buyer-gate.json`; both ship in the package.

### Added

- The checks before a signing, each with its decline code: the ATR's bytes parse as one JSON text both languages read
  alike (`atr-malformed`); on x402 and MPP, the option chosen is one the ATR's binding slot lists
  (`option-not-in-atr`), and on x402 the buyer's request is the one its request commitment names
  (`request-mismatch`); the request handed to the signer has a summary (`summary-missing`); the signed payment stays
  payable no longer than its pairing's ceiling (`past-ceiling`, `no-end`); a rail's served floor is given
  (`floor-missing`); and, in `transact`, the approver approves the signing (`not-approved`).
- The approver: `transact` asks the caller's `approver` about each signing, the agreement payment's and each later
  step's among them, with `ToSign`: the act, the pairing, the request and its `Summary` of every authority the signature
  grants (`Payee`, `Validity`, `SigningStep`).
- `resourceRequest`, the request the seller's offer answered, in `transact`'s and `confirm`'s options
  (`ResourceRequest`, the protocol package's `HttpRequest` or `ToolCall`).
- `ceilings` in the options of `transact`, `confirm` and `finish` (`Ceilings`): a pairing's ceiling is 600 seconds
  unless raised, or lifted with `"no-end"`.
- `FLOOR_INPUTS`: the floor inputs of `x402/exact/eip155/gateway-batched` and `mpp/charge/usdc/gateway`.
- The latest deadline handed to a wallet that picks its own expiry (`x402/exact/aptos`, `x402/exact/cardano`,
  `x402/exact/cardano/lock`, `x402/exact/sui`, `x402/exact/polkadot/lcp-assets-remark`), kept as `Chosen.deadline`, and
  the deadline the wallet signed read back before the payment is returned.
- The return after an agreement (the protocol package's profile `legal-context-return.md`): `transact` takes
  `legalContext` and returns `ToReturn` where the seller's first response offers the agreement alone.
- `AgreementChallenges`: where the agreement URL offers only MPP agreement challenges, `transact` and `agree` return
  them, signing nothing, for the caller's own MPP client.
- `chosen` in the options of `transact` and `agree`: `transact` builds the payment `confirm` chose, and `agree` pays only
  an agreement option the charge's pairing admits.
- `check`'s `act`, `"payment"` or `"agreement"`, so a kept agreement payment is confirmed as one.
- `viJson`, the JSON text a Mastercard Verifiable Intent signer signs, and its vectors, `vectors/vi-signer.json`.
- 19 pairings: `ap2/checkout-mandate/x402`, `card/mastercard-agent-pay`, `card/visa-vic`, `mpp/charge/lcp/hedera`,
  `mpp/charge/solana/unsponsored`, `mpp/charge/tempo/split-memo`, `mpp/charge/tempo/split-memo/push`,
  `mpp/session/hedera/stock`, `mpp/session/solana/memo`, `mpp/session/solana/stock`, `mpp/session/xrpl/stock`,
  `mpp/subscription/solana`, `spend-permissions/eip155`, `ucp/checkout/agent-signed`, `x402/exact/cardano/lock`,
  `x402/exact/eip155/gateway-batched`, `x402/exact/lnbtc/payment-hash`, `x402/exact/stellar/precondition` and
  `x402/upto/xrpl`. 77 in all.
- `@integraledger/terms-mcp`: `resourceRequest` on `atr_confirm` and `atr_transact`; the `summary` beside each request
  `atr_confirm` and `atr_finish` return; `legalContext` on `atr_transact`, and `ToReturn` and `agreementChallenges` in
  its results; `act` on `atr_check`; `ceilings` and `floors` options of `createBuyerServer`.
- `integraledger-terms`: the same checks, arguments and results, with Python names (`approver=`, `resource_request=`,
  `ceilings=`, `legal_context=`, `chosen=`, `act=`), `FLOOR_INPUTS` and `vi_json`.

### Changed

- **Breaking.** `transact`'s options are required and must hold `approver` and `resourceRequest`. A call without them is
  declined `no-payable-option` with `<namespace>/input-malformed` before anything is fetched. In Python, `approver=` and
  `resource_request=` are required keywords.
- **Breaking.** `confirm`'s fifth argument is `{ resourceRequest, inputs?, ceilings? }`, `inputs` moving into it. In
  Python, `confirm(…, *, resource_request, inputs=None, ceilings=None)`: `inputs` is keyword-only.
- **Breaking.** Every signed payment through `transact`, `confirm` and `finish` is held to its pairing's ceiling, 600
  seconds unless `ceilings` raises it, and a form that signs no end is declined `no-end`. On the XRP Ledger, Cardano and
  Sui the caller gives `ledgerIndex`, `currentSlot` and `currentEpoch` in `inputs`.
- **Breaking.** `transact` may also return `AgreementChallenges` and `ToReturn`, and `agree` `AgreementChallenges`.
- **Breaking.** `DeclineCode` holds eight more codes: `not-approved`, `atr-malformed`, `option-not-in-atr`,
  `request-mismatch`, `summary-missing`, `past-ceiling`, `no-end` and `floor-missing`.
- **Breaking.** The agreement payment is built and checked as the act `agreement`: on a pairing whose agreement has its
  own single-use value, it carries `agreementValue(H)` where 0.4.x carried H.
- **Breaking.** `@integraledger/terms-mcp`'s `atr_transact` signs nothing on its first call: it returns `approve`,
  `{ agreement?, signings }`, and signs only when called again with that value as `approved`, unchanged.
- `finish` takes `{ ceilings? }`, and returns a later step as `{ next, summary, h }`, held to its summary and its
  ceiling; in Python, `Next(next, summary, h)`.
- `Chosen` holds `deadline` where a wallet picks its expiry (in Python, also `act`).
- The agreement option paid follows the charge's `agreementOn`: any network, or the charge's own.
- The peer dependency on `@integraledger/lcp` is `~0.6.0` (0.4.x: `~0.5.1`), and Node.js `>=24.22.1` (0.4.x: `>=24`).

### Removed

- **Breaking.** The nine pairings the protocol package retired, with their bindings and Python constants:
  `mpp/charge/hedera`, `mpp/charge/stellar`, `mpp/charge/tempo/memo`, `mpp/charge/tempo/push`, `mpp/session/hedera`,
  `mpp/session/solana`, `x402/exact/lnbtc`, `x402/exact/lnbtc/invoice-named` and `x402/exact/stellar`.

Earlier releases are recorded in the repository's history.
