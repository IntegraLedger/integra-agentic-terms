# Changelog

Every notable change to `integraledger-terms`, which is released with `@integraledger/terms` under the same version. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The package is at 0.x: a minor release may
change the public API, so pin the exact version. A change that breaks a caller is marked **Breaking**.

## [0.8.1] - 2026-12-12

### Fixed

- The ATR's binding slot is compared with an x402 option or an MPP challenge without the `legalContextAgreement` a
  seller writes after H, on every x402 and MPP pairing, as `@integraledger/lcp` 0.9.1's `unplaced` gives it. 0.8.0 left
  it out on 20 of the 61, so it declined `option-not-in-atr` a charge that stated its agreement on any of the other 41,
  `x402/exact/eip155/gateway-batched` and `mpp/charge/usdc/gateway` among them.

### Changed

- The package's tests run the vectors of `@integraledger/lcp` 0.9.1.

## [0.8.0] - 2026-12-11

### Added

- `x402/exact/eip155/tempo-settlement` (`X402_EXACT_EIP155_TEMPO_SETTLEMENT`): the buyer pays an option that asks
  `extra.tempoSettlementBinding` `"nonce-v1"` with an EIP-3009 authorization to Tempo's deposit address, its nonce made
  from H and the option's `extra.tempoSettlement`. `settled` shows that the payment reached Tempo's deposit address,
  and nothing more.
- An offer may state `legalContextPosition` and, at coverage `none`, `legalContextAgreement`. An option or challenge
  where one is malformed is not paid, and where no other can be the decline's detail is the protocol package's code
  (`x402/issue-position-malformed`, `x402/agreement-malformed`, `mpp/issue-position-malformed`,
  `mpp/agreement-malformed`). The gate reads no ledger for either.
- A charge whose `legalContextAgreement` states another transaction than the agreement receipt `transact` holds is
  declined `agreement-failed` before it is signed. `states_another_agreement(chosen, receipt)` answers the same for a
  caller that signs from `confirm` and `finish`.

### Changed

- The package builds and reads the forms of `@integraledger/lcp` 0.9.0, and runs that release's vectors.
- The ATR's `mpp` slot is compared with the challenge without the `legalContextAgreement` the seller writes after the
  ATR is made, and an x402 option likewise.
- An EVM address whose letters mix cases and are not its EIP-55 checksum is refused `eip155/address-checksum`, in an
  offer, a payment, a return, a build's input or the buyer's account.
- A Tempo charge whose `methodDetails.feePayer` is `true` names no `mpp/charge/tempo/split-memo/push`.
- A Tempo transaction or key authorization signed by a configurable account (`0x05`), or through an access key by one,
  is read by its owners' approvals reaching its threshold; an expiring nonce that signs no `validBefore` is refused
  `tempo/tx-malformed`; and `mpp/subscription/tempo` writes a secp256k1 signature's `v` as 27 or 28.

## [0.7.0] - 2026-12-10

This is a breaking release: a caller passes `agree` and `transact` the pairings an agreement may be paid with, marked
**Breaking** below.

### Added

- `x402/exact/xrpl` and `mpp/charge/xrpl` pay an issued currency, such as USDC on the XRP Ledger, where every such
  payment was declined `summary-missing`. The summary of an `xrpl-tx` `Payment` reads an issued currency's `Amount`,
  `{currency, issuer, value}`, with a `SendMax` equal to it, the most the payer is debited, as the package's builds
  write them: `amount` and the payee's part are its `value`, a decimal, since an issued currency has no base unit,
  written with no fraction that ends in 0; `asset` is `CUR:issuer`, the currency code as the XRP Ledger names it (three
  characters, or for a nonstandard code 40 hex digits in upper case) and the issuer's classic address, so that one
  issuer's currency is never shown as another's. A value the ledger cannot hold exactly (more than 16 significant
  digits, or below 10^-81 or from 10^96), a value with a sign or an exponent, `XRP` as an issued currency's code, a
  `SendMax` that differs from `Amount` or is absent, and an MPT amount give no summary, and are declined
  `summary-missing`. The TypeScript gate summarises these requests the same way.

### Changed

- The package builds and reads the forms of `@integraledger/lcp` 0.8.0, and runs that release's vectors. The comparison
  of an MPP challenge with the ATR's `mpp` slot reads a member whose `opaque` is an object only where that object is a
  map of strings of at most 8 KiB, as 0.8.0's `issuedDigest` does.
- **Breaking:** `agree` and `transact` take the pairings an agreement payment may be paid with from the caller, and read
  no registry of the package's pairings, as the TypeScript gate does. `agree` takes the keyword `agreement_pairings`,
  required: a list or a tuple of this package's x402 bindings, such as `X402_EXACT_EIP155_EIP3009`, tried in the order
  given; with `chosen` it takes `charge`, the binding `chosen` was chosen through. `transact` takes
  `agreement_pairings=`, read where the pairing paid is paid after its agreement or the first response offers the
  agreement first; without it no x402 agreement option is paid: a payment after its agreement is declined
  `no-payable-option`, and a first response offering x402 agreement options `offer-unreadable`. An
  `agreement_pairings` that is not such a list, or `chosen` and `charge` not given together for one pairing, is
  declined `no-payable-option` with `<namespace>/input-malformed` before any fetch.
- `agree` states that the bound on the agreement exchange, the paid option's `maxTimeoutSeconds` plus 180 seconds, is
  one attempt and ends nothing: asked again without `approved`, at any time, it signs nothing while the agreement URL
  answers `202` and returns the receipt once it answers `200`. What the gate does is unchanged.

### Fixed

- Every MPP binding's `bound`, and `check` through it, reads a credential whose echoed challenge carries `opaque` as the
  object of its members, as mppx 0.6.3's `Credential.serialize` writes it, where it was declined
  `mpp/credential-malformed`: an object of string members of at most 8 KiB as RFC 8785 text is read as the base64url of
  that text, and any other object is `mpp/opaque-malformed`, as `@integraledger/lcp`'s `bound` reads it for the
  TypeScript gate. The protocol package's `mpp-server-checks.json` `opaqueObject` rows hold it.

### Documentation

- The upgrading guide is removed; the changelogs record each release.

## [0.6.0] - 2026-12-05

### Added

- `within` takes `approver=`, the `Approver` that is shown every build in a held channel other than a voucher of that
  channel.
- `ToSign.act` is `Act | Literal["close"]`: `"close"`, given by `within` alone, is the close of a held channel, which
  moves no new money from the payer.

### Changed

- The package builds and reads the forms of `@integraledger/lcp` 0.7.0, and runs that release's vectors.
- `within` signs with no approver only a voucher of the held channel: a build of one request of the form the pairing's
  in-channel build writes for a voucher, naming the held channel, which the profile `buyer-gate.md` (rule 13) lists by
  pairing. Every other build is shown first, on the x402 channels as on the MPP sessions, with the same payload the
  TypeScript gate hands its approver: the batch the signer will be handed, its summary, and `act` `"close"` where the
  payment is the channel's close. Without an approver, or with any answer but `True`, the build is declined
  `not-approved` and nothing is signed; one with no summary is declined `summary-missing`. A Tempo v2 close
  (`mpp/session/tempo`), which also signs a `CloseAuthorization`, and the `x402/batch-settlement/solana` refund taken
  again, which also signs the payer's `request_close`, are shown so: each summary names no `amount`, but `maximum`, and
  a `grant` stating to whom the rest of the deposit is returned (`restOfDeposit`).
- `mpp/session/tempo` builds the session so: the opening's voucher is signed at the challenge's `amount`, the request
  the opening pays (a deposit below the amount is `mpp/input-malformed`, an amount that is not a decimal
  `mpp/request-malformed`); `funding.validBefore` is the challenge's `expires` or the choice's `now` plus 240 seconds,
  whichever is earlier; the voucher and close credentials carry `source`, the payer's DID, the opening transaction's
  sender; and a v2 close is two signing requests, the final voucher and then the `CloseAuthorization`,
  whose signature the credential carries as `closeSignature`.
- `open_channel` starts the hold of an MPP session's opening at the cumulative amount its voucher signs, as `charged`
  and `signedMax`, so the first `within` voucher adds the next request's amount to the opening's.
- An `mpp/session/tempo` opening, and an `mpp/charge/tempo/split-memo` charge, whose transaction a Tempo T14
  configurable account signed (type `0x05`) is read as from the account the signature names, its owners' approvals not
  verified, which a node with T14 active includes (Moderato from 2026-11-24, mainnet from 2026-12-08). The sender of
  a Tempo transaction is a secp256k1 signature's signer, recovered; the address of the key a P256 or WebAuthn signature
  carries; or the account a keychain (`0x04`) or configurable account (`0x05`) signature names. A P256, WebAuthn,
  keychain or configurable account signature is not verified offline. An `mpp/session/tempo` opening whose
  transaction's `aa_authorization_list` holds an entry signed `0x05` is `tempo/tx-malformed`, as is one whose entry is
  a keychain signature of type `0x03`: Tempo's T14 upgrade notes state that the `0x05` signature is not valid in
  authorization lists.
- `mpp/charge/tempo/split-memo` and its push form refuse, `tempo/tx-malformed`, a signed transaction whose
  `aa_authorization_list` holds an entry that is not a list of four items ending in a signature, or one signed with a
  keychain signature of type `0x03` or a configurable account signature (`0x05`), as the `mpp/session/tempo` opening
  does: Tempo's node refuses each such entry.

### Fixed

- `x402/exact/algorand`'s `build` writes the fee payer's fee as the sum the suggested parameters give, but no more than
  5,000 microAlgos for each transaction of the group, the stock x402 facilitator's cap, above which it refuses the
  group `invalid_exact_avm_fee_too_high`. At 18 microAlgos a byte the suggested sum is 10,386.
- `pairings_of` refuses a Tempo `subscription` challenge whose `subscriptionExpires` falls in Unix second 0 or before
  (a fraction of a second dropped), `mpp/request-malformed`: a key authorization expiry of 0 is no expiry on Tempo, and
  draft-tempo-subscription-00 requires an explicit one. A date in Unix second 1 or later is placed.
- `parse_challenges` reads several challenges joined into one `WWW-Authenticate` value, as fetch's `Headers.get`
  returns a 402's lines: at most 8,192 UTF-16 code units per `Payment` challenge, from its scheme to its last
  character, and 65,536 per value, so ten challenges of about 900 characters joined are read.
- `x402/exact/eip155/eip3009`'s `build` writes the authorization's `from` and `to`, and the typed data's addresses, as
  given when lower case and EIP-55 checksummed otherwise, as the stock client writes them: viem refuses an all-capitals
  address, so an option naming its `payTo` or asset in capitals is otherwise a payment the stock facilitator refuses.
  The shared EIP-3009 builders (x402's and MPP's) and the shared Permit2 builder write every address the same way: the
  token, `from`, `to`, the `spender`, the domain's `verifyingContract` and each witness member of type `address`, so
  every EVM pairing built through them writes those addresses in that form.
- Every MPP session voucher (`mpp/session/evm` and `mpp/session/tempo`, and a Tempo v2 close's `CloseAuthorization`,
  which takes the voucher's domain) writes the domain's `verifyingContract`, the challenge's `escrowContract`, in the
  same form, and so does `x402/exact/eip155/gateway-batched`: its domain's `verifyingContract`, and the
  authorization's `from` and `to` in the typed data and in the payment. The Tempo vectors' escrow, `0x4D505…`, is not
  its EIP-55 form, so it is written `0x4d505…`. EIP-712 signs the 20 bytes, so no digest changes.
- `x402/exact/tvm`'s `build` signs the W5 request's `valid_until` as the stock client (`@x402/tvm` 2.30.0 and 2.31.0)
  does: `now` plus `maxTimeoutSeconds` less 5 seconds, or plus half of a `maxTimeoutSeconds` of 10 or less rounded up.
  The stock facilitator refuses a `valid_until` past its own clock plus `maxTimeoutSeconds`
  (`invalid_exact_tvm_payload_valid_until_too_far`), so a buyer whose clock runs ahead of the facilitator's by
  less than that margin is not refused. The signed request, and so its hash, is that of the shorter span for every option.

## [0.5.3] - 2026-11-20

### Changed

- The package builds and reads the forms of `@integraledger/lcp` 0.6.3 (was 0.6.2), whose vectors its tests run.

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
- The `mpp/session/tempo` build's v1 funding carries `approve`, the currency's `approve(escrow, deposit)`, before the
  escrow's `open`, as the protocol package's build writes it; the v1 escrow takes the deposit with `transferFrom`, so an
  `open` sent alone reverts with `InsufficientAllowance()`. The gate shows it as `grant.approve`, `{token, spender,
  amount}`, and has no summary where that `approve` names another token or spender than the `open`'s, or more than its
  deposit.
- `mpp/subscription/solana` reads `@solana/pay-kit` 0.13.1's challenge, as the protocol package does: `methodDetails`
  names the plan as `planAddress` and the program as `subscriptionProgram`, both required, and `splits`, where present,
  is an array of objects each with a finite number `bps` and a key `recipient`. A request with `planId` and no
  `planAddress`, or without `subscriptionProgram`, is `mpp/request-malformed`.
- `mpp/session/xrpl`'s `build_within` names the channel's payer, the opening's `Account`, by `source`,
  `did:pkh:xrpl:{network}:{address}`, on the voucher and the close, on the network the within challenge names, as the
  opening's credential does and as the protocol package's `buildWithin` writes it. The stock `xrpl-mpp-sdk`
  0.1.0-beta.4 channel server refuses a voucher or a close without it ("credential source is required").

## [0.5.2] - 2026-11-20

### Added

- `transact` pays a card or checkout sale whose agreement the first response offers as an x402 or MPP option (lcp
  profile `legal-context-return.md`, rule 6): given the charge's pairing, of `card`, `acp`, `ap2`, `ucp` or `ack`, with
  that response, it pays the agreement for a served option of the ATR's binding slot that the pairing pays for the
  account and returns `ToReturn` with `charge` such as `card/0`; the second call, with the seller's document served
  after the return, pays the charge. Such a response was declined `offer-unreadable`. The shared
  `vectors/buyer-gate.json` holds `serves-card-charge` and `serves-card-unserved`.

### Fixed

- The gate reads an agreement option's served names as `@integraledger/lcp` 0.6.2's `servesOf` does (lcp profile
  `legal-context-return.md`, rule 6): `<slot>/<i>` for every ATR binding slot that holds charge options, `ack/<i>`,
  `acp/<i>`, `ap2/<i>`, `card/<i>` and `ucp/<i>` beside `x402/<i>` and `mpp/<i>`, 1 to 32 distinct names with an index
  from 0 to 31. It read `x402/<i>` and `mpp/<i>` alone, and declined a card or checkout sale's agreement option
  `offer-unreadable`.
- On the return after an agreement, `transact` resolves each served name against the ATR's bytes once it has fetched
  and parsed them: an option naming a slot that is not the ATR's binding slot, or an index not below the number of
  charge options that slot holds, is declined `offer-unreadable` with `return/serves-malformed` before any charge is
  chosen. The shared `vectors/buyer-gate.json` holds a card sale's pair, `serves-card` and `serves-not-in-atr`.

## [0.5.1] - 2026-11-18

### Added

- `ceilings=` in `agree`, which raises the agreement payment's pairing's ceiling as `transact`'s does.
- `act=` in `confirm` and `finish`: `"payment"`, the default, or `"agreement"`, which builds and completes the agreement
  payment as `agree` does, for a caller that pays the agreement by hand; `Confirmed.chosen.act` is then `"agreement"`.
  On `x402/exact/eip155/eip3009`, `x402/exact/eip155/permit2`, `x402/exact/casper` and `x402/exact/starknet` the
  agreement payment carries the agreement's own value of H, which a payment built as `"payment"` does not. A pairing
  whose payment cannot be an agreement is declined `no-payable-option`, and the agreement option and request are not
  held to the ATR's binding slot, which lists the charge's.
- `unpaid` in `AgreementReceipt`: `True` where the agreement URL answered the first, unpaid request with the receipt,
  so that the gate made no agreement payment and read none (the profile's new rule 18), and `False`, the default, where
  it answered the paid request. `agree` returns such a receipt in `Agreed`, and `transact` as `agreement`; it no longer
  reads as an agreement the gate saw recorded.

### Fixed

- The gate holds the option chosen to the ATR's binding slot on every protocol the profile's rule 6 names, as it did on
  x402 and MPP alone: the `options` of `acp`, `ap2`, `card` and `ucp` and the `paymentOptions` of `ack`. An option the
  slot does not list is declined `option-not-in-atr` before anything is signed. On `card`, whose documents do not show
  the seller's checkout id, a listed option of the pairing's `scheme` holds it. The shared `vectors/buyer-gate.json`
  holds a declining and an accepted case for each of the five, which the Python tests run.
- `agree` holds the agreement payment to its summary and its own pairing's ceiling before it is signed, as `transact`
  does and the profile's rule 12 states: a request it has no summary for is declined `summary-missing`, one payable
  past the ceiling `past-ceiling` or `no-end`, and a wallet that picks its expiry (Aptos, Cardano, Sui, Polkadot) is
  handed the latest deadline it may sign and held to it. An agreement payment payable longer than 600 seconds is now
  paid only once `ceilings=` raises its pairing. `agree` still calls no approver.

### Documentation

- The profile's rule 13 and the pages state why `within` holds a voucher to no summary or ceiling of its own: a voucher
  signs no deadline and pays only from the deposit of its opening, which the gate holds to its summary and ceiling
  before it is signed, and the hold keeps no copy of the opening's request.

## 0.5.0 - 2026-11-18

Brings the Python gate to the calls of `@integraledger/terms` 0.5.0, and builds and reads every pairing as
`@integraledger/lcp` 0.6.0 does. Every 0.4.x caller changes something: the entries marked **Breaking** say what.

### Added

- `transact` takes `approver=`, called once for each signing with a `ToSign` (its act, pairing, request, `Summary` and
  `SigningStep`) before the signer is called for it, and signs only on `True`. It also takes `ceilings=`,
  `legal_context=` and `chosen=`.
- `confirm` returns the request with its `summary` (`Confirmed.summary`), every authority signing it grants (terms'
  profile `buyer-gate.md`, rule 13), and takes `ceilings=`. `finish` takes `ceilings=`, and returns a later step with
  its summary (`Next.summary`).
- `check` takes `act`: `"agreement"` for an agreement payment, `"payment"` by default.
- `agree` takes `chosen=`, and then pays only an agreement option the charge's pairing can follow, by its `agreementOn`
  in the protocol package's registry.
- Where the seller's first response offers only the agreement, `transact` pays the agreement and returns `ToReturn`,
  signing no charge (the protocol package's profile `legal-context-return.md`). Where the agreement URL offers only MPP
  agreement challenges, `transact` and `agree` return `AgreementChallenges`, signing nothing.
- Exports: `ToReturn`, `AgreementChallenges`, `ToSign`, `SigningStep`, `Summary`, `Payee`, `Validity`, `Approver`,
  `Ceilings`, `ResourceRequest`, `HttpRequest`, `ToolCall`, `FLOOR_INPUTS` and `vi_json`. `Chosen` gains `act` and
  `deadline`.
- `DeclineCode` gains `not-approved`, `atr-malformed`, `option-not-in-atr`, `request-mismatch`, `summary-missing`,
  `past-ceiling`, `no-end` and `floor-missing`.
- Bindings: `AP2_CHECKOUT_MANDATE_X402`, `CARD_MASTERCARD_AGENT_PAY`, `CARD_VISA_VIC`, `MPP_CHARGE_LCP_HEDERA`,
  `MPP_CHARGE_SOLANA_UNSPONSORED`, `MPP_CHARGE_TEMPO_SPLIT_MEMO`, `MPP_CHARGE_TEMPO_SPLIT_MEMO_PUSH`,
  `MPP_SESSION_HEDERA_STOCK`, `MPP_SESSION_SOLANA_MEMO`, `MPP_SESSION_SOLANA_STOCK`, `MPP_SESSION_XRPL_STOCK`,
  `MPP_SUBSCRIPTION_SOLANA`, `SPEND_PERMISSIONS_EIP155`, `UCP_CHECKOUT_AGENT_SIGNED`, `X402_EXACT_CARDANO_LOCK`,
  `X402_EXACT_EIP155_GATEWAY_BATCHED`, `X402_EXACT_LNBTC_PAYMENT_HASH`, `X402_EXACT_STELLAR_PRECONDITION` and
  `X402_UPTO_XRPL`.

### Changed

- **Breaking.** `confirm(doc, binding, account, fetch, *, resource_request, inputs=None, ceilings=None)` (was
  `confirm(doc, binding, account, fetch, inputs=None)`): `resource_request`, the request the seller's offer answered,
  is required, and `inputs` is a keyword. A 0.4.x call raises `TypeError`.
- **Breaking.** `transact` requires `approver=` and `resource_request=`; a 0.4.x call raises `TypeError`. It may
  return `ToReturn` and `AgreementChallenges` as well as `Transacted`, `ToApprove` and `Declined`, and `agree` may
  return `AgreementChallenges`.
- **Breaking.** `Next` is `Next(next, summary, h)` (was `Next(next, h)`).
- **Breaking.** A payment `transact`, `confirm` or `finish` builds is held to its pairing's ceiling, 600 seconds unless
  `ceilings` raises it: one that stays payable longer is declined `past-ceiling`, and a form that signs no end, such as
  a delegation or a card checkout, `no-end`. `x402/exact/eip155/gateway-batched` and `mpp/charge/usdc/gateway` are
  declined `floor-missing` unless `inputs` holds the floor inputs `FLOOR_INPUTS` names for them.
- **Breaking.** The gate parses the ATR and declines bytes that are not one JSON text both languages read alike
  (`atr-malformed`); where the ATR's `x402` slot lists `accepts`, or its `mpp` slot `challenges`, declines an option
  they do not hold (`option-not-in-atr`); where the `x402` slot commits to a request, declines another
  `resource_request` (`request-mismatch`); and declines a request it has no summary for (`summary-missing`).
- **Breaking.** An agreement payment is built and checked as the act `agreement`: on `x402/exact/eip155/eip3009`,
  `x402/exact/eip155/permit2`, `x402/exact/casper` and `x402/exact/starknet` it carries the agreement's own value of H
  in place of H, as `@integraledger/lcp` 0.6.0 defines it. Check one with `check(..., act="agreement")`.
- **Breaking**, for code that implements a binding. `Binding` carries the registry's coverage and agreement data in
  place of `public_proof`; its `build` takes `act` and its `bound` takes `given`.
- Every binding builds and reads its pairing as `@integraledger/lcp` 0.6.0 does.

### Removed

- **Breaking.** The bindings of the pairings `@integraledger/lcp` 0.6.0 retired: `MPP_CHARGE_HEDERA`,
  `MPP_CHARGE_STELLAR`, `MPP_CHARGE_TEMPO_MEMO`, `MPP_CHARGE_TEMPO_PUSH`, `MPP_SESSION_HEDERA`, `MPP_SESSION_SOLANA`,
  `X402_EXACT_LNBTC`, `X402_EXACT_LNBTC_INVOICE_NAMED` and `X402_EXACT_STELLAR`.
- `Binding.public_proof`.

Earlier releases are recorded in the repository's history.
