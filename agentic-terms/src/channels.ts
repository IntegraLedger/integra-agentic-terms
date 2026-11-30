/**
 * The buyer's channel steps. One ATR covers a whole channel: the gate compares it once, at the opening, and the caller
 * keeps the result as a `ChannelHold`, the ATR's bytes together with the signed opening and the channel it names.
 * `within` signs a later voucher only for a channel held this way: the ATR's bytes, its hash and the channel come from
 * the hold, and the amount from the new challenge. On x402's batch channels that challenge must advertise the held
 * ATR's hash. On MPP's sessions a challenge that names another channel or another hash is declined, and one with no
 * legal context is signed under the held hash. Both are served through the binding's `buildWithin`. `recordCharge`
 * records the server's cumulative charge, bounded by what was signed.
 */
import {
  fromBase64,
  fromLcpString,
  hash,
  hashEquals,
  parseJson,
  toBase64,
  toBase64Url,
  type AtrHash,
  type Json,
  type Refusal,
} from "@integraledger/lcp/core";
import { network as mppNetwork, sessionResume, type MppChallenge } from "@integraledger/lcp/mpp";
import { decodeObject, offers, requestOf } from "./pairings/mpp.js";
import { fetchedOf, held, isRefusal, jsonSafe, refuse, withPaymentIdentifier } from "./pairings/common.js";
import { KEY } from "./pairings/x402-batch-settlement-solana.js";
import { copyOf, networkOfAccount } from "./checks.js";
import { summaryOf, type Opened } from "./summary.js";
import { heldTempoOpening } from "./summary/session-voucher.js";
import { heldSolanaBatchOpening } from "./summary/solana-message.js";
import { base58 } from "./summary/encode.js";
import {
  MAX_ATR_BYTES,
  type Approver,
  type Binding,
  type DeclineCode,
  type Declined,
  type Inputs,
  type Presented,
  type Read,
  type Signature,
  type Signer,
  type SigningRequest,
} from "./types.js";

/** A channel the buyer opened for an ATR it compared, as JSON the caller keeps and hands back. */
export interface ChannelHold {
  pairing: string;
  network: string;
  channel: string;
  h: AtrHash;
  /** Padded standard base64 of the ATR bytes the opening compared, in its canonical form (RFC 4648 sections 3.5, 4). */
  atr: string;
  /**
   * The signed opening payment as the gate returned it, written as plain JSON: its own members, as signed. A member of
   * its own, `landed` or any other, is never read as the read made for the opening.
   */
  opening: Json;
  /**
   * The read made for the opening, as a JSON object: the `landed` receipt `openChannel` took, else the read the opening
   * held under its own `FETCHED` member (`@integraledger/lcp`'s symbol, which no wire form carries), each bigint as its
   * decimal string. Absent when there is neither. `within` holds it under the opening's own `FETCHED` member, as
   * `bound` reads it.
   */
  landed?: Json;
  /**
   * The server's cumulative charge last recorded, decimal. At the opening, the cumulative amount the opening's own
   * voucher signs, where the payment carries one as `payload.cumulativeAmount` (an MPP session's opening, which pays
   * the request it opens for); else "0".
   */
  charged: string;
  /** The largest `maxClaimableAmount` signed in this channel, decimal. */
  signedMax: string;
}

type Kind = "open" | "within" | "close";

/** The binding members the channel steps call, whatever the pairing's own types. */
interface ChannelSteps {
  id: string;
  read(doc: unknown): Read | Refusal;
  bound(presented: unknown): Promise<AtrHash | Refusal> | AtrHash | Refusal;
  buildWithin?(w: unknown, h: AtrHash): Promise<unknown>;
  channel?: {
    kind(presented: unknown): Kind | Refusal;
    ref(presented: unknown): Promise<{ network: string; channel: string } | Refusal>;
    boundWithin(presented: unknown): Promise<AtrHash | Refusal>;
  };
}

interface Batch {
  requests: readonly { kind: string; typedData?: unknown }[];
  complete(signatures: readonly string[]): unknown;
}

const DECIMAL = /^[0-9]{1,78}$/;
const U32_MAX = 0xffff_ffff;
const U64_LIMIT = 1n << 64n;
/** The pairing whose refunds carry a payer-signed `request_close` when taken again. */
const SOLANA_BATCH = "x402/batch-settlement/solana";
/**
 * The code a seller answers a Solana refund with when the receiver's binding is unavailable, as a settle failure's
 * `PAYMENT-RESPONSE` `errorReason` or a payment request's `error`: x402 then takes the refund again, carrying the
 * payer-signed `request_close`.
 */
const BINDING_UNAVAILABLE = "invalid_batch_settlement_svm_receiver_binding_unavailable";
/** At most this many challenges of a within document are looked at, as the MPP entry point reads a document. */
const MAX_CHALLENGES = 32;
const NOT_BOUND_WITHIN = /\/not-bound-within$/;
const REF_BYTES = 24;
const HOLD_KEYS = ["pairing", "network", "channel", "h", "atr", "charged", "signedMax"] as const;
/**
 * For each request kind an in-channel build returns, an answer of the form that kind takes, of zero bytes: 65 bytes in
 * `0x` hex for `eip712`, 64 bytes in base58 for `ed25519-raw` and `solana-message`. It completes a build without a
 * signature, so that the channel its payment names can be read before the signer is called.
 */
const UNSIGNED_ANSWER: Readonly<Record<string, string>> = Object.freeze({
  eip712: `0x${"00".repeat(65)}`,
  "ed25519-raw": "1".repeat(64),
  "solana-message": "1".repeat(64),
});

function declined(code: DeclineCode, detail: string): Declined {
  return { decline: { code, detail } };
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const stepsOf = (binding: Binding): ChannelSteps => binding as unknown as ChannelSteps;

/** Calls a binding member, reading a throw as a refusal. */
async function guarded<T>(run: () => Promise<T> | T): Promise<T | Refusal> {
  try {
    return await run();
  } catch {
    return refuse("member-failed");
  }
}

/**
 * A value as the plain JSON `JSON.stringify` writes for it, without the members it leaves out (undefined, a function or
 * a symbol), read back as the protocol package reads JSON, so its arrays and objects nest at most 64 levels; undefined
 * when it holds a number that is not finite, nests deeper, or `JSON.stringify` writes nothing for it or throws.
 */
function asJson(v: unknown): Json | undefined {
  try {
    const text = JSON.stringify(v, (_k, x: unknown) => {
      const n = x instanceof Number ? x.valueOf() : x;
      if (typeof n === "number" && !Number.isFinite(n)) throw new RangeError("A number that is not finite.");
      return x;
    });
    return text === undefined ? undefined : (parseJson(text) as Json | undefined);
  } catch {
    return undefined;
  }
}

function isHold(v: unknown): v is ChannelHold {
  return (
    isObject(v) &&
    HOLD_KEYS.every((k) => typeof v[k] === "string") &&
    DECIMAL.test(v["charged"] as string) &&
    DECIMAL.test(v["signedMax"] as string) &&
    isObject(v["opening"]) &&
    (!Object.hasOwn(v, "landed") || isObject(v["landed"]))
  );
}

/**
 * The channel an in-channel build's payment would name, read by the binding's `channel.ref` from the build completed
 * with `UNSIGNED_ANSWER`s, before anything is signed.
 */
async function wouldBeChannel(
  batch: Batch,
  channel: NonNullable<ChannelSteps["channel"]>,
): Promise<{ network: string; channel: string } | Declined> {
  const answers = batch.requests.map((r) => (Object.hasOwn(UNSIGNED_ANSWER, r.kind) ? UNSIGNED_ANSWER[r.kind] : undefined));
  if (!answers.every((a): a is string => a !== undefined)) {
    return declined("offer-unreadable", "The in-channel payment's channel cannot be read before it is signed.");
  }
  const completed = await guarded(() => batch.complete(answers));
  if (isRefusal(completed)) return declined("offer-unreadable", completed.code);
  const ref = await guarded(() => channel.ref(completed));
  return isRefusal(ref) ? declined("offer-unreadable", ref.code) : ref;
}

/** The buyer's own chain values a Solana refund's `request_close` takes. */
interface RefundInputs {
  recentBlockhash?: string;
  computeUnitLimit?: number;
  computeUnitPrice?: bigint;
}

/**
 * The buyer's own chain values a Solana refund's `request_close` takes, each optional: `recentBlockhash`, a base58
 * blockhash; `computeUnitLimit`, a u32; and `computeUnitPrice`, a u64 as a decimal string. Undefined when one is given
 * in another form. Only the refund taken again after the seller answers `BINDING_UNAVAILABLE` carries a
 * `request_close`, and it needs the blockhash; the refund before it is the voucher alone, and takes none of these.
 */
function refundInputs(inputs: Inputs): RefundInputs | undefined {
  const out: RefundInputs = {};
  const { recentBlockhash, computeUnitLimit, computeUnitPrice } = inputs;
  if (recentBlockhash !== undefined) {
    if (typeof recentBlockhash !== "string" || !KEY.test(recentBlockhash)) return undefined;
    out.recentBlockhash = recentBlockhash;
  }
  if (computeUnitLimit !== undefined) {
    if (typeof computeUnitLimit !== "number" || !Number.isInteger(computeUnitLimit)) return undefined;
    if (computeUnitLimit < 0 || computeUnitLimit > U32_MAX) return undefined;
    out.computeUnitLimit = computeUnitLimit;
  }
  if (computeUnitPrice !== undefined) {
    if (typeof computeUnitPrice !== "string" || !DECIMAL.test(computeUnitPrice)) return undefined;
    if (BigInt(computeUnitPrice) >= U64_LIMIT) return undefined;
    out.computeUnitPrice = BigInt(computeUnitPrice);
  }
  return out;
}

/**
 * Whether a Solana refund is taken again after the receiver's binding is unavailable, as x402's reference client
 * decides it: the `errorReason` of `refund.paymentResponse`, the settle failure's decoded `PAYMENT-RESPONSE`, read
 * first, or else the payment request's `error`, is `BINDING_UNAVAILABLE`. Undefined when `paymentResponse` is given
 * and is not an object, or its `errorReason` is given and is not a string.
 */
function takenAgain(refund: { paymentResponse?: unknown }, required: unknown): boolean | undefined {
  const response = refund.paymentResponse;
  if (response !== undefined && !isObject(response)) return undefined;
  const settled = isObject(response) ? response["errorReason"] : undefined;
  if (settled !== undefined && settled !== null && typeof settled !== "string") return undefined;
  return (settled ?? (isObject(required) ? required["error"] : undefined)) === BINDING_UNAVAILABLE;
}

/** 24 random bytes as unpadded base64url: 32 characters from `[A-Za-z0-9_-]`. */
function newRef(): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(REF_BYTES)));
}

/**
 * The largest amount the opening signs: its voucher's `maxClaimableAmount`, where the payment carries one (x402's batch
 * channels), else its own voucher's cumulative amount (`openingCharged`).
 */
function openingMax(signed: unknown): string {
  const payload = isObject(signed) ? signed["payload"] : undefined;
  const voucher = isObject(payload) ? payload["voucher"] : undefined;
  const max = isObject(voucher) ? voucher["maxClaimableAmount"] : undefined;
  return typeof max === "string" && DECIMAL.test(max) ? max : openingCharged(signed);
}

/**
 * The cumulative amount an MPP session's opening voucher signs, `payload.cumulativeAmount`, where the payment carries
 * one as a decimal, else "0". The opening pays the request it opens for (mppx's server takes the opening's voucher as
 * that request's charge, and refuses a later voucher that adds nothing to it), so the hold starts charged with it.
 */
function openingCharged(signed: unknown): string {
  const payload = isObject(signed) ? signed["payload"] : undefined;
  const amount = isObject(payload) ? payload["cumulativeAmount"] : undefined;
  return typeof amount === "string" && DECIMAL.test(amount) ? amount : "0";
}

/**
 * A hold's opening as the binding reads it: the opening as signed, with the hold's `landed`, where it has one, held
 * under the opening's own `FETCHED` member. A member of the opening's own, `landed` or any other, is not read.
 */
function heldOpening(hold: ChannelHold): Presented {
  return (hold.landed === undefined ? hold.opening : held(hold.opening as object, hold.landed)) as Presented;
}

/**
 * Takes a channel pairing's signed opening and the ATR bytes the gate compared for it, with the landed receipt
 * `transact` returned beside the opening, where it returned one. The caller passes as `landed` only the receipt its own
 * reader read for the opening, as `transact` returned it, never a value another party sent. The opening, with that
 * receipt held under its own `FETCHED` member, must be of kind `open`, the pairing must read the hash of these bytes
 * from it, and it must name its channel; the hold keeps all three together. Without `landed`, an opening that holds its
 * read under its own `FETCHED` member, as `@integraledger/lcp`'s `fetchPresented` returns it, is read with that read,
 * and the hold keeps it. The hold keeps the opening as signed, and the read as its own `landed` member; a member of the
 * opening's own, `landed` or any other, is never read as the read.
 */
export async function openChannel(
  bytes: Uint8Array,
  opened: Presented,
  binding: Binding,
  landed?: unknown,
): Promise<ChannelHold | Declined> {
  const b = stepsOf(binding);
  if (!isObject(b) || typeof b.id !== "string" || !isObject(b.channel)) {
    return declined("pairing-not-supported", "The pairing has no channel.");
  }
  if (landed !== undefined && (!isObject(landed) || !isObject(opened))) {
    return declined("signed-not-bound", "The landed receipt is not a JSON object beside the opening.");
  }
  const signed = (landed === undefined ? opened : held(opened as object, landed)) as Presented;
  if (!(bytes instanceof Uint8Array)) return declined("signed-not-bound", "The ATR bytes are missing.");
  if (bytes.length > MAX_ATR_BYTES) return declined("atr-too-large", `The ATR is larger than ${MAX_ATR_BYTES} bytes.`);
  const channel = b.channel;
  const kind = await guarded(() => channel.kind(signed));
  if (kind !== "open") return declined("signed-not-bound", "The payment does not open a channel.");
  const h = await hash(bytes);
  const inside = await guarded(() => b.bound(signed));
  if (isRefusal(inside) || !hashEquals(inside, h)) {
    return declined("signed-not-bound", "The pairing does not read the hash of the compared bytes from the opening.");
  }
  const ref = await guarded(() => channel.ref(signed));
  if (isRefusal(ref)) return declined("signed-not-bound", ref.code);
  const opening = asJson(opened);
  if (!isObject(opening)) return declined("signed-not-bound", "The opening is not plain JSON.");
  const fetched = landed === undefined ? fetchedOf(opened) : undefined;
  const read = landed !== undefined ? asJson(landed) : fetched !== undefined ? asJson(jsonSafe(fetched)) : undefined;
  if ((landed !== undefined || fetched !== undefined) && !isObject(read)) {
    return declined("signed-not-bound", "The read held for the opening is not plain JSON.");
  }
  return {
    pairing: b.id,
    network: ref.network,
    channel: ref.channel,
    h,
    atr: toBase64(bytes),
    opening,
    ...(read === undefined ? {} : { landed: read }),
    charged: openingCharged(signed),
    signedMax: openingMax(signed),
  };
}

/**
 * Signs one later voucher, or a refund, in a held channel. The ATR bytes, the opening's hash and the opening's
 * channel are re-derived from the hold. An x402 challenge must advertise the held hash. An MPP session's challenge
 * that names another channel or another hash is declined, and one with no legal context is signed under the held
 * hash. A voucher's `maxClaimableAmount` is the recorded charge plus the option's amount; a refund's is the recorded
 * charge. `inputs` are the buyer's own chain values a refund's build takes; `inputs` that is not an object is declined
 * `no-payable-option` with `<namespace>/input-malformed`. `within` calls no approver for a voucher of the held channel,
 * computes no summary of it and holds it to no ceiling: the opening was shown and approved. It recognises one by a list
 * of the known kind: one request, of the form the pairing's in-channel build writes for a voucher, naming the held
 * channel (`isHeldVoucher`). Every other build is another kind of signing, a Tempo v2 close's `CloseAuthorization` and
 * the `request_close` of a Solana refund taken again among them: `within` shows it to `approver` with its summary, and
 * `act` `"close"` where the payment is the channel's close, before the signer is called, and declines it
 * `summary-missing` where it has no summary, and `not-approved` where `approver` is not given or answers anything but
 * `true` (`shownUnlessVoucher`).
 *
 * A Solana refund is the voucher alone. Taken again after the receiver's binding is unavailable, it also carries the
 * payer-signed `request_close`, built with the `recentBlockhash`, `computeUnitLimit` and `computeUnitPrice` of
 * `inputs`: when the `errorReason` of `refund.paymentResponse`, the settle failure's decoded `PAYMENT-RESPONSE`, read
 * first, or else the challenge's `error`, is `invalid_batch_settlement_svm_receiver_binding_unavailable`. A Solana
 * refund value given in another form, or a `paymentResponse` that is not an object or whose `errorReason` is not a
 * string, is declined `no-payable-option` with `x402/input-malformed`, and the refund taken again without a
 * `recentBlockhash` with `x402/input-missing`. No other pairing's refund reads these values or this code.
 *
 * On x402's batch channels, the channel the built payment would name must be the held one before the signer is called.
 * On MPP's sessions, a channel the challenge names must be the held one and a legal context, where present, must name
 * the held hash, before the signer is called, and the voucher is built from the held opening. In both, the signed
 * payment must then be of the expected kind, commit to the held hash where the pairing's voucher carries one, and
 * name the held channel, or it is dropped.
 */
export async function within(
  doc: unknown,
  hold: ChannelHold,
  binding: Binding,
  signer: Signer,
  refund?: { amount?: string; paymentResponse?: { errorReason?: string } },
  inputs: Inputs = {},
  approver?: Approver,
): Promise<{ signed: Presented; hold: ChannelHold } | Declined> {
  const b = stepsOf(binding);
  if (!isObject(b) || typeof b.id !== "string" || !isObject(b.channel)) {
    return declined("pairing-not-supported", "The pairing has no channel.");
  }
  if (typeof b.buildWithin !== "function") {
    return declined("pairing-not-supported", `The pairing ${b.id} has no in-channel payment.`);
  }
  if (!isHold(hold)) return declined("signed-not-bound", "The channel hold is malformed.");
  if (hold.pairing !== b.id) return declined("pairing-not-supported", `The hold is not for the pairing ${b.id}.`);
  const ns = b.id.split("/")[0]!;
  let refundAmount: bigint | undefined;
  if (refund !== undefined) {
    if (!isObject(refund) || (refund.amount !== undefined && !DECIMAL.test(refund.amount))) {
      return declined("no-payable-option", `${ns}/input-missing`);
    }
    refundAmount = refund.amount === undefined ? undefined : BigInt(refund.amount);
  }
  if (!isObject(inputs)) return declined("no-payable-option", `${ns}/input-malformed`);
  const channel = b.channel;

  const bytes = fromBase64(hold.atr);
  if (bytes === null || bytes.length > MAX_ATR_BYTES) return declined("signed-not-bound", "The held ATR is unreadable.");
  const h = await hash(bytes);
  if (!hashEquals(hold.h, h)) return declined("hash-mismatch", "The held ATR does not hash to the held hash.");
  const opening = heldOpening(hold);
  const opened = await guarded(() => b.bound(opening));
  if (isRefusal(opened) || !hashEquals(opened, h)) {
    return declined("signed-not-bound", "The pairing does not read the held ATR's hash from the held opening.");
  }
  const openedRef = await guarded(() => channel.ref(opening));
  if (isRefusal(openedRef) || openedRef.network !== hold.network || openedRef.channel !== hold.channel) {
    return declined("signed-not-bound", "The held opening does not name the held channel.");
  }

  if (ns === "mpp") return sessionWithin(b, doc, hold, h, signer, refund, approver);
  const read = await guarded(() => b.read(doc));
  if (isRefusal(read)) return declined("offer-unreadable", read.code);
  if (!hashEquals(read.h, h)) {
    return declined("hash-mismatch", "The challenge advertises another ATR's hash than the one this channel opened for.");
  }
  const offer = read.offer;
  const options = isObject(offer) && Array.isArray(offer["options"]) ? (offer["options"] as unknown[]) : [];
  const accepted = options.find((o) => isObject(o) && o["network"] === hold.network) as Record<string, unknown> | undefined;
  if (accepted === undefined) return declined("no-payable-option", `${ns}/no-payable-option`);
  if (typeof accepted["amount"] !== "string" || !DECIMAL.test(accepted["amount"])) {
    return declined("offer-unreadable", `${ns}/option-malformed`);
  }
  const maxClaimableAmount =
    refund !== undefined ? BigInt(hold.charged) : BigInt(hold.charged) + BigInt(accepted["amount"]);
  const payload = (hold.opening as Record<string, unknown>)["payload"];
  const channelConfig = isObject(payload) ? payload["channelConfig"] : undefined;
  const required = isObject(offer) ? offer["required"] : undefined;
  const solanaRefund = refund !== undefined && b.id === SOLANA_BATCH;
  const values = solanaRefund ? refundInputs(inputs) : {};
  const retry = solanaRefund ? takenAgain(refund, required) : false;
  if (values === undefined || retry === undefined) return declined("no-payable-option", `${ns}/input-malformed`);
  if (retry && values.recentBlockhash === undefined) return declined("no-payable-option", `${ns}/input-missing`);

  const unsigned = await guarded(() =>
    b.buildWithin!(
      {
        required,
        accepted,
        channelConfig,
        maxClaimableAmount,
        ...(refund !== undefined ? { refund: refundAmount === undefined ? {} : { amount: refundAmount } } : {}),
        ...(retry ? values : {}),
      },
      h,
    ),
  );
  if (isRefusal(unsigned)) return declined("offer-unreadable", unsigned.code);
  const batch = unsigned as Batch;
  const wouldBe = await wouldBeChannel(batch, channel);
  if ("decline" in wouldBe) return wouldBe;
  if (wouldBe.network !== hold.network || wouldBe.channel !== hold.channel) {
    return declined("no-payable-option", "The challenge asks for a payment in a channel this hold did not open.");
  }
  const request = {
    kind: "batch",
    requests: batch.requests,
  } as SigningRequest;
  const expected: Kind = refund !== undefined && refundAmount === undefined ? "close" : "within";
  const unshown = await shownUnlessVoucher(b.id, batch, request, hold, signer, approver, expected);
  if (unshown !== undefined) return unshown;

  let answer: Signature;
  try {
    answer = await signer.sign(request);
  } catch {
    return declined("signer-failed", "The signer did not sign.");
  }
  if (!Array.isArray(answer) || answer.length !== batch.requests.length || !answer.every((s) => typeof s === "string")) {
    return declined("signed-not-bound", "The signer's answer did not complete the payment.");
  }
  const completed = await guarded(() => batch.complete(answer as string[]));
  if (isRefusal(completed)) return declined("signed-not-bound", completed.code);
  const signed = withPaymentIdentifier(completed as Presented, required, newRef());
  if (isRefusal(signed)) return declined("signed-not-bound", signed.code);

  const kind = await guarded(() => channel.kind(signed));
  if (kind !== expected) return declined("signed-not-bound", `The signed payment is not a ${expected} payment.`);
  const inside = await guarded(() => channel.boundWithin(signed));
  if (isRefusal(inside) ? !NOT_BOUND_WITHIN.test(inside.code) : !hashEquals(inside, h)) {
    return declined("signed-not-bound", "The signed voucher does not commit to the held ATR's hash.");
  }
  const ref = await guarded(() => channel.ref(signed));
  if (isRefusal(ref) || ref.network !== hold.network || ref.channel !== hold.channel) {
    return declined("signed-not-bound", "The signed voucher does not name the held channel.");
  }
  const signedMax = BigInt(hold.signedMax) > maxClaimableAmount ? hold.signedMax : maxClaimableAmount.toString();
  return { signed, hold: { ...hold, signedMax } };
}

/**
 * One voucher, or the close, in a held MPP session. The within challenge is the first of the document that either
 * offers the pairing on the held network, or names a channel of the pairing on the held network, as `sessionResume`
 * reads it for the pairing's method. A named channel must be the held one, the challenge's `opaque`, where present,
 * must be MPP's flat string-to-string map, and a legal context in it must name the held hash; each is checked before
 * the signer is called. The voucher's cumulative amount is the recorded charge plus the challenge's amount, and the
 * close's is the recorded charge. Every channel value comes from the held opening, through the binding's `buildWithin`.
 * A build that is not a voucher of the held channel is shown to `approver` first (`shownUnlessVoucher`).
 */
async function sessionWithin(
  b: ChannelSteps,
  doc: unknown,
  hold: ChannelHold,
  h: AtrHash,
  signer: Signer,
  refund: { amount?: string } | undefined,
  approver: Approver | undefined,
): Promise<{ signed: Presented; hold: ChannelHold } | Declined> {
  if (refund !== undefined && refund.amount !== undefined) {
    return declined("pairing-not-supported", "mpp/within-action-not-built");
  }
  const channel = b.channel!;
  const challenges = Array.isArray(doc) ? doc.slice(0, MAX_CHALLENGES) : [];
  let challenge: MppChallenge | undefined;
  for (const each of challenges) {
    if (!isObject(each)) continue;
    const c = each as unknown as MppChallenge;
    const named = namedChannel(c, b.id);
    if (named === undefined) {
      if (offers(c, b.id) && mppNetwork(c) === hold.network) {
        challenge = c;
        break;
      }
      continue;
    }
    if (named === null) continue;
    if (named.network !== hold.network) continue;
    if (named.channel !== hold.channel) {
      return declined("no-payable-option", "The challenge names a channel this hold did not open.");
    }
    challenge = c;
    break;
  }
  if (challenge === undefined) return declined("no-payable-option", "mpp/no-payable-option");
  const named = legalContextOf(challenge);
  if (isRefusal(named)) return declined("offer-unreadable", named.code);
  if (named !== undefined && !hashEquals(named, h)) {
    return declined("hash-mismatch", "The challenge names another ATR's hash than the one this channel opened for.");
  }
  const amount = requestOf(challenge)?.["amount"];
  if (typeof amount !== "string" || !DECIMAL.test(amount)) return declined("offer-unreadable", "mpp/request-malformed");
  const action = refund !== undefined ? "close" : "voucher";
  const cumulativeAmount = action === "close" ? BigInt(hold.charged) : BigInt(hold.charged) + BigInt(amount);

  const opening = heldOpening(hold);
  const unsigned = await guarded(() => b.buildWithin!({ challenge, opening, cumulativeAmount, action }, h));
  if (isRefusal(unsigned)) {
    const code = unsigned.code.endsWith("/within-action-not-built") ? "pairing-not-supported" : "offer-unreadable";
    return declined(code, unsigned.code);
  }
  const batch = unsigned as Batch;
  const request = { kind: "batch", requests: batch.requests } as SigningRequest;
  const expected: Kind = action === "close" ? "close" : "within";
  const unshown = await shownUnlessVoucher(b.id, batch, request, hold, signer, approver, expected);
  if (unshown !== undefined) return unshown;
  let answer: Signature;
  try {
    answer = await signer.sign(request);
  } catch {
    return declined("signer-failed", "The signer did not sign.");
  }
  if (!Array.isArray(answer) || answer.length !== batch.requests.length || !answer.every((s) => typeof s === "string")) {
    return declined("signed-not-bound", "The signer's answer did not complete the payment.");
  }
  const signed = await guarded(() => batch.complete(answer as string[]));
  if (isRefusal(signed)) return declined("signed-not-bound", signed.code);

  const kind = await guarded(() => channel.kind(signed));
  if (kind !== expected) return declined("signed-not-bound", `The signed payment is not a ${expected} payment.`);
  const inside = await guarded(() => channel.boundWithin(signed));
  if (isRefusal(inside) ? !NOT_BOUND_WITHIN.test(inside.code) : !hashEquals(inside, h)) {
    return declined("signed-not-bound", "The signed voucher does not commit to the held ATR's hash.");
  }
  const ref = await guarded(() => channel.ref(signed));
  if (isRefusal(ref) || ref.network !== hold.network || ref.channel !== hold.channel) {
    return declined("signed-not-bound", "The signed voucher does not name the held channel.");
  }
  const signedMax = BigInt(hold.signedMax) > cumulativeAmount ? hold.signedMax : cumulativeAmount.toString();
  return { signed: signed as Presented, hold: { ...hold, signedMax } };
}

/** An EIP-712 voucher's form, as a pairing's in-channel build writes it: its domain's name, its amount member, and that member's type. */
interface VoucherForm {
  readonly name: string;
  readonly amount: string;
  readonly width: "uint96" | "uint128";
}

/**
 * The EIP-712 vouchers `within` signs with no approver, by pairing: `Voucher(bytes32 channelId, <width> <amount>)`
 * under the domain `{name, version "1", chainId, verifyingContract}`, as the protocol package's in-channel build of
 * each pairing writes one.
 */
const EIP712_VOUCHERS: ReadonlyMap<string, readonly VoucherForm[]> = new Map<string, readonly VoucherForm[]>([
  ["mpp/session/evm", [{ name: "EVM Payment Channel", amount: "cumulativeAmount", width: "uint128" }]],
  [
    "mpp/session/tempo",
    [
      { name: "TIP20 Channel Reserve", amount: "cumulativeAmount", width: "uint96" },
      { name: "Tempo Stream Channel", amount: "cumulativeAmount", width: "uint128" },
    ],
  ],
  ["x402/batch-settlement/eip155", [{ name: "x402 Batch Settlement", amount: "maxClaimableAmount", width: "uint128" }]],
]);

/** Whether `v` is a list of `{name, type}` members, exactly `members` in order. */
function membersAre(v: unknown, members: readonly (readonly [string, string])[]): boolean {
  return (
    Array.isArray(v) &&
    v.length === members.length &&
    v.every((m, i) => isObject(m) && Object.keys(m).length === 2 && m["name"] === members[i]![0] && m["type"] === members[i]![1])
  );
}

/** A non-negative integer below 2^bits as a bigint: a bigint, a safe integer, or a decimal string; else undefined. */
function amountBelow(v: unknown, bits: bigint): bigint | undefined {
  const n =
    typeof v === "bigint"
      ? v
      : typeof v === "number" && Number.isSafeInteger(v)
        ? BigInt(v)
        : typeof v === "string" && DECIMAL.test(v)
          ? BigInt(v)
          : undefined;
  return n !== undefined && n >= 0n && n < 1n << bits ? n : undefined;
}

/**
 * Whether `r` is an `eip712` voucher of the held channel, in one of `forms`: `primaryType` `"Voucher"`, its type the
 * form's two members and no other type but `EIP712Domain`, the domain the form's name and version `"1"` on the held
 * network's chain, and the message exactly the channel id, the held channel's, and the amount, below 2^width.
 */
function eip712Voucher(r: Record<string, unknown>, hold: ChannelHold, forms: readonly VoucherForm[]): boolean {
  const td = r["typedData"];
  if (r["kind"] !== "eip712" || !isObject(td) || td["primaryType"] !== "Voucher") return false;
  const { types, domain: d, message: m } = td;
  if (!isObject(types) || !isObject(d) || !isObject(m)) return false;
  if (Object.keys(types).some((k) => k !== "Voucher" && k !== "EIP712Domain")) return false;
  const form = forms.find((f) => d["name"] === f.name);
  if (form === undefined || d["version"] !== "1") return false;
  const [ns, chain] = hold.network.split(":");
  if (ns !== "eip155" || amountBelow(d["chainId"], 256n)?.toString() !== chain) return false;
  if (!membersAre(types["Voucher"], [["channelId", "bytes32"], [form.amount, form.width]])) return false;
  if (Object.keys(m).length !== 2 || !Object.hasOwn(m, "channelId") || !Object.hasOwn(m, form.amount)) return false;
  if (amountBelow(m[form.amount], form.width === "uint96" ? 96n : 128n) === undefined) return false;
  const id = m["channelId"];
  return typeof id === "string" && /^0x[0-9a-fA-F]{64}$/.test(id) && id.toLowerCase() === hold.channel.toLowerCase();
}

/**
 * Whether `r` is an `x402/batch-settlement/solana` voucher of the held channel: `ed25519-raw`, for the held opening's
 * authorized signer (its `channelConfig.payerAuthorizer`), over the 50 bytes x402's scheme signs
 * (`scheme_batch_settlement_svm.md`): `56 01`, the held channel's id, the amount as a u64 and the expiry, 0, as an
 * i64, little-endian.
 */
function svmVoucher(r: Record<string, unknown>, hold: ChannelHold): boolean {
  const payload = isObject(hold.opening) ? hold.opening["payload"] : undefined;
  const config = isObject(payload) ? payload["channelConfig"] : undefined;
  const signer = isObject(config) ? config["payerAuthorizer"] : undefined;
  const m = r["message"];
  if (r["kind"] !== "ed25519-raw" || typeof signer !== "string" || r["signer"] !== signer || !(m instanceof Uint8Array)) return false;
  if (m.length !== 50 || m[0] !== 0x56 || m[1] !== 0x01 || m.subarray(42).some((x) => x !== 0)) return false;
  return base58(m.subarray(2, 34)) === hold.channel;
}

/**
 * Whether `r` is an `mpp/session/xrpl` claim of the held channel: `xrpl-claim` whose `channelId` is the held channel's,
 * and whose `bytes`, the bytes signed, are the XRPL claim of that channel and `drops` (`CLM\0`, the channel id, the
 * drops as a big-endian u64).
 */
function xrplClaim(r: Record<string, unknown>, hold: ChannelHold): boolean {
  const { channelId, drops, bytes } = r;
  if (r["kind"] !== "xrpl-claim" || typeof channelId !== "string" || !/^[0-9a-fA-F]{64}$/.test(channelId)) return false;
  if (typeof drops !== "bigint" || drops < 0n || drops >= U64_LIMIT || !(bytes instanceof Uint8Array) || bytes.length !== 44) return false;
  if (channelId.toUpperCase() !== hold.channel.toUpperCase()) return false;
  const want = new Uint8Array(44);
  want.set([0x43, 0x4c, 0x4d, 0x00], 0);
  for (let i = 0; i < 32; i++) want[4 + i] = parseInt(channelId.slice(2 * i, 2 * i + 2), 16);
  new DataView(want.buffer).setBigUint64(36, drops, false);
  return want.every((x, i) => x === bytes[i]);
}

/**
 * The one-request vouchers `within` signs with no approver, by pairing: the list of the known kind. A pairing not here
 * has none, and every request its in-channel build hands the signer is shown first.
 */
const VOUCHERS: ReadonlyMap<string, (r: Record<string, unknown>, hold: ChannelHold) => boolean> = new Map<
  string,
  (r: Record<string, unknown>, hold: ChannelHold) => boolean
>([
  ...[...EIP712_VOUCHERS].map(([id, forms]) => [id, (r: Record<string, unknown>, hold: ChannelHold) => eip712Voucher(r, hold, forms)] as const),
  ["x402/batch-settlement/solana", svmVoucher],
  ["mpp/session/xrpl", xrplClaim],
]);

/**
 * Whether a build is a voucher of the held channel, which `within` signs with no approver: one request, which the
 * pairing's entry in `VOUCHERS` recognises as its voucher of the held channel.
 */
function isHeldVoucher(pairing: string, batch: Batch, hold: ChannelHold): boolean {
  const known = VOUCHERS.get(pairing);
  const [r] = batch.requests;
  return known !== undefined && batch.requests.length === 1 && isObject(r) && known(r, hold);
}

/**
 * The held opening, read as the step that opened the channel, for a pairing whose later steps a summary row reads with
 * it: a Tempo session's (`heldTempoOpening`) and an `x402/batch-settlement/solana` channel's
 * (`heldSolanaBatchOpening`). Undefined for any other.
 */
function heldOpened(pairing: string, hold: ChannelHold): Opened | undefined {
  if (pairing === "mpp/session/tempo") return heldTempoOpening(hold.opening);
  if (pairing === SOLANA_BATCH) return heldSolanaBatchOpening(hold.opening, hold.network);
  return undefined;
}

/**
 * Nothing of a new kind is signed unshown. A build that is a voucher of the held channel (`isHeldVoucher`) is signed
 * with no approver: undefined. Any other build, a Tempo v2 close's close authorization and a Solana refund's
 * `request_close` among them, is shown first: the summary of `request`, the batch the signer will be handed, read with
 * the held opening as the step that opened the channel (`heldOpened`) and the signer's account as the payer, is given
 * to `approver` with the act `"close"` where the payment is the channel's close, else `"payment"`, and the one signing,
 * `{index: 0, count: 1}`. Undefined once the approver answers `true`; else the decline: `summary-missing` where the
 * batch has no summary, `not-approved` where no approver is given or it answers anything but `true`, throws or rejects.
 * No ceiling is applied: such a build signs no deadline of its own, and pays from the deposit the opening moved.
 */
async function shownUnlessVoucher(
  pairing: string,
  batch: Batch,
  request: SigningRequest,
  hold: ChannelHold,
  signer: Signer,
  approver: Approver | undefined,
  expected: Kind,
): Promise<Declined | undefined> {
  if (isHeldVoucher(pairing, batch, hold)) return undefined;
  const bytes = fromBase64(hold.atr);
  const account = signer.account;
  const summary =
    bytes === null ? undefined : await summaryOf(pairing, request, bytes, networkOfAccount(account), heldOpened(pairing, hold), account);
  if (summary === undefined) return declined("summary-missing", `The gate has no summary of the in-channel payment of ${pairing}.`);
  if (approver === undefined) return declined("not-approved", "No approver was given for the in-channel payment.");
  let answer: unknown;
  try {
    const act = expected === "close" ? "close" : "payment";
    answer = await approver({ act, pairing, request: copyOf(request), summary, step: { index: 0, count: 1 } });
  } catch {
    answer = undefined;
  }
  return answer === true ? undefined : declined("not-approved", "The approver did not approve the in-channel payment.");
}

/**
 * The channel a challenge of the pairing names for the client to resume: undefined when it names none, null when the
 * challenge is not of the pairing, and otherwise `sessionResume`'s network and channel, spelled as the pairing's
 * `channel.ref` spells a held channel. A named channel that `sessionResume` cannot read names a channel no hold opened.
 */
function namedChannel(c: MppChallenge, pairing: string): { network: string; channel: string } | null | undefined {
  const r = sessionResume(c);
  if (r === null) return undefined;
  if (`mpp/${String(c.intent)}/${String(c.method)}` !== pairing) return null;
  return isRefusal(r) ? { network: "", channel: "" } : r;
}

/**
 * The hash a challenge's `opaque` names as its legal context: undefined when there is no `opaque` or it has no
 * `legalContext` member; `mpp/opaque-malformed` when the `opaque` is not a flat string-to-string map (`opaqueMap`);
 * `mpp/legal-context-malformed` when its `legalContext` is not an LCP string.
 */
function legalContextOf(c: MppChallenge): AtrHash | Refusal | undefined {
  if (c.opaque === undefined) return undefined;
  const map = opaqueMap(c.opaque);
  if (map === undefined) return refuse("mpp/opaque-malformed");
  const lc = map["legalContext"];
  if (lc === undefined) return undefined;
  return fromLcpString(lc) ?? refuse("mpp/legal-context-malformed");
}

/**
 * An `opaque` read as MPP's flat string-to-string map: an object `decodeObject` reads, whose members are all strings.
 * Undefined for anything else.
 */
function opaqueMap(s: unknown): Record<string, string> | undefined {
  const v = decodeObject(s);
  return v !== undefined && Object.values(v).every((m) => typeof m === "string") ? (v as Record<string, string>) : undefined;
}

/**
 * Records the server's cumulative charge for the channel. It must be a decimal no lower than the charge last recorded
 * and no higher than the largest amount signed in the channel.
 */
export function recordCharge(hold: ChannelHold, chargedCumulativeAmount: string): ChannelHold | Declined {
  if (!isHold(hold)) return declined("signed-not-bound", "The channel hold is malformed.");
  if (typeof chargedCumulativeAmount !== "string" || !DECIMAL.test(chargedCumulativeAmount)) {
    return declined("offer-unreadable", "The charged amount is not a decimal.");
  }
  const charged = BigInt(chargedCumulativeAmount);
  if (charged < BigInt(hold.charged)) {
    return declined("offer-unreadable", "The charged amount is below the charge already recorded.");
  }
  if (charged > BigInt(hold.signedMax)) {
    return declined("offer-unreadable", "The charged amount is above the largest amount signed in the channel.");
  }
  return { ...hold, charged: charged.toString() };
}
