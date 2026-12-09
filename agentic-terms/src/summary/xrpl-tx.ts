/**
 * The summary of an XRP Ledger transaction handed to the signer as its JSON, `xrpl-tx` (a `Payment`) and
 * `xrpl-session-open` (a `PaymentChannelCreate` and the first claim's bytes). Every member of the JSON must be one the
 * summary reads or one that grants nothing, or there is no summary. The deadline is `LastLedgerSequence`, a ledger
 * index; the transaction signs no start. A transaction names its network only by `NetworkID`, which a network whose id
 * is at most 1024 refuses, so without one its network is the signer's account's.
 */
import { xrplChannelId } from "@integraledger/lcp/xrpl";
import type { Shown } from "../summary.js";
import type { SigningRequest } from "../types.js";
import { hex, isRecord, networkIn } from "./encode.js";

/** XRP in drops, as a `Payment`'s `Amount` writes it: a decimal string. */
const DROPS = /^(0|[1-9][0-9]{0,18})$/;
/** A classic address: `r`, then base58 in the XRP Ledger's alphabet. */
const CLASSIC = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
/** A standard currency code: three of the characters the XRP Ledger admits in one (xrpl.org, Currency Formats). */
const STANDARD = /^[A-Za-z0-9?!@#$%^&*<>(){}[\]|]{3}$/;
/** A nonstandard currency code: 160 bits, as 40 hex digits. */
const NONSTANDARD = /^[0-9A-Fa-f]{40}$/;
/** A standard code's 160 bits, in upper-case hex: 12 zero bytes, the code's three characters, then 5 zero bytes. */
const STANDARD_BITS = /^0{24}[0-9A-F]{6}0{10}$/;
/** An issued currency's value as a plain decimal: no sign, exponent or leading zero, and a fraction of digits. */
const VALUE = /^(0|[1-9][0-9]*)(?:\.([0-9]+))?$/;
/** The members every transaction carries that grant nothing beyond what the summary states: identity, fee, memo. */
const COMMON = ["TransactionType", "Flags", "Account", "Fee", "Sequence", "LastLedgerSequence", "NetworkID", "Memos", "SourceTag"];
/** Seconds from the Unix epoch to the XRP Ledger's, 2000-01-01T00:00:00Z, which `CancelAfter` counts from. */
const RIPPLE_EPOCH = 946_684_800n;
/** The claim's prefix, `CLM\0`. */
const CLM = [0x43, 0x4c, 0x4d, 0x00];

const isU32 = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 0xffffffff;

/**
 * The members both forms read: the network (`NetworkID`, else the signer's account's), the validity
 * (`LastLedgerSequence`, ledgers), and `Flags`, which must be 0, so no flag widens what moves.
 */
function frame(tx: Record<string, unknown>, network: string | undefined, allowed: readonly string[]) {
  if (!Object.keys(tx).every((k) => COMMON.includes(k) || allowed.includes(k))) return undefined;
  if (tx["Flags"] !== undefined && tx["Flags"] !== 0) return undefined;
  if (typeof tx["Account"] !== "string" || !isU32(tx["LastLedgerSequence"])) return undefined;
  const id = tx["NetworkID"];
  if (id !== undefined && !isU32(id)) return undefined;
  const net = id !== undefined ? `xrpl:${id}` : networkIn("xrpl", network);
  if (net === undefined) return undefined;
  return { network: net, validity: { notBefore: null, notAfter: String(tx["LastLedgerSequence"]), unit: "ledger" } };
}

/** The number of `"0"` characters that end `s`. */
function trailingZeros(s: string): number {
  let n = 0;
  while (n < s.length && s[s.length - 1 - n] === "0") n++;
  return n;
}

/**
 * A currency code as the XRP Ledger names it (xrpl.org, Currency Formats; rippled's `to_string`): a standard code,
 * three of the characters it admits, other than `XRP`, as given; or a nonstandard code, 160 bits as 40 hex digits whose
 * first byte is not 0, in upper case. Hex digits whose first byte is 0 are a standard code's bits, named by that code,
 * or no code: XRP's 160 zero bits among them. Undefined for anything else.
 */
function currencyCode(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  if (STANDARD.test(v)) return v === "XRP" ? undefined : v;
  if (!NONSTANDARD.test(v)) return undefined;
  const bits = v.toUpperCase();
  if (!bits.startsWith("00")) return bits;
  if (!STANDARD_BITS.test(bits)) return undefined;
  const code = String.fromCharCode(...[24, 26, 28].map((i) => Number.parseInt(bits.slice(i, i + 2), 16)));
  return STANDARD.test(code) && code !== "XRP" ? code : undefined;
}

/**
 * An issued currency's value, a plain decimal, as the XRP Ledger holds it: rippled's amount is a mantissa of 10^15 to
 * 10^16 - 1 at an exponent of -96 to 80, so a positive value from 10^-81 to below 10^96 of at most 16 significant
 * digits is held exactly, and ripple-binary-codec refuses to encode any other. Written in canonical form: no fraction
 * that ends in 0, and no point without a fraction. Undefined for zero, for a value the ledger cannot hold exactly, and
 * for a value in another form, such as with a sign or an exponent.
 */
function issuedValue(v: unknown): string | undefined {
  const m = typeof v === "string" ? VALUE.exec(v) : null;
  if (m === null) return undefined;
  const whole = m[1]!;
  const given = m[2] ?? "";
  const fraction = given.slice(0, given.length - trailingZeros(given));
  let top: number;
  let significant: number;
  if (whole !== "0") {
    top = whole.length - 1;
    significant = fraction === "" ? whole.length - trailingZeros(whole) : whole.length + fraction.length;
  } else {
    const lead = fraction.length - fraction.replace(/^0+/, "").length;
    if (lead === fraction.length) return undefined;
    top = -lead - 1;
    significant = fraction.length - lead;
  }
  if (significant > 16 || top < -81 || top > 95) return undefined;
  return fraction === "" ? whole : `${whole}.${fraction}`;
}

/**
 * An issued currency's amount, an object of `currency`, `issuer` and `value` and no other member, as the XRP Ledger
 * reads it: the asset, `CUR:issuer`, the currency code as the ledger names it (`currencyCode`) and the issuer's classic
 * address, and the value (`issuedValue`). Undefined for anything else.
 */
function issued(v: unknown): { asset: string; value: string } | undefined {
  if (!isRecord(v) || Object.keys(v).length !== 3) return undefined;
  const code = currencyCode(v["currency"]);
  const issuer = v["issuer"];
  const value = issuedValue(v["value"]);
  if (code === undefined || typeof issuer !== "string" || !CLASSIC.test(issuer) || value === undefined) return undefined;
  return { asset: `${code}:${issuer}`, value };
}

/**
 * What a `Payment` moves to its `Destination`: XRP, an `Amount` in drops with no `SendMax`; or an issued currency, an
 * `Amount` with a `SendMax` equal to it, of the same asset and value, the most the payer is debited, so that the payer
 * pays the amount and no more, in that asset. Undefined for anything else.
 */
function moved(amount: unknown, sendMax: unknown): { amount: string; asset: string } | undefined {
  if (typeof amount === "string") return sendMax === undefined && DROPS.test(amount) ? { amount, asset: "XRP" } : undefined;
  const paid = issued(amount);
  const most = issued(sendMax);
  if (paid === undefined || most === undefined || paid.asset !== most.asset || paid.value !== most.value) return undefined;
  return { amount: paid.value, asset: paid.asset };
}

/**
 * `xrpl-tx`, a `Payment`: the amount and the one payee's part are what it moves to `Destination`, the payee (`moved`):
 * XRP in drops, or an issued currency's value, a decimal, the asset `CUR:issuer`, which names the issuer, so that one
 * issuer's currency is not shown as another's. `InvoiceID` and `DestinationTag` grant nothing more.
 */
export function xrplPayment(request: SigningRequest, network?: string): Shown | undefined {
  const r = request as { kind?: unknown; txJson?: unknown };
  if (r.kind !== "xrpl-tx" || !isRecord(r.txJson)) return undefined;
  const tx = r.txJson;
  if (tx["TransactionType"] !== "Payment") return undefined;
  const f = frame(tx, network, ["Destination", "Amount", "SendMax", "DestinationTag", "InvoiceID", "TicketSequence"]);
  const paid = moved(tx["Amount"], tx["SendMax"]);
  const to = tx["Destination"];
  if (f === undefined || paid === undefined || typeof to !== "string") return undefined;
  return { amount: paid.amount, payees: [{ account: to, amount: paid.amount }], asset: paid.asset, ...f };
}

/**
 * `xrpl-session-open`: the `PaymentChannelCreate`'s `Amount` is the deposit, in drops, and its `Destination` the payee;
 * the first claim's bytes, `CLM\0`, the channel the create makes and drops as a big-endian u64, are the amount the
 * payee may redeem at once. The destination may close the channel at any time and the source once `SettleDelay` has
 * passed (XRP Ledger, PaymentChannelClaim), so both may close it; `CancelAfter`, where set, is when it ends.
 */
export function xrplSessionOpen(request: SigningRequest, network?: string): Shown | undefined {
  const r = request as { kind?: unknown; txJson?: unknown; claim?: unknown };
  if (r.kind !== "xrpl-session-open" || !isRecord(r.txJson) || !isRecord(r.claim)) return undefined;
  const tx = r.txJson;
  if (tx["TransactionType"] !== "PaymentChannelCreate") return undefined;
  const f = frame(tx, network, ["Destination", "Amount", "SettleDelay", "PublicKey", "CancelAfter"]);
  const deposit = tx["Amount"];
  const to = tx["Destination"];
  const cancelAfter = tx["CancelAfter"];
  const bytes = r.claim["bytes"];
  if (f === undefined || typeof deposit !== "string" || !DROPS.test(deposit) || typeof to !== "string") return undefined;
  if (!isU32(tx["Sequence"]) || (cancelAfter !== undefined && !isU32(cancelAfter))) return undefined;
  if (!(bytes instanceof Uint8Array) || bytes.length !== 44 || CLM.some((b, i) => bytes[i] !== b)) return undefined;
  const channel = xrplChannelId(tx["Account"] as string, to, tx["Sequence"]);
  if (typeof channel !== "string" || hex(bytes.subarray(4, 36)).toUpperCase() !== channel.toUpperCase()) return undefined;
  const drops = new DataView(bytes.buffer, bytes.byteOffset + 36, 8).getBigUint64(0, false).toString();
  return {
    amount: drops,
    payees: [{ account: to, amount: drops }],
    ...(cancelAfter === undefined ? {} : { end: (BigInt(cancelAfter) + RIPPLE_EPOCH).toString() }),
    deposit,
    closableBy: [tx["Account"] as string, to],
    asset: "XRP",
    ...f,
  };
}
