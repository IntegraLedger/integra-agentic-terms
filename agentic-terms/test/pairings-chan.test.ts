// B2, B6, B10 and B16 for the channel pairings: x402 batch-settlement on EVM, Solana and Cloudflare, MPP's sessions on
// EVM and Tempo, and MPP's Tempo subscription. Expected digests, signatures, messages, wires and channel ids are the
// vector files'; the keys and seeds are the published test keys the files name.
import { createHash, createPrivateKey, sign as edSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { concat, getAddress, hashTypedData, keccak256, toBytes, toHex, toRlp, type Hex, type TypedDataDefinition } from "viem";
import { privateKeyToAccount, sign } from "viem/accounts";
import { Transaction as TempoTransaction } from "viem/tempo";
import { sessionEvm, sessionTempo, subscriptionTempo, type MppChallenge } from "@integraledger/lcp/mpp";
import { batchCloudflare, batchEvm, batchSvm } from "@integraledger/lcp/x402-batch-settlement";
import type { PaymentRequired, PaymentRequirements } from "@integraledger/lcp/x402";
import { isRefusal, pairingOf, type AtrHash } from "@integraledger/lcp";
import { check, confirm, finish, transact, type Binding, type Signature, type SigningRequest } from "../src/index.js";
import { summaryOf } from "../src/summary.js";
import {
  A as ATR_A,
  ABC,
  ABD,
  buildAndSign,
  code,
  counting,
  H,
  HA,
  isDeclined,
  LINK,
  offered,
  pieceConfirm,
  receiptFor, unpaidReceiptFor,
  serving,
  vectors,
  type Pairing,
} from "./support.js";

import { CONFIRMING, GATE } from "./support.js";
// ── shared helpers ────────────────────────────────────────────────────────────────────────────────────────────────

async function at<T>(now: number, run: () => Promise<T>): Promise<T> {
  const real = Date.now;
  Date.now = () => now * 1000;
  try {
    return await run();
  } finally {
    Date.now = real;
  }
}

const sha256 = (b: Uint8Array): string => `0x${createHash("sha256").update(b).digest("hex")}`;
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** Base58 (Bitcoin alphabet) of the bytes. */
function base58(b: Uint8Array): string {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  let s = "";
  while (n > 0n) {
    s = B58[Number(n % 58n)]! + s;
    n /= 58n;
  }
  for (const x of b) {
    if (x !== 0) break;
    s = "1" + s;
  }
  return s;
}

/** Raw Ed25519 over the message, with the key of a 32-byte seed. */
function ed25519(seedHex: string, message: Uint8Array): Uint8Array {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seedHex, "hex")]);
  return new Uint8Array(edSign(null, message, createPrivateKey({ key: der, format: "der", type: "pkcs8" })));
}

const typedDataOf = (td: unknown) => td as TypedDataDefinition;

/** The x402 document for one option, as the pairing's `advertise` places H and `link`. */
function x402Doc(binding: Binding, option: PaymentRequirements, resource: { url: string }, link = LINK, h: AtrHash = H): PaymentRequired {
  const base = { x402Version: 2, resource, accepts: [option] } as PaymentRequired;
  const placed = (binding as unknown as { advertise(d: unknown, h: string, l: string, o: unknown): unknown }).advertise(
    base,
    h,
    link,
    option,
  );
  if (typeof placed === "object" && placed !== null && "refused" in placed) throw new Error(JSON.stringify(placed));
  return placed as PaymentRequired;
}

/** The same x402 document with its legal-context link written as `http://`. */
function withHttpLink(doc: PaymentRequired): PaymentRequired {
  const lc = (doc.extensions as unknown as { legalContext: { info: Record<string, unknown> } }).legalContext;
  const info = { ...lc.info, legalContextUrl: LINK.replace("https://", "http://") };
  return { ...doc, extensions: { ...doc.extensions, legalContext: { ...lc, info } } } as unknown as PaymentRequired;
}

/** B10: the document with an `http://` link is unreadable, detail `<ns>/link-not-https`, and nothing is fetched. */
async function b10(doc: unknown, binding: Binding, account: string, ns: string, inputs?: Pairing["inputs"]) {
  const fetch = serving(ABC);
  const out = await confirm(doc, binding, account, fetch, { ...CONFIRMING, inputs: inputs });
  expect(code(out)).toBe("offer-unreadable");
  expect(isDeclined(out) && out.decline.detail).toBe(`${ns}/link-not-https`);
  expect(fetch.calls).toBe(0);
}

/** B16: each account is declined no-payable-option, and nothing is fetched. */
async function b16(doc: unknown, binding: Binding, accounts: string[], inputs?: Pairing["inputs"]) {
  const fetch = serving(ABC);
  for (const a of accounts) expect(code(await confirm(doc, binding, a, fetch, { ...CONFIRMING, inputs: inputs }))).toBe("no-payable-option");
  expect(fetch.calls).toBe(0);
}

// ── x402 batch-settlement ────────────────────────────────────────────────────────────────────────────────────────────

type BatchVectors = {
  fixed: {
    L: string;
    resource: { url: string };
    evm: {
      payer: Hex;
      payerKey: Hex;
      payerAuthorizer: Hex;
      payerAuthorizerKey: Hex;
      deposit: string;
      authSalt: Hex;
      now: number;
      validBefore: string;
      option: PaymentRequirements;
    };
    svm: {
      payer: string;
      payerSeed: string;
      salt: string;
      openSlot: string;
      deposit: string;
      blockhash: string;
      tokenProgram: string;
      option: PaymentRequirements;
    };
  };
  EB1: { channelId: string };
  EB2: { digest: string; signature: string };
  EB3: { depositNonce: string; digest: string; signature: string };
  EB6: { expectRef: { network: string; channel: string } };
  ES1: { channelPda: string };
  ES2: { openInstructionData: string; messageLength: number; wireLength: number };
  ES3: { message: string; signaturePrefix: string; signatureSuffix: string };
  ES4: { expectRef: { network: string; channel: string } };
  EC1: { payload: { accepted: PaymentRequirements; extensions: { legalContext: { info: unknown } } } };
};
const BV = vectors<BatchVectors>("x402-batch-settlement.json");

describe("x402/batch-settlement/eip155", () => {
  const f = BV.fixed.evm;
  const doc = x402Doc(batchEvm, f.option, BV.fixed.resource);
  const account = `eip155:84532:${f.payer}`;
  const inputs = { payerAuthorizer: f.payerAuthorizer, deposit: f.deposit, authSalt: f.authSalt };
  /** The payer signs the token authorization; the payer authorizer signs the voucher (EB3, EB2). */
  async function answer(r: SigningRequest): Promise<Signature> {
    if (r.kind !== "batch") throw new Error(`not batch: ${r.kind}`);
    const keys = [f.payerKey, f.payerAuthorizerKey];
    return Promise.all(
      r.requests.map((q, i) => {
        if (q.kind !== "eip712") throw new Error(q.kind);
        return privateKeyToAccount(keys[i]!).signTypedData(typedDataOf(q.typedData));
      }),
    );
  }
  const p: Pairing = { binding: batchEvm, doc, account, inputs, answer };
  it("B6: EB3's deposit authorization and EB2's voucher, signed in order; the opening is bound to H", () =>
    at(f.now, async () => {
      const { signed } = await buildAndSign(p, async (r) => {
        if (r.kind !== "batch") throw new Error(r.kind);
        const [auth, voucher] = r.requests;
        if (auth?.kind !== "eip712" || voucher?.kind !== "eip712") throw new Error("request kinds");
        expect(r.requests.length).toBe(2);
        expect(hashTypedData(typedDataOf(auth.typedData))).toBe(BV.EB3.digest);
        expect((auth.typedData as { message: { nonce: string } }).message.nonce).toBe(BV.EB3.depositNonce);
        expect(hashTypedData(typedDataOf(voucher.typedData))).toBe(BV.EB2.digest);
        expect(await answer(r)).toEqual([BV.EB3.signature, BV.EB2.signature]);
      });
      const payload = (signed as unknown as { payload: Record<string, any> }).payload;
      expect(payload["type"]).toBe("deposit");
      expect(payload["channelConfig"].salt).toBe(H);
      expect(payload["voucher"]).toEqual({ channelId: BV.EB1.channelId, maxClaimableAmount: "1000", signature: BV.EB2.signature });
      expect(payload["deposit"].authorization.erc3009Authorization).toEqual({
        validAfter: "0",
        validBefore: f.validBefore,
        salt: f.authSalt,
        signature: BV.EB3.signature,
      });
      expect(batchEvm.channel.kind(signed as never)).toBe("open");
      expect(await batchEvm.channel.ref(signed as never)).toEqual(BV.EB6.expectRef);
    }));
  it("B10: an http link is unreadable, detail x402/link-not-https; 0 fetches", () =>
    at(f.now, () => b10(withHttpLink(doc), batchEvm, account, "x402", inputs)));
  it("B16: another namespace, and another chain, are no-payable-option before any fetch", () =>
    at(f.now, () => b16(doc, batchEvm, ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:x", `eip155:1:${f.payer}`], inputs)));
  it("the deposit: extra.minDeposit when present, else the buyer's deposit; the payer authorizer required before any fetch", () =>
    at(f.now, async () => {
      const fetch = serving(ABC);
      const noAuthorizer = await confirm(doc, batchEvm, account, fetch, { ...CONFIRMING, inputs: { deposit: f.deposit } });
      expect(isDeclined(noAuthorizer) && noAuthorizer.decline.detail).toBe("x402/input-missing");
      expect(fetch.calls).toBe(0);
      const withMin = x402Doc(batchEvm, { ...f.option, extra: { ...f.option.extra, minDeposit: "250000" } }, BV.fixed.resource);
      const confirmed = await pieceConfirm(withMin, batchEvm, account, { ...inputs, deposit: "1" });
      if (isDeclined(confirmed)) throw new Error(confirmed.decline.code);
      expect((confirmed.chosen.choice as { deposit: string }).deposit).toBe("250000");
    }));
  it("an absent authorization salt is drawn once, kept in chosen, and finish rebuilds the same request", () =>
    at(f.now, async () => {
      const { authSalt: _, ...noSalt } = inputs;
      const confirmed = await pieceConfirm(doc, batchEvm, account, noSalt);
      if (isDeclined(confirmed) || confirmed.request === null) throw new Error("declined");
      const salt = (confirmed.chosen.choice as { authSalt: string }).authSalt;
      expect(salt).toMatch(/^0x[0-9a-f]{64}$/);
      const chosen = JSON.parse(JSON.stringify(confirmed.chosen));
      const done = await finish(ABC, chosen, await answer(confirmed.request), batchEvm);
      if (isDeclined(done) || "next" in done) throw new Error("not finished");
      const erc3009 = (done.signed as unknown as { payload: { deposit: { authorization: { erc3009Authorization: { salt: string } } } } })
        .payload.deposit.authorization.erc3009Authorization;
      expect(erc3009.salt).toBe(salt);
    }));
});

describe("x402/batch-settlement/solana", () => {
  const f = BV.fixed.svm;
  const doc = x402Doc(batchSvm, f.option, BV.fixed.resource);
  const account = `solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1:${f.payer}`;
  const inputs = {
    payerAuthorizer: f.payer,
    deposit: f.deposit,
    openSlot: f.openSlot,
    tokenProgram: f.tokenProgram,
    recentBlockhash: f.blockhash,
    salt: f.salt,
  };
  /** The payer, who is also the payer authorizer, signs the transaction message and the voucher, each in base58. */
  async function answer(r: SigningRequest): Promise<Signature> {
    if (r.kind !== "batch") throw new Error(`not batch: ${r.kind}`);
    return r.requests.map((q) => {
      if (q.kind !== "solana-message" && q.kind !== "ed25519-raw") throw new Error(q.kind);
      return base58(ed25519(f.payerSeed, q.message));
    });
  }
  const p: Pairing = { binding: batchSvm, doc, account, inputs, answer };
  it("B6: ES2's opening message (its open data and memo) and ES3's voucher; the signed wire is bound to H", async () => {
    const { signed } = await buildAndSign(p, async (r) => {
      if (r.kind !== "batch") throw new Error(r.kind);
      const [tx, voucher] = r.requests;
      if (tx?.kind !== "solana-message" || voucher?.kind !== "ed25519-raw") throw new Error("request kinds");
      expect(tx.message.length).toBe(BV.ES2.messageLength);
      expect(hex(tx.message)).toContain(BV.ES2.openInstructionData);
      expect(hex(tx.message)).toContain(Buffer.from(BV.fixed.L, "utf8").toString("hex"));
      expect(hex(voucher.message)).toBe(BV.ES3.message);
      expect(voucher.signer).toBe(f.payer);
      const vs = hex(ed25519(f.payerSeed, voucher.message));
      expect(vs.startsWith(BV.ES3.signaturePrefix) && vs.endsWith(BV.ES3.signatureSuffix)).toBe(true);
    });
    const payload = (signed as unknown as { payload: Record<string, any> }).payload;
    expect(Buffer.from(payload["deposit"].transaction, "base64").length).toBe(BV.ES2.wireLength);
    expect(payload["voucher"].channelId).toBe(BV.ES1.channelPda);
    expect(batchSvm.channel.kind(signed as never)).toBe("open");
    expect(await batchSvm.channel.ref(signed as never)).toEqual(BV.ES4.expectRef);
  });
  it("B10: an http link is unreadable, detail x402/link-not-https; 0 fetches", () =>
    b10(withHttpLink(doc), batchSvm, account, "x402", inputs));
  it("B16: another namespace, and another cluster, are no-payable-option before any fetch", () =>
    b16(doc, batchSvm, [`eip155:84532:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`, `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:${f.payer}`], inputs));
  it("the recent blockhash is the offer's extra.recentBlockhash when present", async () => {
    const offered = x402Doc(batchSvm, { ...f.option, extra: { ...f.option.extra, recentBlockhash: f.blockhash } }, BV.fixed.resource);
    const { recentBlockhash: _, ...rest } = inputs;
    const confirmed = await pieceConfirm(offered, batchSvm, account, rest);
    if (isDeclined(confirmed)) throw new Error(confirmed.decline.code);
    expect((confirmed.chosen.choice as { recentBlockhash: string }).recentBlockhash).toBe(f.blockhash);
  });
});

describe("x402/batch-settlement/cloudflare", () => {
  const option = BV.EC1.payload.accepted;
  const doc = x402Doc(batchCloudflare, option, BV.fixed.resource);
  const account = "cloudflare:402:agent.example";
  const never = async (): Promise<Signature> => {
    throw new Error("no signer is called");
  };

  it("B6: the build is the payment; EC1's echoed legal context; no signer call; check against abc and abd", async () => {
    const confirmed = await pieceConfirm(doc, offered(batchCloudflare), account);
    if (isDeclined(confirmed)) throw new Error(confirmed.decline.code);
    expect(confirmed.request).toBeNull();
    const done = await finish(ABC, JSON.parse(JSON.stringify(confirmed.chosen)), null, batchCloudflare);
    if (isDeclined(done) || "next" in done) throw new Error("not finished");
    const signed = done.signed as unknown as { payload: unknown; accepted: unknown; extensions: { legalContext: { info: unknown } } };
    expect(signed.payload).toEqual({ amount: "5", asset: "USD" });
    expect(signed.accepted).toEqual(option);
    expect(signed.extensions.legalContext.info).toEqual(BV.EC1.payload.extensions.legalContext.info);
    const signer = counting(account, never);
    // Through the gate, over an ATR that is one JSON text, its document placed for that ATR's H.
    const whole = await transact(x402Doc(batchCloudflare, option, BV.fixed.resource, LINK, HA), offered(batchCloudflare), signer, serving(ATR_A), GATE);
    if (isDeclined(whole)) throw new Error(whole.decline.code);
    if ("approve" in whole) throw new Error("an agreement payment to approve");
    expect(whole.agreement).toEqual(unpaidReceiptFor(HA));
    expect(signer.requests.length).toBe(0);
    expect(await check(ABC, done.signed, batchCloudflare)).toEqual({ h: H });
    expect(code(await check(ABD, done.signed, batchCloudflare))).toBe("signed-not-bound");
  });
  it("B10: an http link is unreadable, detail x402/link-not-https; 0 fetches", () =>
    b10(withHttpLink(doc), batchCloudflare, account, "x402"));
  it("B16: another namespace, and another network, are no-payable-option before any fetch", () =>
    b16(doc, batchCloudflare, ["eip155:84532:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "cloudflare:403:agent.example"]));
});

// ES9: fixed.svm.option with each row's maxTimeoutSeconds, or without the member: the root pairingOf and the Solana
// pairing's advertise.
type Es9Row = { maxTimeoutSeconds?: unknown; expectPairing: string | null; expectAdvertise: string | null };
it("x402-batch-settlement.json ES9: the file holds rows, and the timeout is compared only when it is a number", () => {
  const v = vectors<{ fixed: { link: string; resource: { url: string }; svm: { option: PaymentRequirements } }; ES9?: { rows: Es9Row[] } }>(
    "x402-batch-settlement.json",
  );
  const rows = v.ES9?.rows ?? [];
  expect(rows.length, "ES9 rows").toBeGreaterThan(0);
  const { maxTimeoutSeconds: _, ...bare } = v.fixed.svm.option;
  for (const row of rows) {
    const given = "maxTimeoutSeconds" in row;
    const o = (given ? { ...bare, maxTimeoutSeconds: row.maxTimeoutSeconds } : bare) as PaymentRequirements;
    const label = given ? JSON.stringify(row.maxTimeoutSeconds) : "absent";
    expect(pairingOf(o) ?? null, label).toBe(row.expectPairing);
    const doc = batchSvm.advertise({ x402Version: 2, resource: v.fixed.resource, accepts: [o] }, H, v.fixed.link, o);
    expect("refused" in doc ? doc.code : null, label).toBe(row.expectAdvertise);
  }
});

// The vector file's agreedRefusals rows that carry their input: a row with choice runs its pairing's call on that
// choice with H.
type AgreedRow = { case: string; expect: string; pairing?: string; call?: "build" | "buildWithin"; choice?: unknown; h?: unknown };
const AGREED = (vectors<{ agreedRefusals: { rows: AgreedRow[] } }>("x402-batch-settlement.json").agreedRefusals.rows);
const PAIRINGS = {
  "x402/batch-settlement/eip155": batchEvm,
  "x402/batch-settlement/solana": batchSvm,
  "x402/batch-settlement/cloudflare": batchCloudflare,
} as const;

it("x402-batch-settlement.json agreedRefusals: the file holds rows with a choice, and each gives the row's refusal", async () => {
  const rows = AGREED.filter((r) => "choice" in r);
  expect(rows.length, "agreedRefusals rows that carry a choice").toBeGreaterThan(0);
  for (const row of rows) {
    const binding = PAIRINGS[row.pairing as keyof typeof PAIRINGS] as unknown as Record<string, (c: unknown, h: string) => Promise<unknown>>;
    expect(await binding[row.call!]!(row.choice, H), row.case).toEqual({ refused: true, code: row.expect });
  }
});

it("x402-batch-settlement.json agreedRefusals: the file holds rows with an h, and the Solana build gives each row's refusal", async () => {
  const rows = AGREED.filter((r) => "h" in r);
  expect(rows.length, "agreedRefusals rows that carry an h").toBeGreaterThan(0);
  const f = BV.fixed.svm;
  const doc = x402Doc(batchSvm, f.option, BV.fixed.resource);
  const choice = {
    required: doc,
    accepted: doc.accepts[0]!,
    payer: f.payer,
    payerAuthorizer: f.payer,
    deposit: BigInt(f.deposit),
    salt: BigInt(f.salt),
    openSlot: BigInt(f.openSlot),
    tokenProgram: f.tokenProgram,
    recentBlockhash: f.blockhash,
  };
  expect("refused" in (await batchSvm.build(choice, H))).toBe(false);
  for (const row of rows) {
    expect([row.pairing, row.call], row.case).toEqual(["x402/batch-settlement/solana", "build"]);
    expect(await batchSvm.build(choice, row.h as never), row.case).toEqual({ refused: true, code: row.expect });
  }
});

// ── MPP sessions and subscription ────────────────────────────────────────────────────────────────────────────────────

const MC = vectors<{ fixed: { realm: string; expires: string } }>("mpp-challenge.json");
const b64u = (s: string) => Buffer.from(s, "utf8").toString("base64url");
const issued = (method: string, intent: string, request: string): MppChallenge =>
  ({ realm: MC.fixed.realm, method, intent, request: b64u(request), expires: MC.fixed.expires }) as MppChallenge;

/** The seller's 402 challenges for one issued challenge, as the pairing's `advertise` places H and `link`. */
function mppDoc(binding: Binding, c: MppChallenge, link = LINK): MppChallenge[] {
  const position = c.intent === "subscription" && c.method === "tempo" ? null : 0;
  const placed = (binding as unknown as { advertise(d: unknown, h: string, l: string, o: unknown, p: number | null): unknown }).advertise([c], H, link, c, position);
  if (!Array.isArray(placed)) throw new Error(JSON.stringify(placed));
  return placed as MppChallenge[];
}

/** The same challenges with the legal-context link in `opaque` written as `http://`. */
function mppHttpLink(doc: MppChallenge[]): MppChallenge[] {
  return doc.map((c) => {
    const map = JSON.parse(Buffer.from(c.opaque!, "base64url").toString("utf8"));
    return { ...c, opaque: b64u(JSON.stringify({ ...map, legalContextUrl: LINK.replace("https://", "http://") })) };
  });
}

const affix = (v: string, e: { prefix: string; suffix: string }) => {
  expect(v.startsWith(e.prefix), `${v} starts ${e.prefix}`).toBe(true);
  expect(v.endsWith(e.suffix), `${v} ends ${e.suffix}`).toBe(true);
};

type Fixed = { payerKey: Hex; payer: Hex; now: number };

describe("mpp/session/evm", () => {
  const E = vectors<{
    fixed: Fixed & { request: string; deposit: string; tokenDomain: { name: string; version: string }; recipient: string; usdc: string; escrow: string };
    ES1: { expectChannelId: string; expectChannelIdH2: { whole: string } };
    ES3: { expectNonce: string };
    ES4: { expectDigest: string; expectSignature: { prefix: string; suffix: string } };
    ES5: { expectVoucherDigest: string };
    ES6: { expectDigest: string; expectNonce: string };
  }>("mpp-session-evm.json");
  const f = E.fixed;
  const doc = mppDoc(sessionEvm, issued("evm", "session", f.request));
  const account = `eip155:84532:${f.payer}`;
  const payer = privateKeyToAccount(f.payerKey);
  const seen: SigningRequest[] = [];
  async function answer(r: SigningRequest): Promise<Signature> {
    seen.push(r);
    if (r.kind !== "eip712") throw new Error(`not eip712: ${r.kind}`);
    return payer.signTypedData(typedDataOf(r.typedData));
  }
  const authorization: Pairing = {
    binding: sessionEvm,
    doc,
    account,
    inputs: { deposit: f.deposit, credentialType: "authorization", tokenDomain: f.tokenDomain },
    answer,
  };
  it("B6 (authorization): ES4's funding digest and signature, then ES5's voucher; the credential is bound to H", () =>
    at(f.now, async () => {
      seen.length = 0;
      const { signed } = await buildAndSign(authorization, async (r) => {
        if (r.kind !== "eip712") throw new Error(r.kind);
        expect(hashTypedData(typedDataOf(r.typedData))).toBe(E.ES4.expectDigest);
        expect((r.typedData as { message: { nonce: string } }).message.nonce).toBe(E.ES3.expectNonce);
        affix(await payer.signTypedData(typedDataOf(r.typedData)), E.ES4.expectSignature);
      });
      const voucher = seen[1];
      if (voucher?.kind !== "eip712") throw new Error("no voucher request");
      expect(hashTypedData(typedDataOf(voucher.typedData))).toBe(E.ES5.expectVoucherDigest);
      const payload = (signed as unknown as { payload: Record<string, unknown> }).payload;
      expect(payload["channelId"]).toBe(E.ES1.expectChannelId);
      expect(payload["salt"]).toBe(H);
      expect(sessionEvm.channel.kind(signed as never)).toBe("open");
      // Each summary as transact shows it: the opening, whose nonce ES3's is, recomputed over the payee, salt and
      // authorized signer the request names; then ES5's voucher on ES1's channel for the payer.
      const funding = seen[0]!;
      const shown = await summaryOf("mpp/session/evm", funding, ABC);
      const m = (funding as unknown as { typedData: { message: { validBefore: bigint } } }).typedData.message;
      expect(shown).toEqual({
        payees: [{ account: E.fixed.recipient, amount: f.deposit }],
        asset: E.fixed.usdc,
        network: "eip155:84532",
        validity: { notBefore: "0", notAfter: m.validBefore.toString(), unit: "seconds" },
        deposit: f.deposit,
        grant: { escrow: E.fixed.escrow, authorizedSigner: "0x0000000000000000000000000000000000000000" },
        atr: ABC,
      });
      const { atr: _atr, ...summary } = shown!;
      const opened = { request: funding, summary, signature: payload["signature"] as string };
      expect(await summaryOf("mpp/session/evm", voucher, ABC, undefined, opened, account)).toEqual({
        amount: "0",
        payees: [{ account: E.fixed.recipient, amount: "0" }],
        asset: E.fixed.usdc,
        network: "eip155:84532",
        validity: summary.validity,
        atr: ABC,
      });
    }));
  // The Permit2 opening the file's ES6 signs (its digest, under fixed's values with credentialType permit2), then the
  // voucher the build hands for the payer's signature over it, on ES1's channel: each summary as transact shows it, the
  // voucher's with the opening and the signer's account.
  it("ES6 (permit2): the opening shows the witness's payee and the deposit; ES1's voucher shows that payee", () =>
    at(f.now, async () => {
      const u = await sessionEvm.build({ challenge: doc[0], from: f.payer, now: f.now, deposit: BigInt(f.deposit), credentialType: "permit2" } as never, H);
      if (isRefusal(u) || u.funding.kind !== "eip712") throw new Error("no Permit2 funding");
      const funding = u.funding as unknown as SigningRequest;
      expect(hashTypedData(typedDataOf(u.funding.typedData))).toBe(E.ES6.expectDigest);
      const m = u.funding.typedData.message as unknown as { spender: string; deadline: bigint; nonce: bigint };
      expect(m.nonce.toString()).toBe(E.ES6.expectNonce);
      const shown = await summaryOf("mpp/session/evm", funding, ABC);
      expect(shown).toEqual({
        payees: [{ account: E.fixed.recipient, amount: f.deposit }],
        asset: E.fixed.usdc,
        network: "eip155:84532",
        validity: { notBefore: null, notAfter: m.deadline.toString(), unit: "seconds" },
        deposit: f.deposit,
        grant: { escrow: E.fixed.escrow, authorizedSigner: "0x0000000000000000000000000000000000000000" },
        atr: ABC,
      });
      expect(m.spender).toBe(E.fixed.escrow);
      const { atr: _atr, ...summary } = shown!;
      const signature = await payer.signTypedData(typedDataOf(u.funding.typedData));
      const typedData = u.voucher(signature as never);
      if (isRefusal(typedData)) throw new Error(typedData.code);
      expect(typedData.message.channelId).toBe(E.ES1.expectChannelId);
      const opened = { request: funding, summary, signature };
      const voucherRequest = { kind: "eip712", typedData } as unknown as SigningRequest;
      expect(await summaryOf("mpp/session/evm", voucherRequest, ABC, undefined, opened, account)).toEqual({
        amount: "0",
        payees: [{ account: E.fixed.recipient, amount: "0" }],
        asset: E.fixed.usdc,
        network: "eip155:84532",
        validity: summary.validity,
        atr: ABC,
      });
      // The voucher of the channel with salt H2, ES1's other channel, is not the opened one.
      const other = { kind: "eip712", typedData: { ...typedData, message: { ...typedData.message, channelId: E.ES1.expectChannelIdH2.whole } } };
      expect(await summaryOf("mpp/session/evm", other as unknown as SigningRequest, ABC, undefined, opened, account)).toBeUndefined();
    }));
  it("B10: an http link is unreadable, detail mpp/link-not-https; 0 fetches", () =>
    at(f.now, () => b10(mppHttpLink(doc), sessionEvm, account, "mpp", authorization.inputs)));
  it("B16: another namespace, and another chain, are no-payable-option before any fetch", () =>
    at(f.now, () =>
      b16(doc, sessionEvm, ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:x", `eip155:1:${f.payer}`], authorization.inputs)));
});

/** A 65-byte secp256k1 signature, r ‖ s ‖ v with v 27 or 28. */
async function sig65(hash: Hex, key: Hex): Promise<Hex> {
  const s = await sign({ hash, privateKey: key });
  return concat([s.r, s.s, toHex(Number(s.v), { size: 1 })]);
}
const num = (n: number | bigint): Hex => (BigInt(n) === 0n ? "0x" : toHex(BigInt(n)));

type TempoEntry = { chainId: number; address: Hex; nonce: number; signature: string };
type TempoRow = {
  case: string;
  sessionProtocol?: string;
  transactionChainId?: number;
  senderSignature?: string;
  authorizationList?: TempoEntry[];
  accessKey?: Hex;
  expectSha256?: string;
  expect: string;
};

describe("mpp/session/tempo", () => {
  const T = vectors<{
    fixed: Fixed & { requestV2: string; requestV1: string; deposit: string; escrowV2: Hex; pathUSD: Hex };
    TS1: { expectLength: number; expectSelector: string };
    TS2: { expectSha256: string };
    TS3: { expectChannelId: string };
    TS4: { expectVoucherOpen: string };
    agreedRefusals: { rows: TempoRow[] };
  }>("mpp-session-tempo.json");
  const f = T.fixed;
  const doc = mppDoc(sessionTempo, issued("tempo", "session", f.requestV2));
  const account = `eip155:42431:${f.payer}`;
  const payer = privateKeyToAccount(f.payerKey);
  const seen: SigningRequest[] = [];
  /**
   * A `0x76` transaction of TS2's fields around the request's call, whose aa_authorization_list holds `list`, signed as
   * `signer` gives over keccak256(0x76 ‖ rlp(fields)).
   */
  async function signedWire(r: SigningRequest, signer: (hash: Hex) => Promise<Hex>, list: readonly unknown[] = []): Promise<Hex> {
    if (r.kind !== "tempo-call") throw new Error(r.kind);
    const fields = [
      num(r.chainId),
      num(1),
      num(2),
      num(200000),
      [[r.call.to, "0x", r.call.data]],
      [],
      toHex((1n << 256n) - 1n),
      "0x",
      num(r.validBefore),
      "0x",
      f.pathUSD,
      "0x",
      list,
    ] as const;
    const signature = await signer(keccak256(concat(["0x76", toRlp(fields as never)])));
    return concat(["0x76", toRlp([...fields, signature] as never)]);
  }
  /** TS2's wire: the open call in a `0x76` transaction, signed by the payer over keccak256(0x76 ‖ rlp(fields)). */
  const openWire = (r: SigningRequest): Promise<Hex> => signedWire(r, (hash) => sig65(hash, f.payerKey));
  async function answer(r: SigningRequest): Promise<Signature> {
    seen.push(r);
    if (r.kind === "tempo-call") return openWire(r);
    if (r.kind !== "eip712") throw new Error(`not eip712: ${r.kind}`);
    // A wallet signs an EIP-712 address by its value; viem refuses the vectors' escrow `0x4D505…`, whose case is not
    // EIP-55's, so this test wallet writes it in lower case before signing. The digest is the same.
    const td = typedDataOf(r.typedData) as TypedDataDefinition & { domain: { verifyingContract?: Hex } };
    const vc = td.domain.verifyingContract;
    return payer.signTypedData(vc === undefined ? td : ({ ...td, domain: { ...td.domain, verifyingContract: vc.toLowerCase() as Hex } } as TypedDataDefinition));
  }
  const p: Pairing = { binding: sessionTempo, doc, account, inputs: { deposit: f.deposit }, answer };
  it("B6: TS1's open call and TS2's wire, then TS4's voucher over TS3's channel; bound to H", () =>
    at(f.now, async () => {
      seen.length = 0;
      const { signed } = await buildAndSign(p, async (r) => {
        if (r.kind !== "tempo-call") throw new Error(r.kind);
        expect(r.broadcast).toBe(false);
        expect(r.call.to).toBe(f.escrowV2);
        expect(toBytes(r.call.data).length).toBe(T.TS1.expectLength);
        expect(r.call.data.slice(0, 10)).toBe(T.TS1.expectSelector);
        expect(sha256(toBytes(await openWire(r)))).toBe(T.TS2.expectSha256);
      });
      const voucher = seen[1];
      if (voucher?.kind !== "eip712") throw new Error("no voucher request");
      const td = typedDataOf(voucher.typedData) as TypedDataDefinition & { domain: { verifyingContract: Hex } };
      // The escrow as the protocol package writes a signed address: viem's getAddress, EIP-55.
      expect(td.domain.verifyingContract).toBe(getAddress(f.escrowV2));
      const lower = { ...td, domain: { ...td.domain, verifyingContract: td.domain.verifyingContract.toLowerCase() as Hex } };
      expect(hashTypedData(lower as TypedDataDefinition)).toBe(T.TS4.expectVoucherOpen);
      const payload = (signed as unknown as { payload: Record<string, unknown> }).payload;
      expect(payload["channelId"]).toBe(T.TS3.expectChannelId);
      expect(sessionTempo.channel.kind(signed as never)).toBe("open");
      expect(await sessionTempo.channel.boundWithin(signed as never)).toBe(H);
    }));
  it("B10: an http link is unreadable, detail mpp/link-not-https; 0 fetches", () =>
    at(f.now, () => b10(mppHttpLink(doc), sessionTempo, account, "mpp", p.inputs)));
  it("B16: another namespace, and another chain, are no-payable-option before any fetch", () =>
    at(f.now, () => b16(doc, sessionTempo, ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:x", `eip155:1:${f.payer}`], p.inputs)));
  // mpp-session-tempo.json's agreedRefusals rows whose subject the gate reads: the transaction the signer answers for
  // the open call, which the gate's buyer piece gives to the build's voucher and then, with the voucher signature, to
  // its complete. Either's refusal is finish's signed-not-bound detail. The gate reads no Tempo opening of its own: the
  // rows only bound and reference read (the descriptor, channelId and faults rows) are left to the binding's runners,
  // and counted. A senderSignature row's transaction is the opening's in the form the row names, each signature a
  // keychain signature for fixed.payer by the row's accessKey written with ox's SignatureEnvelope.serialize, and its
  // bytes hash to the row's expectSha256; an aa_authorization_list entry signs EIP-7702's keccak256(0x05 ‖
  // rlp([chainId, address, nonce])).
  it("agreedRefusals: the gate declines the transaction the build refuses, with the row's code", () =>
    at(f.now, async () => {
      const all = T.agreedRefusals.rows;
      const rows = all.filter((r) => r.transactionChainId !== undefined || r.senderSignature !== undefined);
      const left = all.length - rows.length;
      const name = "mpp-session-tempo.json agreedRefusals.rows, the transactionChainId and senderSignature rows";
      console.log(`${name}: ${rows.length} run, ${left} left to the binding's runners`);
      expect([rows.length, left]).toEqual([6, 36]);
      const MEMBERS = ["case", "sessionProtocol", "transactionChainId", "senderSignature", "authorizationList", "accessKey", "expectSha256", "expect"];
      const Sig = TempoTransaction.z_SignatureEnvelope;
      const VERSION: Record<string, "v1" | "v2" | undefined> = { "keychain-v1": "v1", "keychain-v2": "v2" };
      const keychain = async (form: string, hash: Hex, key: Hex): Promise<Hex> => {
        const version = VERSION[form];
        if (version === undefined) throw new Error(`no keychain form ${form}`);
        const inner = await sign({ hash: version === "v1" ? hash : keccak256(concat(["0x04", hash, f.payer])), privateKey: key });
        const signature = { r: BigInt(inner.r), s: BigInt(inner.s), yParity: inner.yParity };
        return Sig.serialize({ type: "keychain", version, userAddress: f.payer, inner: { type: "secp256k1", signature } } as never) as Hex;
      };
      for (const row of rows) {
        expect(Object.keys(row).filter((k) => !MEMBERS.includes(k)), row.case).toEqual([]);
        const challenges = mppDoc(sessionTempo, issued("tempo", "session", row.sessionProtocol === "v1" ? f.requestV1 : f.requestV2));
        const confirmed = await pieceConfirm(challenges, sessionTempo, account, p.inputs);
        if (isDeclined(confirmed)) throw new Error(confirmed.decline.detail);
        const r = confirmed.request;
        if (r?.kind !== "tempo-call") throw new Error("not a tempo call");
        const chosen = JSON.parse(JSON.stringify(confirmed.chosen));
        // finish asks for the voucher next and shows it: the voucher's channel id, which hashes the payer's address, is
        // recomputed for the account the opening was confirmed for.
        const first = await finish(ABC, chosen, await openWire(r), sessionTempo);
        expect(!isDeclined(first) && "next" in first && first.summary !== undefined, row.case).toBe(true);
        let wire: Hex;
        if (row.transactionChainId !== undefined) {
          wire = await openWire({ ...r, chainId: row.transactionChainId });
        } else {
          const key = row.accessKey!;
          const list: unknown[] = [];
          for (const a of row.authorizationList ?? []) {
            expect(Object.keys(a).sort(), row.case).toEqual(["address", "chainId", "nonce", "signature"]);
            const tuple = [num(a.chainId), a.address, num(a.nonce)];
            list.push([...tuple, await keychain(a.signature, keccak256(concat(["0x05", toRlp(tuple as never)])), key)]);
          }
          wire = await signedWire(r, (hash) => keychain(row.senderSignature!, hash, key), list);
          expect(sha256(toBytes(wire)), row.case).toBe(row.expectSha256);
        }
        const declined = { decline: { code: "signed-not-bound", detail: row.expect } };
        expect(await finish(ABC, chosen, wire, sessionTempo), row.case).toMatchObject(declined);
        expect(await finish(ABC, chosen, [wire, `0x${"66".repeat(65)}`], sessionTempo), row.case).toMatchObject(declined);
      }
    }));
  it("a v1 session naming no chainId pays on 4217, the Tempo session's default, and not on 42431", () =>
    at(f.now, async () => {
      const R = JSON.parse((f as unknown as { requestV1: string }).requestV1);
      delete R.methodDetails.chainId;
      const v1 = mppDoc(sessionTempo, issued("tempo", "session", JSON.stringify(R)));
      const out = await pieceConfirm(v1, sessionTempo, `eip155:4217:${f.payer}`, p.inputs);
      if (isDeclined(out)) throw new Error(out.decline.detail);
      if (out.request?.kind !== "tempo-call") throw new Error("not tempo-call");
      expect(out.request.chainId).toBe(4217);
      await b16(v1, sessionTempo, [`eip155:42431:${f.payer}`], p.inputs);
    }));
});

describe("mpp/subscription/tempo", () => {
  const U = vectors<{
    fixed: Fixed & { request: string };
    SUB1: { expectDigest: Hex; expectSignedLength: number };
    SUB2: { expectRefChannel: string };
    buyer: { rows: { name: string; input: { presented: object } }[] };
  }>("mpp-subscription-tempo.json");
  const f = U.fixed;
  const doc = mppDoc(subscriptionTempo, issued("tempo", "subscription", f.request));
  const account = `eip155:42431:${f.payer}`;
  async function answer(r: SigningRequest): Promise<Signature> {
    if (r.kind !== "tempo-key-authorization") throw new Error(`not a key authorization: ${r.kind}`);
    return sig65(r.digest, f.payerKey);
  }
  const p: Pairing = { binding: subscriptionTempo, doc, account, answer };
  it("B6: SUB1's digest with witness H, signed by the root key; the credential is bound to H", () =>
    at(f.now, async () => {
      const { signed } = await buildAndSign(p, (r) => {
        if (r.kind !== "tempo-key-authorization") throw new Error(r.kind);
        expect(r.digest).toBe(U.SUB1.expectDigest);
        expect(r.authorization.witness).toBe(H);
      });
      const payload = (signed as unknown as { payload: { signature: Hex } }).payload;
      expect(toBytes(payload.signature).length).toBe(U.SUB1.expectSignedLength);
      expect(await subscriptionTempo.channel.ref(signed as never)).toEqual({
        network: "eip155:42431",
        channel: U.SUB2.expectRefChannel,
      });
    }));
  it("B10: an http link is unreadable, detail mpp/link-not-https; 0 fetches", () =>
    at(f.now, () => b10(mppHttpLink(doc), subscriptionTempo, account, "mpp")));
  it("B16: another namespace, and another chain, are no-payable-option before any fetch", () =>
    at(f.now, () => b16(doc, subscriptionTempo, ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:x", `eip155:1:${f.payer}`])));
  it("the Python gate's tempo_key_authorizations.json: each row's key authorization in B6's credential gives the row's answers", () =>
    at(f.now, async () => {
      // A limit reads as [token, limit, period] or [token, limit], an allowed call as [target, [[selector, [recipient,
      // ...]], ...]], with a 20-byte token, target and recipients, 4-byte selectors and canonical unsigned integers; any
      // other form is tempo/key-authorization-malformed, through bound and channel.ref alike.
      const file = JSON.parse(
        readFileSync(new URL("../../agentic-terms-py/tests/tempo_key_authorizations.json", import.meta.url), "utf8"),
      ) as { rows: { case: string; signature: Hex; expect: { bound: unknown; ref: unknown } }[] };
      expect(file.rows.length, "tempo_key_authorizations.json rows").toBeGreaterThan(0);
      expect(new Set(file.rows.map((r) => r.expect.bound === H))).toEqual(new Set([true, false]));
      const b6 = U.buyer.rows.find((r) => r.name === "B6");
      if (b6 === undefined) throw new Error("mpp-subscription-tempo.json has no B6 row");
      const answered = (r: unknown): unknown => (isRefusal(r) ? r.code : r);
      const got: Record<string, unknown> = {};
      for (const row of file.rows) {
        const presented = { ...b6.input.presented, payload: { type: "keyAuthorization", signature: row.signature } };
        got[row.case] = {
          bound: answered(await subscriptionTempo.bound(presented as never)),
          ref: answered(await subscriptionTempo.channel.ref(presented as never)),
        };
      }
      expect(got).toEqual(Object.fromEntries(file.rows.map((r) => [r.case, r.expect])));
    }));
});
