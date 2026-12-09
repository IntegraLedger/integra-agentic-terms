// `transact`'s options object holds `approver` and `resourceRequest`, and only these optional members: `inputs`,
// `ceilings`, `legalContext`, `agreementSigner`, `agreementPairings`, `approved`, `signal` and `chosen`. An options object
// holding any other key, or one that is not an object, is refused before any fetch or signer call, so a buyer's inputs
// are never silently dropped. The decline is the gate's closed `no-payable-option` with the namespace's
// `input-malformed` detail, the form the gate gives a malformed input. `confirm` and `agree` decline inputs that are not
// an object, and `agree` an approved payment not of the agreement payment's form, the same way; `transact` and `agree`
// decline a signer whose account is not a string the same way. The document, the ATR and the signer are buyer.json's.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import type { hashTypedData } from "viem";
import { exactEip3009, type PaymentRequired } from "@integraledger/lcp/x402";
import { hash } from "@integraledger/lcp";
import { agree, check, confirm, finish, transact, type Fetch, type Signer, type SigningRequest } from "../src/index.js";
import { pay } from "../src/gate.js";
import { isDeclined } from "./support.js";

import { AGREEING, CONFIRMING, GATE } from "./support.js";
const B = JSON.parse(readFileSync(new URL("../node_modules/@integraledger/lcp/vectors/buyer.json", import.meta.url), "utf8"));
const A = Uint8Array.from(Buffer.from(B.fixed.A.replace(/^0x/, ""), "hex"));
const D: PaymentRequired = B.fixed.D;

function fixture(): { fetch: Fetch & { calls: number }; signer: Signer & { calls: number } } {
  const fetch = (async () => {
    fetch.calls++;
    return new Response(new Uint8Array(A), { status: 200 });
  }) as unknown as Fetch & { calls: number };
  fetch.calls = 0;
  const key = privateKeyToAccount(B.fixed.payerKey);
  const signer = {
    account: B.fixed.account as string,
    calls: 0,
    async sign(request: SigningRequest) {
      signer.calls++;
      const r = request as unknown as { typedData: unknown };
      return key.signTypedData(r.typedData as Parameters<typeof hashTypedData>[0]);
    },
  };
  return { fetch, signer };
}

describe("transact's options object", () => {
  it.each([
    ["a bare inputs object", { recentBlockhash: "11111111111111111111111111111111" }],
    ["inputs beside an unknown key", { inputs: {}, extra: true }],
    ["an unknown key only", { agreementSinger: {} }],
    ["an array", []],
    ["null", null],
    ["a string", "inputs"],
    ["inputs that are not an object", { inputs: "recentBlockhash" }],
    ["an agreement signer with no sign function", { agreementSigner: { account: B.fixed.account } }],
    ["an agreement signer with no account", { agreementSigner: { sign: async (): Promise<string> => "0x" } }],
    [
      "an agreement signer whose account is a number",
      { agreementSigner: { account: 7, sign: async (): Promise<string> => "0x" } },
    ],
    ["an approved payment that is not an object", { approved: "yes" }],
    ["a signal that is not an AbortSignal", { signal: { aborted: false } }],
    ["absent", undefined],
  ])("%s is refused before any fetch or signer call", async (_, options) => {
    const { fetch, signer } = fixture();
    // An object is given beside the required approver and request; any other value is given as the options themselves.
    const given = typeof options === "object" && options !== null && !Array.isArray(options) ? { ...GATE, ...options } : options;
    const out = await transact(D, exactEip3009, signer, fetch, given as never);
    expect(isDeclined(out) && out.decline).toEqual({ code: "no-payable-option", detail: "x402/input-malformed" });
    expect([fetch.calls, signer.calls]).toEqual([0, 0]);
  });

  it.each([
    ["empty", {}],
    ["inputs only", { inputs: {} }],
    ["every member undefined", { inputs: undefined, agreementSigner: undefined, approved: undefined, signal: undefined }],
    ["a signal that is not aborted", { signal: new AbortController().signal }],
  ])("%s: the payment is made", async (_, options) => {
    const { fetch, signer } = fixture();
    const out = await transact(D, exactEip3009, signer, fetch, { ...GATE, ...(options as object) });
    expect(isDeclined(out)).toBe(false);
    expect(signer.calls).toBe(1);
  });
});

describe("inputs and payments the other entry points are given", () => {
  // buyer.json's B20 (confirm) and BA16 (agree): no-payable-option with x402/input-malformed, 0 fetches and 0 signer
  // calls, as transact declines them.
  it.each([
    ["a string", "x"],
    ["a number", 5],
    ["a list", []],
    ["null", null],
  ])("inputs that are %s: confirm and agree decline before any fetch or signer call", async (_, inputs) => {
    const { fetch, signer } = fixture();
    const confirmed = await confirm(D, exactEip3009, signer.account, fetch, { ...CONFIRMING, inputs: inputs as never });
    const agreed = await agree(A, B.fixed.agreement.url, signer, fetch, { ...AGREEING, inputs: inputs as never });
    for (const out of [confirmed, agreed]) {
      expect(isDeclined(out) && out.decline).toEqual({ code: "no-payable-option", detail: "x402/input-malformed" });
    }
    expect([fetch.calls, signer.calls]).toEqual([0, 0]);
  });

  it("an approved payment whose url is not a string: agree declines before any fetch or signer call", async () => {
    const { fetch, signer } = fixture();
    const approved = { url: 5, option: B.fixed.agreement.option, required: B.fixed.agreement.required };
    const out = await agree(A, B.fixed.agreement.url, signer, fetch, { ...AGREEING, approved: approved as never });
    expect(isDeclined(out) && out.decline).toEqual({ code: "no-payable-option", detail: "x402/input-malformed" });
    expect([fetch.calls, signer.calls]).toEqual([0, 0]);
  });

  // A signer whose account is not a string: transact and agree decline no-payable-option with x402/input-malformed
  // before any fetch or signer call, as they decline a malformed input. The agreement URL would answer 402 with its
  // payment request.
  it.each([
    ["no account", {}],
    ["an account that is a number", { account: 7 }],
    ["an account that is null", { account: null }],
  ])("a signer with %s: transact and agree decline before any fetch or signer call", async (_, member) => {
    const header = Buffer.from(JSON.stringify(B.fixed.agreement.required)).toString("base64");
    let fetches = 0;
    const fetch = (async () => {
      fetches++;
      return new Response(null, { status: 402, headers: { "payment-required": header } });
    }) as unknown as Fetch;
    let signs = 0;
    const signer = { ...member, sign: async () => (signs++, "0x") } as unknown as Signer;
    const transacted = await transact(D, exactEip3009, signer, fetch, GATE);
    const agreed = await agree(A, B.fixed.agreement.url, signer, fetch, AGREEING);
    for (const out of [transacted, agreed]) {
      expect(isDeclined(out) && out.decline).toEqual({ code: "no-payable-option", detail: "x402/input-malformed" });
    }
    expect([fetches, signs]).toEqual([0, 0]);
  });

  // @integraledger/lcp's hash rejects a value that is not a Uint8Array with TypeError, and the gate passes it on: a
  // caller's ATR of another type is a programming error, raised, never declined, with no check of the gate's own.
  it.each([
    ["a string", "abc"],
    ["an array of byte values", [0x61, 0x62, 0x63]],
    ["an ArrayBuffer", new ArrayBuffer(3)],
    ["a Uint16Array", new Uint16Array(3)],
    ["an object with a length", { length: 3 }],
  ])("an ATR that is %s: finish, check, pay and agree reject with the protocol package's TypeError, and nothing is fetched or signed", async (_, atr) => {
    const { fetch, signer } = fixture();
    const rejection = (run: Promise<unknown>): Promise<unknown> => run.then(() => undefined, (e: unknown) => e);
    const expected = await rejection(hash(atr as never));
    expect(expected).toBeInstanceOf(TypeError);
    const chosen = { pairing: exactEip3009.id, choice: {}, ref: "r" };
    for (const run of [
      finish(atr as never, chosen, null, exactEip3009),
      check(atr as never, {}, exactEip3009),
      pay(exactEip3009, chosen, signer, atr as never),
      agree(atr as never, B.fixed.agreement.url, signer, fetch, AGREEING),
    ]) {
      const thrown = await rejection(run);
      expect(thrown).toBeInstanceOf(TypeError);
      expect((thrown as TypeError).message).toBe((expected as TypeError).message);
    }
    expect([fetch.calls, signer.calls]).toEqual([0, 0]);
  });
});

describe("agree's options object", () => {
  // `agree`'s options object holds the required `agreementPairings` and only `approved`, `inputs`, `ceilings`, `signal`,
  // `chosen` and `charge`, the signal an AbortSignal. Any other key, a signal of another kind, or options that are not
  // an object, are declined as `transact` declines them, before any fetch or signer call. The agreement URL answers 402
  // with buyer.json's agreement payment request.
  function agreementUrl(): Fetch & { calls: number } {
    const header = Buffer.from(JSON.stringify(B.fixed.agreement.required)).toString("base64");
    const fetch = (async () => {
      fetch.calls++;
      return new Response(null, { status: 402, headers: { "payment-required": header } });
    }) as unknown as Fetch & { calls: number };
    fetch.calls = 0;
    return fetch;
  }

  it.each([
    ["an unknown key only", { extra: true }],
    ["inputs beside a key that is transact's alone", { inputs: {}, agreementSigner: {} }],
    ["a signal that is not an AbortSignal", { signal: { aborted: false } }],
    ["a signal that is a string", { signal: "stop" }],
    ["null", null],
    ["an array", []],
    ["a string", "inputs"],
  ])("%s is declined before any fetch or signer call", async (_, options) => {
    const { signer } = fixture();
    const fetch = agreementUrl();
    // An object is given beside the required agreement pairings; any other value is given as the options themselves.
    const given = typeof options === "object" && options !== null && !Array.isArray(options) ? { ...AGREEING, ...options } : options;
    const out = await agree(A, B.fixed.agreement.url, signer, fetch, given as never);
    expect(isDeclined(out) && out.decline).toEqual({ code: "no-payable-option", detail: "x402/input-malformed" });
    expect([fetch.calls, signer.calls]).toEqual([0, 0]);
  });

  it.each([
    ["empty", {}],
    ["every member undefined", { approved: undefined, inputs: undefined, signal: undefined }],
    ["a signal that is not aborted", { signal: new AbortController().signal }],
  ])("%s: the agreement payment is returned to approve, and nothing is signed", async (_, options) => {
    const { signer } = fixture();
    const fetch = agreementUrl();
    const out = await agree(A, B.fixed.agreement.url, signer, fetch, { ...AGREEING, ...(options as object) });
    expect("approve" in out).toBe(true);
    expect([fetch.calls, signer.calls]).toEqual([1, 0]);
  });
});
