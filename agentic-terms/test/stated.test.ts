// The members an offer may state beside its terms: legalContextPosition and, at coverage none, legalContextAgreement
// (the protocol package's profile read-status, rules 4 and 7). Each malformed value is a refused row of its
// position-at-issue.json or legal-context-agreement.json, carried by the option or challenge of a pairing's own B2 row,
// and the gate's detail is the row's code. The stated agreements are legal-context-agreement.json's own.
import { describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import type { TypedDataDefinition } from "viem";
import { evmAuthorization, evmHash, type MppChallenge } from "@integraledger/lcp/mpp";
import { exactEip3009, exactGatewayBatched, withAgreement, type PaymentRequired, type PaymentRequirements } from "@integraledger/lcp/x402";
import { confirm, transact, type Binding, type SigningRequest } from "../src/index.js";
import { slotHolds } from "../src/checks.js";
import { A, AGREEMENT_URL, code, CONFIRMING, counting, GATE, HA, LINK, RECEIPT, serving, vectors } from "./support.js";

type Option = PaymentRequirements & { network: string; extra: Record<string, unknown> };
type Rows = {
  x402: { option: Option }[];
  x402Refused: { case: string; option: Option; expect: string }[];
  mpp: { case: string; challenge: MppChallenge }[];
  mppRefused: { case: string; challenge: MppChallenge & { opaque: string }; expect: string }[];
};
const FILES = ["position-at-issue.json", "legal-context-agreement.json"] as const;
const AGREED = vectors<Rows>("legal-context-agreement.json");
const b2 = <T>(file: string, pairing: string) =>
  vectors<{ buyer: { rows: { name: string; pairing: string; input: T }[] } }>(file).buyer.rows.find((r) => r.name === "B2" && r.pairing === pairing)!.input;

const decoded = (s: string): Record<string, unknown> => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));

describe("an offer whose stated position or agreement is malformed is refused with the protocol package's code", () => {
  const x402 = b2<{ doc: { accepts: Option[] }; account: string }>("x402-exact-eip155-eip3009.json", "x402/exact/eip155/eip3009");
  const mpp = b2<{ doc: (MppChallenge & { opaque: string })[]; account: string }>("mpp-charge-evm-authorization.json", "mpp/charge/evm/authorization");
  for (const file of FILES) {
    for (const row of vectors<Rows>(file).x402Refused.filter((r) => r.option.network.startsWith("eip155:"))) {
      it(`x402, ${row.expect}: ${row.case}`, async () => {
        const doc = structuredClone(x402.doc);
        doc.accepts[0]!.extra = { ...doc.accepts[0]!.extra, ...row.option.extra };
        const fetch = serving(A);
        const out = await confirm(doc, exactEip3009 as unknown as Binding, x402.account, fetch, CONFIRMING);
        expect([out, fetch.calls]).toEqual([{ decline: { code: "offer-unreadable", detail: row.expect } }, 0]);
      });
    }
    for (const row of vectors<Rows>(file).mppRefused) {
      it(`mpp, ${row.expect}: ${row.case}`, async () => {
        const [c] = mpp.doc;
        const opaque = Buffer.from(JSON.stringify({ ...decoded(c!.opaque), ...decoded(row.challenge.opaque) })).toString("base64url");
        const fetch = serving(A);
        const out = await confirm([{ ...c, opaque }], evmAuthorization as unknown as Binding, mpp.account, fetch, CONFIRMING);
        expect([out, fetch.calls]).toEqual([{ decline: { code: "no-payable-option", detail: row.expect } }, 0]);
      });
    }
  }
});

describe("the ATR's mpp slot, which holds a challenge as tied before its agreement", () => {
  const tied = AGREED.mpp.find((r) => r.case === "no member")!.challenge;
  for (const row of AGREED.mpp) {
    it(`holds the challenge once it states its agreement: ${row.case}`, async () => {
      const chosen = { pairing: "mpp/charge/evm/hash", choice: { challenge: row.challenge as never }, ref: "r" };
      expect(await slotHolds(evmHash as unknown as Binding, chosen, { mpp: { challenges: [tied] } })).toBeUndefined();
    });
  }
});

describe("a stated agreement transaction that is not the one the gate holds for the ATR", () => {
  const V = vectors<{ fixed: { O1: PaymentRequirements; resource: { url: string }; payer: string; payerKey: `0x${string}`; minValiditySeconds: number } }>(
    "x402-exact-eip155-gateway-batched.json",
  ).fixed;
  const paid = async (agreement: unknown) => {
    const o = withAgreement(V.O1, agreement as never);
    if ("refused" in o) throw new Error(o.code);
    const doc = exactGatewayBatched.advertise({ x402Version: 2, resource: V.resource, accepts: [o] } as PaymentRequired, HA, LINK, o, AGREEMENT_URL);
    const signer = counting(`${V.O1.network}:${V.payer}`, async (r: SigningRequest) =>
      privateKeyToAccount(V.payerKey).signTypedData((r as { typedData: unknown }).typedData as TypedDataDefinition),
    );
    const out = await transact(doc, exactGatewayBatched as unknown as Binding, signer, serving(A), { ...GATE, inputs: { minValiditySeconds: V.minValiditySeconds } });
    return [code(out), signer.requests.length];
  };
  const [other, block] = [AGREED.x402[0]!.option.extra["legalContextAgreement"], AGREED.x402[1]!.option.extra["legalContextAgreement"]];

  it("is declined agreement-failed, and nothing is signed", async () => {
    expect(await paid(other)).toEqual(["agreement-failed", 0]);
  });
  it("the receipt's own transaction is paid, and so is a stated block", async () => {
    expect(await paid({ transaction: RECEIPT.transaction })).toEqual([undefined, 1]);
    expect(await paid(block)).toEqual([undefined, 1]);
  });
});
