// B2 and B6 for the x402 EVM breadth pairings. Expected digests, signatures and salts are the vector files'; the payer is the published Anvil key #0 the files name.
import { describe, expect, it } from "vitest";
import { encodeAbiParameters, hashTypedData, type TypedDataDefinition } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  authCaptureEip3009,
  authCapturePermit2,
  exactEip3009,
  exactErc7710,
  exactErc7710Salt,
  exactPermit2,
  exactTempoSettlement,
  uptoPermit2,
  type PaymentRequired,
  type PaymentRequirements,
} from "@integraledger/lcp/x402";
import { pairingOf, type AtrHash } from "@integraledger/lcp";
import { permit2TypedData } from "@integraledger/lcp/evm";
import type { Binding, SigningRequest } from "../src/index.js";
import { buildAndSign, H, LINK, vectors, type Pairing } from "./support.js";

type Fixed = {
  option: PaymentRequirements;
  payer: `0x${string}`;
  payerKey: `0x${string}`;
  now: number;
  resource: { url: string };
};

/** The seller's document for the fixed option, as the pairing's `advertise` places H and the link. */
function docOf(binding: Binding, f: Fixed, h: AtrHash = H): PaymentRequired {
  const base: PaymentRequired = { x402Version: 2, resource: f.resource, accepts: [f.option] } as PaymentRequired;
  const placed = (binding as unknown as { advertise(d: PaymentRequired, h: string, l: string, o: unknown): unknown })
    .advertise(base, h, LINK, f.option);
  if (typeof placed === "object" && placed !== null && "refused" in placed) throw new Error(JSON.stringify(placed));
  return placed as PaymentRequired;
}

function typedDataOf(r: SigningRequest): TypedDataDefinition {
  if (r.kind !== "eip712") throw new Error(`not eip712: ${r.kind}`);
  return r.typedData as unknown as TypedDataDefinition;
}

const eip712 = (f: Fixed) => (r: SigningRequest) => privateKeyToAccount(f.payerKey).signTypedData(typedDataOf(r));

function eip712Pairing(binding: Binding, f: Fixed): Pairing {
  return { binding, doc: docOf(binding, f), placed: (h) => docOf(binding, f, h), account: `${f.option.network}:${f.payer}`, answer: eip712(f) };
}

/** Freezes the clock at the vectors' `now`, and restores it. */
async function at<T>(now: number, run: () => Promise<T>): Promise<T> {
  const real = Date.now;
  Date.now = () => now * 1000;
  try {
    return await run();
  } finally {
    Date.now = real;
  }
}

type Row = { expectDigest: string; expectSignature?: string };
const file = <K extends string>(name: string, row: K): [Fixed, Row] => {
  const v = vectors<{ fixed: Fixed } & { [k in K]: Row }>(name);
  return [v.fixed, v[row]];
};
const rows: [string, Binding, [Fixed, Row]][] = [
  ["x402/exact/eip155/permit2", exactPermit2, file("x402-exact-eip155-permit2.json", "EV1")],
  ["x402/upto/eip155/permit2", uptoPermit2, file("x402-upto-eip155-permit2.json", "EV2")],
  ["x402/auth-capture/eip155/eip3009", authCaptureEip3009, file("x402-auth-capture-eip155-eip3009.json", "EV4")],
  ["x402/auth-capture/eip155/permit2", authCapturePermit2, file("x402-auth-capture-eip155-permit2.json", "EV4")],
];

describe.each(rows)("%s", (_id, binding, [fixed, v]) => {
  const p = eip712Pairing(binding, fixed);
  it("B6: the request's digest is the vectors', and the Anvil key's signature completes a payment bound to H", () =>
    at(fixed.now, async () => {
      await buildAndSign(p, async (r) => {
        const td = typedDataOf(r);
        expect(hashTypedData(td)).toBe(v.expectDigest);
        if (v.expectSignature !== undefined) expect(await eip712(fixed)(r)).toBe(v.expectSignature);
      });
    }));
});

describe("x402/exact/eip155/erc7710-salt", () => {
  type Leaf = { delegate: string; delegator: string; authority: string; caveats: unknown[]; salt: string };
  const ES = vectors<{
    fixed: Fixed & { delegationManager: `0x${string}`; leaf: Leaf; delegationDomain: TypedDataDefinition["domain"] };
    EV8: { expectSignature: string; expectContextSha256: string };
  }>("x402-exact-eip155-erc7710-salt.json");
  const f = ES.fixed;
  const delegationTypes = {
    Delegation: [
      { name: "delegate", type: "address" },
      { name: "delegator", type: "address" },
      { name: "authority", type: "bytes32" },
      { name: "caveats", type: "Caveat[]" },
      { name: "salt", type: "uint256" },
    ],
    Caveat: [
      { name: "enforcer", type: "address" },
      { name: "terms", type: "bytes" },
    ],
  } as const;
  const delegationAbi = [
    {
      type: "tuple[]",
      components: [
        { name: "delegate", type: "address" },
        { name: "delegator", type: "address" },
        { name: "authority", type: "bytes32" },
        {
          name: "caveats",
          type: "tuple[]",
          components: [
            { name: "enforcer", type: "address" },
            { name: "terms", type: "bytes" },
            { name: "args", type: "bytes" },
          ],
        },
        { name: "salt", type: "uint256" },
        { name: "signature", type: "bytes" },
      ],
    },
  ] as const;

  /** The buyer's delegation tooling: the leaf delegation with the request's salt, signed by the Anvil key. */
  const answer = (manager: `0x${string}`) => async (r: SigningRequest) => {
    if (r.kind !== "erc7710") throw new Error(`not erc7710: ${r.kind}`);
    const leaf = { ...f.leaf, salt: BigInt(r.salt) };
    const signature = await privateKeyToAccount(f.payerKey).signTypedData({
      domain: f.delegationDomain,
      types: delegationTypes,
      primaryType: "Delegation",
      message: leaf as never,
    });
    // EV8's signature is over the vector's H as the salt; through the gate over another ATR the salt is that ATR's H.
    if (BigInt(r.salt) === BigInt(H)) expect(signature).toBe(ES.EV8.expectSignature);
    const permissionContext = encodeAbiParameters(delegationAbi, [[{ ...leaf, signature } as never]]);
    return { delegationManager: manager, permissionContext, delegator: f.payer };
  };
  const p: Pairing = {
    binding: exactErc7710Salt,
    doc: docOf(exactErc7710Salt, f),
    placed: (h) => docOf(exactErc7710Salt, f, h),
    // A delegation signs no end: the gate pays it only where the caller raises its ceiling to "no-end".
    ceilings: { "x402/exact/eip155/erc7710-salt": "no-end" },
    account: `${f.option.network}:${f.payer}`,
    answer: answer(f.delegationManager),
  };
  it("B6: the request carries salt = H; the signed leaf's context completes a payment bound to H", () =>
    at(f.now, async () => {
      await buildAndSign(p, (r) => {
        if (r.kind !== "erc7710") throw new Error(r.kind);
        expect(r.salt).toBe(H);
        expect(r.payTo).toBe(f.option.payTo);
      });
    }));

  // x402/exact/eip155/erc7710, the unsigned level (EV7): the same tooling under another delegation manager; H rides in
  // the echoed legal context, so the pairing has no public proof and its offer names the agreement URL. Each breadth
  // pairing adds its own B2 and B6.
  describe("x402/exact/eip155/erc7710", () => {
    const E = vectors<{
      fixed: Fixed;
      EV7: { otherManager: `0x${string}`; expectBound: string; expectPairingOfPayment: string };
    }>("x402-exact-eip155-erc7710.json");
    const q: Pairing = {
      binding: exactErc7710,
      doc: docOf(exactErc7710, E.fixed),
      placed: (h) => docOf(exactErc7710, E.fixed, h),
      // A delegation signs no end: the gate pays it only where the caller raises its ceiling to "no-end".
      ceilings: { "x402/exact/eip155/erc7710": "no-end" },
      account: `${E.fixed.option.network}:${E.fixed.payer}`,
      answer: answer(E.EV7.otherManager),
    };
    it("B6: the request carries salt = H; the payment is bound to EV7's H through the echoed legal context", () =>
      at(E.fixed.now, async () => {
        const { signed } = await buildAndSign(q, (r) => {
          if (r.kind !== "erc7710") throw new Error(r.kind);
          expect(r.salt).toBe(H);
          expect(r.payTo).toBe(E.fixed.option.payTo);
        });
        expect(pairingOf((signed as { accepted: PaymentRequirements }).accepted)).toBe(E.EV7.expectPairingOfPayment);
        expect(await exactErc7710.bound(signed as never)).toBe(E.EV7.expectBound);
      }));
  });
});

// The files' agreedRefusals rows, each with the input it carries: a row with choice is build's choice, with the file's
// H; a row with permitted is permit2TypedData over EV1's chain id, spender, nonce and deadline.
type AgreedRow = { case: string; expect: string; choice?: unknown; permitted?: unknown };
type AgreedFile = {
  fixed: Fixed & { H: string };
  EV1?: { expectSpender: `0x${string}`; expectNonceDecimal: string; expectDeadline: string };
  agreedRefusals?: { rows: AgreedRow[] };
};
const AGREED_FILES = [
  [exactPermit2, "x402-exact-eip155-permit2.json"],
  [uptoPermit2, "x402-upto-eip155-permit2.json"],
  [exactErc7710, "x402-exact-eip155-erc7710.json"],
  [exactErc7710Salt, "x402-exact-eip155-erc7710-salt.json"],
  [authCaptureEip3009, "x402-auth-capture-eip155-eip3009.json"],
  [authCapturePermit2, "x402-auth-capture-eip155-permit2.json"],
] as const;
const agreed = AGREED_FILES.flatMap(([binding, name]) => {
  const v = vectors<AgreedFile>(name);
  return (v.agreedRefusals?.rows ?? []).map((row) => ({ binding, v, row, name }));
});

describe("x402/exact/eip155/tempo-settlement", () => {
  const v = vectors<{ fixed: Omit<Fixed, "option"> & { O: PaymentRequirements; link: string }; client: { digest: string; payment: unknown }[] }>(
    "x402-exact-eip155-tempo-settlement.json",
  );
  const f: Fixed = { ...v.fixed, option: v.fixed.O };
  it("B6: the digest and the payment are those mppx's client makes with H for its random bytes", () =>
    at(f.now, async () => {
      const { signed } = await buildAndSign(eip712Pairing(exactTempoSettlement as unknown as Binding, f), (r) =>
        expect(hashTypedData(typedDataOf(r))).toBe(v.client[0]!.digest),
      );
      const payment = v.client[0]!.payment as { payload: unknown; accepted: unknown };
      expect({ payload: (signed as typeof payment).payload, accepted: (signed as typeof payment).accepted }).toEqual({ payload: payment.payload, accepted: payment.accepted });
    }));
});

it("agreedRefusals: each file holds rows, and each row's input gives the row's refusal", async () => {
  for (const [, name] of AGREED_FILES) {
    expect(agreed.some((a) => a.name === name), `${name} holds agreedRefusals rows`).toBe(true);
  }
  for (const { binding, v, row } of agreed) {
    let got: unknown;
    if ("choice" in row) {
      got = await binding.build(row.choice as never, v.fixed.H as never);
    } else if ("permitted" in row && v.EV1 !== undefined) {
      got = permit2TypedData({
        chainId: Number(v.fixed.option.network.slice("eip155:".length)),
        permitted: row.permitted as never,
        spender: v.EV1.expectSpender,
        nonce: BigInt(v.EV1.expectNonceDecimal),
        deadline: BigInt(v.EV1.expectDeadline),
      });
    } else {
      throw new Error(`no input this runner reads: ${row.case}`);
    }
    expect(got, row.case).toEqual({ refused: true, code: row.expect });
  }
});

// x402-exact-eip155-eip3009.json's agreedRefusals rows that carry an input: a choice is build's choice, with H; an
// info replaces V5's document's extensions.legalContext.info, a legalContext that document's extensions.legalContext
// and an accepts that document's accepts, for read; an accepted replaces V1's option in build's choice, as the one
// entry of required.accepts and as accepted.
it("x402/exact/eip155/eip3009 agreedRefusals: each row's choice, info, legalContext, accepts or accepted gives the row's refusal", async () => {
  const INPUTS = ["choice", "info", "legalContext", "accepts", "accepted"] as const;
  type Row = { case: string; expect: string } & Partial<Record<(typeof INPUTS)[number], unknown>>;
  const v = vectors<{
    fixed: { H: string; payer: string; now: number; resource: { url: string } };
    V5: { expectDocument: unknown };
    agreedRefusals: { rows: Row[] };
  }>("x402-exact-eip155-eip3009.json");
  const rows = v.agreedRefusals.rows.filter((r) => INPUTS.some((key) => key in r));
  for (const key of INPUTS) expect(rows.some((r) => key in r), `an eip3009 agreedRefusals row carries ${key}`).toBe(true);
  for (const row of rows) {
    const doc = structuredClone(v.V5.expectDocument) as { accepts: unknown; extensions: { legalContext: unknown } };
    let got: unknown;
    if ("choice" in row) {
      got = await exactEip3009.build(row.choice as never, v.fixed.H as never);
    } else if ("accepted" in row) {
      const required = { x402Version: 2, resource: v.fixed.resource, accepts: [row.accepted] };
      const choice = { required, accepted: row.accepted, from: v.fixed.payer, now: v.fixed.now };
      got = await exactEip3009.build(choice as never, v.fixed.H as never);
    } else if ("info" in row) {
      doc.extensions.legalContext = { ...(doc.extensions.legalContext as object), info: row.info };
      got = await exactEip3009.read(doc as never);
    } else if ("legalContext" in row) {
      doc.extensions.legalContext = row.legalContext;
      got = await exactEip3009.read(doc as never);
    } else {
      doc.accepts = row.accepts;
      got = await exactEip3009.read(doc as never);
    }
    expect(got, row.case).toEqual({ refused: true, code: row.expect });
  }
});
