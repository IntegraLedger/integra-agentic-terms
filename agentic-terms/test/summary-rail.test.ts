// The approval summary of the Casper, Starknet, Concordium, Polkadot, Aptos, Cardano and Sui requests (profile
// buyer-gate.md, rule 13), over summary-rail.json, which the Python tests run too. Each row's request is built by the
// pairing's buyer piece from the protocol package's buyer row B2 of the row's file, its document, account, inputs and
// time, over the ATR abc; its summary is the row's expect with the ATR's bytes. Every expected value is read from the
// vectors file's rows the row names.
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { BINDINGS } from "@integraledger/lcp";
import { MPP_BINDINGS } from "@integraledger/lcp/mpp";
import { summaryOf } from "../src/summary.js";
import type { Binding, Inputs } from "../src/index.js";
import { ABC, isDeclined, pieceConfirm, polkadotRuntimeOf, vectors } from "./support.js";

interface Row {
  pairing: string;
  file: string;
  from: string;
  expect: Record<string, unknown>;
}
interface BuyerRow {
  name: string;
  pairing: string;
  input: { doc: unknown; account: string; inputs?: Inputs; now?: number };
}

const ROWS: Row[] = JSON.parse(readFileSync(new URL("./summary-rail.json", import.meta.url), "utf8")).rows;
/**
 * The inputs a buyer reads from its own node beside a B2 row's: for Polkadot, the runtime the protocol package's
 * `polkadotRuntime` reads, Polkadot Asset Hub's latest that polkadot-runtime-metadata.json records.
 */
const READ: { readonly [pairing: string]: Inputs } = {
  "x402/exact/polkadot/lcp-assets-remark": { runtime: await polkadotRuntimeOf("statemint-2007000-v16") },
};

const bindingOf = (id: string): Binding => {
  const b = [...BINDINGS, ...MPP_BINDINGS].find((x) => x.id === id);
  if (b === undefined) throw new Error(`no pairing ${id}`);
  return b as unknown as Binding;
};

const realNow = Date.now;
afterEach(() => {
  Date.now = realNow;
});

describe("summary-rail.json: the summary of the request each pairing's piece builds from its B2 row", () => {
  for (const row of ROWS) {
    it(`${row.pairing} (${row.file} B2, expect from ${row.from})`, async () => {
      const b2 = vectors<{ buyer: { rows: BuyerRow[] } }>(row.file).buyer.rows.find((r) => r.name === "B2" && r.pairing === row.pairing);
      if (b2 === undefined) throw new Error(`${row.file} has no B2 row for ${row.pairing}`);
      const now = b2.input.now;
      if (now !== undefined) Date.now = () => now * 1000;
      const inputs = { ...(b2.input.inputs ?? {}), ...READ[row.pairing] };
      const built = await pieceConfirm(structuredClone(b2.input.doc), bindingOf(row.pairing), b2.input.account, inputs);
      if (isDeclined(built)) throw new Error(`${built.decline.code}: ${built.decline.detail}`);
      if (built.request === null) throw new Error("nothing to sign");
      expect(await summaryOf(row.pairing, built.request, ABC)).toEqual({ ...row.expect, atr: ABC });
    });
  }
});
