// The ATR's binding slot holds an option as it was tied, before the seller wrote the agreement its payment follows,
// after H; the pairing's `unplaced` leaves that agreement out, on every x402 and MPP pairing (lcp 0.9.1), so the gate
// holds an option or challenge that states its agreement to the slot's member without it. Each row of
// unplaced-agreement.json is one pairing's option from its own vector file, stated with an agreement by lcp's
// `withAgreement`, and lcp's `unplaced` of that (`held`): the slot listing `held` holds the stated option chosen, and
// the slot listing the stated option itself does not. The Python gate runs the same rows (test_unplaced_agreement.py).
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { BINDINGS } from "@integraledger/lcp";
import type { Binding } from "../src/index.js";
import { slotHolds } from "../src/checks.js";

type Row = { pairing: string; at: string; stated: unknown; held: unknown };
const ROWS = (JSON.parse(readFileSync(new URL("./unplaced-agreement.json", import.meta.url), "utf8")) as { rows: Row[] }).rows;
const PAIRINGS = new Map((BINDINGS as unknown as readonly Binding[]).map((b) => [String(b.id), b]));
const isX402OrMpp = (id: string): boolean => id.startsWith("x402/") || id.startsWith("mpp/");

const slot = (pairing: string, member: unknown) =>
  pairing.startsWith("x402/") ? { x402: { accepts: [member] } } : { mpp: { challenges: [member] } };

describe("the ATR's slot holds an option that states its agreement, on every x402 and MPP pairing", () => {
  it("checks every x402 and MPP pairing of the protocol package", () => {
    expect(ROWS.map((r) => r.pairing).sort()).toEqual([...PAIRINGS.keys()].filter(isX402OrMpp).sort());
  });

  it.each(ROWS.map((r) => [r.pairing, r] as const))("%s", async (pairing, row) => {
    const binding = PAIRINGS.get(pairing)!;
    const choice = pairing.startsWith("x402/") ? { accepted: row.stated } : { challenge: row.stated };
    const chosen = { pairing, choice: choice as never, ref: "stated" };
    expect(await slotHolds(binding, chosen, slot(pairing, row.held))).toBeUndefined();
    expect((await slotHolds(binding, chosen, slot(pairing, row.stated)))?.decline.code).toBe("option-not-in-atr");
  });
});
