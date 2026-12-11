/**
 * The two members a seller's offer may state beside its terms: `legalContextPosition`, the block the seller read before
 * it made H, and, at coverage `none`, `legalContextAgreement`, the agreement the payment follows. The gate reads no
 * ledger, so it checks their form alone, by the protocol package's own readers, and holds a stated agreement
 * transaction to the agreement it holds for the ATR.
 */
import { isRefusal } from "./pairings/common.js";
import type { AgreementReceipt, Chosen } from "./types.js";
import { agreementOf as mppAgreementOf, positionOf as mppPositionOf } from "@integraledger/lcp/mpp";
import { agreementOf as x402AgreementOf, positionOf as x402PositionOf } from "@integraledger/lcp/x402";

const FAULT = /\/(issue-position|agreement)-malformed$/;

/**
 * The protocol package's code for the first option of `options`, x402's or MPP's challenges, whose stated position or
 * agreement is malformed; undefined where none is. The package's reads pass over such an option, so it is never paid:
 * this names why, where no other option can be.
 */
export function statedFault(protocol: string, options: unknown): string | undefined {
  if ((protocol !== "x402" && protocol !== "mpp") || !Array.isArray(options)) return undefined;
  for (const option of options.slice(0, 32)) {
    if (typeof option !== "object" || option === null) continue;
    const read = protocol === "x402" ? [x402PositionOf(option), x402AgreementOf(option)] : [mppPositionOf(option), mppAgreementOf(option)];
    for (const r of read) if (isRefusal(r) && FAULT.test(r.code)) return r.code;
  }
  return undefined;
}

/** A transaction's id in one spelling: 32 bytes of hex in lower case with no `0x`, a Hedera id in the Mirror Node's form. */
function spelled(id: string): string {
  if (/^(0x)?[0-9a-f]{64}$/i.test(id)) return id.toLowerCase().replace(/^0x/, "");
  return id.replace(/^([0-9]+\.[0-9]+\.[0-9]+)@([0-9]+)\.([0-9]+)$/, "$1-$2-$3");
}

/**
 * Whether the charge `chosen` states, in `legalContextAgreement`, an agreement transaction other than the one
 * `receipt` names, the agreement the gate holds for the ATR. A charge that states none, or a block, states no other.
 */
export function statesAnotherAgreement(chosen: Chosen, receipt: AgreementReceipt): boolean {
  const { accepted, challenge } = chosen.choice;
  const stated = accepted !== undefined ? x402AgreementOf(accepted) : challenge !== undefined ? mppAgreementOf(challenge) : undefined;
  if (stated === undefined || isRefusal(stated) || !("transaction" in stated)) return false;
  return spelled((stated as { transaction: string }).transaction) !== spelled(receipt.transaction);
}
