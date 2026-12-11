/**
 * The buyer piece for `x402/exact/polkadot/lcp-assets-remark`: the request is the profile's call, built by the pallet and
 * call indices of the runtime the caller read with the protocol package's `polkadotRuntime(reader, block)` and gave as
 * the input `runtime`; the gate reads no ledger. The wallet signs the call as a v4 extrinsic with its own extensions,
 * under that runtime, and answers the extrinsic's bytes in `0x` hex.
 */
import type { AtrHash, Json, Refusal } from "@integraledger/lcp/core";
import { exactPolkadotRemark, ss58Decode, type PolkadotRuntime, type PolkadotUnsigned } from "@integraledger/lcp/polkadot";
import type { BuyerPiece, Chosen, Inputs, Presented, Read, Signature, SigningRequest } from "../types.js";
import { bytesOf, choiceOf, isObject, isRefusal, refuse, x402Chosen } from "./common.js";
import { identified, railOption } from "./x402-account-rails.js";

const PAIRING = "x402/exact/polkadot/lcp-assets-remark";

/** The build's result with the runtime its call is built for, which the request names. */
interface Built {
  readonly runtime: PolkadotRuntime;
  readonly unsigned: PolkadotUnsigned;
}

function isBuilt(v: unknown): v is Built {
  return isObject(v) && isObject(v["runtime"]) && isObject(v["unsigned"]);
}

/** What names a runtime: its network, `specName`, `specVersion` and `codeHash`, the members lcp holds its layout by. */
function nameOf(runtime: unknown): string | undefined {
  if (!isObject(runtime)) return undefined;
  const { network, specName, specVersion, codeHash } = runtime;
  return typeof network === "string" && typeof specName === "string" && typeof specVersion === "number" && typeof codeHash === "string"
    ? JSON.stringify([network, specName, specVersion, codeHash])
    : undefined;
}

/**
 * Each runtime the protocol package's build took in this process, by its name. A choice that crossed JSON names its
 * runtime by those members alone, and is built for the runtime of that name the build took; a runtime the build never
 * took is refused by it (`polkadot/wrong-reader`).
 */
const TAKEN = new Map<string, PolkadotRuntime>();

export const x402ExactPolkadotLcpAssetsRemark: BuyerPiece = Object.freeze({
  /** The option on the account's network, with the caller's `runtime`, the value `polkadotRuntime` answered, if given. */
  choose(read: Read, account: string, inputs: Inputs, _now: number, ref: string): Chosen | Refusal {
    const o = railOption(read, account, ["polkadot"], PAIRING, (a) => !isRefusal(ss58Decode(a)));
    if (isRefusal(o)) return o;
    const runtime = inputs["runtime"];
    const given = runtime === undefined ? {} : { runtime: runtime as Json };
    return x402Chosen(PAIRING, { required: o.required, accepted: o.accepted, ...given }, ref);
  },
  /** The choice, its runtime the one the build took under the same name where it took one. */
  choice(chosen: Chosen): unknown {
    const c = choiceOf(chosen);
    if (c === undefined) return refuse("x402/choice-malformed");
    const name = nameOf(c["runtime"]);
    const taken = name === undefined ? undefined : TAKEN.get(name);
    return taken === undefined ? c : { ...c, runtime: taken };
  },
  /**
   * The protocol package's build over the option and the runtime, with that runtime beside it; a choice with no runtime,
   * `polkadot/input-missing`, after H is compared.
   */
  async build(choice: unknown, h: AtrHash): Promise<Built | Refusal> {
    const c = isObject(choice) ? choice : {};
    if (c["runtime"] === undefined) return refuse("polkadot/input-missing");
    const unsigned = await exactPolkadotRemark.build(c as unknown as Parameters<typeof exactPolkadotRemark.build>[0], h);
    if (isRefusal(unsigned)) return unsigned;
    const runtime = c["runtime"] as PolkadotRuntime;
    const name = nameOf(runtime);
    if (name !== undefined && !TAKEN.has(name)) TAKEN.set(name, runtime);
    return { runtime, unsigned };
  },
  /** The profile's call as built, naming the runtime it is built for. */
  request(built: unknown): SigningRequest | Refusal {
    if (!isBuilt(built)) return refuse("x402/choice-malformed");
    return { ...built.unsigned.request, runtime: built.runtime };
  },
  async complete(built: unknown, signature: Signature, chosen: Chosen): Promise<Presented | Refusal> {
    if (!isBuilt(built)) return refuse("x402/choice-malformed");
    const extrinsic = bytesOf(signature);
    if (extrinsic === undefined || extrinsic.length === 0) return refuse("x402/signature-malformed");
    return identified(built.unsigned.complete(extrinsic), chosen);
  },
});
