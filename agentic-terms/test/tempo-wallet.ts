// A Tempo session's test wallet, for the vectors' payer (mpp-session-tempo.json fixed.payerKey): it signs a `tempo-call`
// as a 0x76 transaction of TS2's other fields, and each `eip712` request, alone or in a `batch`, with viem's
// `signTypedData`.
import { concat, keccak256, toHex, toRlp, type Hex, type TypedDataDefinition } from "viem";
import { privateKeyToAccount, sign } from "viem/accounts";
import type { Signature, SigningRequest } from "../src/index.js";

const num = (n: number | bigint): Hex => (BigInt(n) === 0n ? "0x" : toHex(BigInt(n)));

/**
 * A wallet signs an EIP-712 address by its value; viem refuses the vectors' escrow `0x4D505…`, whose case is not
 * EIP-55's, so this test wallet writes it in lower case before signing. The digest is the same.
 */
function walletTypedData(td: unknown): TypedDataDefinition {
  const t = td as TypedDataDefinition & { domain: { verifyingContract?: string } };
  const vc = t.domain.verifyingContract;
  return vc === undefined ? t : ({ ...t, domain: { ...t.domain, verifyingContract: vc.toLowerCase() } } as TypedDataDefinition);
}

/** The answer of the wallet of `payerKey` to a Tempo session's requests, with `pathUSD` as the fee token. */
export function tempoWallet(payerKey: Hex, pathUSD: Hex): (r: SigningRequest) => Promise<Signature> {
  const key = privateKeyToAccount(payerKey);
  return async (r) => {
    if (r.kind === "eip712") return key.signTypedData(walletTypedData(r.typedData));
    if (r.kind === "batch") return Promise.all(r.requests.map((q) => key.signTypedData(walletTypedData((q as { typedData: unknown }).typedData))));
    if (r.kind !== "tempo-call") throw new Error(r.kind);
    const fields = [num(r.chainId), num(1), num(2), num(200000), [[r.call.to, "0x", r.call.data]], [], toHex((1n << 256n) - 1n), "0x", num(r.validBefore), "0x", pathUSD, "0x", []] as const;
    const s = await sign({ hash: keccak256(concat(["0x76", toRlp(fields as never)])), privateKey: payerKey });
    return concat(["0x76", toRlp([...fields, concat([s.r, s.s, toHex(Number(s.v), { size: 1 })])] as never)]);
  };
}
