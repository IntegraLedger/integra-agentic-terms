/**
 * The buyer piece for `x402/exact/eip155/tempo-settlement`: EIP-3009's typed data to Tempo's deposit address, whose
 * nonce the protocol package makes from H, as its salt, and the option's `extra.tempoSettlement`
 * (`tempoSettlementNonce`); the completed payment carries H beside the signature as `tempoSettlementSalt`.
 */
import { evmX402Piece } from "./evm-x402.js";

export const x402ExactEip155TempoSettlement = evmX402Piece("x402/exact/eip155/tempo-settlement");
