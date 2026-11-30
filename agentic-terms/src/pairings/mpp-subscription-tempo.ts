/**
 * The buyer piece for `mpp/subscription/tempo`: the payer's account signs the key authorization's digest, by its own key
 * or, for a configurable account (`0x05`), by its owners' approvals.
 */
export { mppSubscriptionPiece as mppSubscriptionTempo } from "./mpp-session.js";
