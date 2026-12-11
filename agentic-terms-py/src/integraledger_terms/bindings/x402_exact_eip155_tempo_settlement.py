"""The buyer half of the pairing x402/exact/eip155/tempo-settlement: read, build with complete, bound and broadcaster.

x402's exact with EIP-3009, settled by Tempo's facilitator: the payer signs a TransferWithAuthorization to Tempo's
deposit address whose nonce is made from H, as its salt, and the seller's address on Tempo (tempo_settlement_nonce), and
the payment carries H beside the signature as tempoSettlementSalt (lcp profile
x402-exact-eip155-tempo-settlement.md). Nothing here fetches, hashes an ATR or signs.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from .._core import AtrHash
from .._types import Act, Advertised, AgreementData, Broadcaster, Coverage, Json, Refusal
from ._evm import eip3009_typed_data, signable_address
from ._lcp import checksum_refusal, is_address, normal_hash, safe_int, uint256_of
from ._tempo_settlement import asks_tempo_binding, tempo_settlement_nonce
from ._x402 import (
    MAX_SIGNATURE_BYTES,
    accepted_by,
    chosen,
    is_amount,
    legal_context_of,
    payment_with,
    read_for,
    timeout_seconds,
    x402_broadcaster,
)
from .x402_evm import Unsigned

ID = "x402/exact/eip155/tempo-settlement"
# The one value of extra.tempoSettlementBinding this pairing signs.
BINDING = "nonce-v1"
# validAfter is the signing time less 600 seconds, as the stock client signs it.
_VALID_BEFORE_SIGNING = 600
# The shortest signature complete takes: r, s and v.
_MIN_SIGNED_BYTES = 65
_HEX_BYTES = re.compile(r"0x(?:[0-9a-fA-F]{2})*")
_MEMBERS = ("from", "to", "value", "validAfter", "validBefore", "nonce")


def _is_hex_bytes(s: object, least: int) -> bool:
    return isinstance(s, str) and _HEX_BYTES.fullmatch(s) is not None and least <= (len(s) - 2) // 2 <= MAX_SIGNATURE_BYTES


def _non_empty(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _filter(o: Mapping[str, Any]) -> Literal[True] | Refusal | None:
    """True for an option that asks for Tempo's settlement binding (asks_tempo_binding) where this pairing can pay it;
    None for any other option. Of those, a non-empty extra.splits is x402/splits-not-carried; a binding that is not
    nonce-v1, an extra.tempoSettlement, asset or payTo that is not an address, one not paid by EIP-3009 under the asset's
    own domain, or an amount or maxTimeoutSeconds the payment cannot carry is x402/option-malformed, and where the first
    address that fails fails only its checksum, eip155/address-checksum."""
    if not asks_tempo_binding(o):
        return None
    extra = o["extra"]
    if "splits" in extra and extra["splits"] != []:
        return Refusal("x402/splits-not-carried")
    if extra["tempoSettlementBinding"] != BINDING:
        return Refusal("x402/option-malformed")
    addresses = [extra.get("tempoSettlement"), o.get("asset"), o.get("payTo")]
    if "verifyingContract" in extra:
        addresses.append(extra["verifyingContract"])
    payable = (
        all(is_address(a) for a in addresses)
        and all(a.lower() == addresses[1].lower() for a in addresses[3:])
        and extra.get("assetTransferMethod", "eip3009") == "eip3009"
        and extra.get("paymentFlow", "authorization") in ("authorization", "upfront")
        and _non_empty(extra.get("name"))
        and _non_empty(extra.get("version"))
        # Circle's batched payment signs under the Gateway Wallet's domain, not the token's.
        and extra["name"] != "GatewayWalletBatched"
        and is_amount(o.get("amount"))
        and uint256_of(o.get("amount")) is not None
        and timeout_seconds(o.get("maxTimeoutSeconds")) is not None
    )
    return True if payable else checksum_refusal(*addresses) or Refusal("x402/option-malformed")


_READ = read_for(_filter)


def _payment_of(presented: object) -> Mapping[str, Any] | Refusal:
    """The payment's shape as this pairing requires it, or the refusal that names what is wrong."""
    if not isinstance(presented, Mapping) or safe_int(presented.get("x402Version")) != 2:
        return Refusal("x402/not-v2")
    if "refused" in presented:
        return Refusal("x402/payload-malformed")
    accepted = accepted_by(presented.get("accepted"), _filter)
    if isinstance(accepted, Refusal):
        return accepted
    payload = presented.get("payload")
    a = payload.get("authorization") if isinstance(payload, Mapping) else None
    if not isinstance(payload, Mapping) or not isinstance(a, Mapping):
        return Refusal("x402/payload-malformed")
    if any(not isinstance(a.get(k), str) for k in _MEMBERS):
        return Refusal("x402/payload-malformed")
    if not _is_hex_bytes(payload.get("signature"), 1):
        return Refusal("x402/signature-malformed")
    return presented


@dataclass(frozen=True, slots=True)
class X402ExactEip155TempoSettlement:
    id: str = ID
    coverage: Coverage = "full"
    agreement: AgreementData | None = None

    def read(self, doc: Json) -> Advertised | Refusal:
        """H, the link, the agreement URL when the legal context names one, and the options the pairing's filter
        serves, in document order."""
        return _READ(doc)

    def build(self, choice: Json, h: AtrHash, act: Act | None = None) -> Unsigned | Refusal:
        """The TransferWithAuthorization the payer signs for the chosen option, as the stock client signs it with H for
        its salt: the nonce tempo_settlement_nonce gives for H and the option's extra.tempoSettlement, validAfter 600
        seconds before now, and validBefore now plus the option's maxTimeoutSeconds. H is checked first, then the act:
        the pairing's payment is no agreement, and the act agreement is x402/nonce-not-agreement; then the choice's from
        and now (at least 600), then its document and option. The addresses are written as signable_address gives them.
        complete writes H beside the signature as tempoSettlementSalt, from which the facilitator remakes the nonce."""
        salt = normal_hash(h)
        if salt is None:
            return Refusal("x402/payload-malformed")
        if act == "agreement":
            return Refusal("x402/nonce-not-agreement")
        if not isinstance(choice, Mapping):
            return Refusal("x402/not-v2")
        payer, now = choice.get("from"), safe_int(choice.get("now"))
        if not is_address(payer) or now is None or now < _VALID_BEFORE_SIGNING:
            return checksum_refusal(payer) or Refusal("x402/option-malformed")
        required, accepted = choice.get("required"), choice.get("accepted")
        served = chosen(required, accepted, _filter)
        if isinstance(served, Refusal):
            return served
        assert isinstance(required, Mapping) and isinstance(accepted, Mapping)
        extra = accepted["extra"]
        nonce = tempo_settlement_nonce(accepted["network"], extra["tempoSettlement"], salt)
        timeout = timeout_seconds(accepted["maxTimeoutSeconds"])
        assert isinstance(nonce, str) and timeout is not None
        valid_after, valid_before = now - _VALID_BEFORE_SIGNING, now + timeout
        typed_data = eip3009_typed_data(
            "TransferWithAuthorization",
            network=accepted["network"],
            asset=accepted["asset"],
            name=extra["name"],
            version=extra["version"],
            from_=payer,
            to=accepted["payTo"],
            value=accepted["amount"],
            valid_after=valid_after,
            valid_before=valid_before,
            nonce=nonce,
        )
        if isinstance(typed_data, Refusal):
            return typed_data
        authorization = {
            "from": signable_address(payer),
            "to": signable_address(accepted["payTo"]),
            "value": accepted["amount"],
            "validAfter": str(valid_after),
            "validBefore": str(valid_before),
            "nonce": nonce,
        }

        def complete(signature: Any) -> dict[str, Any] | Refusal:
            if not _is_hex_bytes(signature, _MIN_SIGNED_BYTES):
                return Refusal("x402/signature-malformed")
            payload = {"signature": signature, "authorization": dict(authorization), "tempoSettlementSalt": salt}
            return payment_with(required, accepted, payload)

        return Unsigned({"kind": "eip712", "typedData": typed_data}, complete)

    def bound(self, presented: Json, given: Mapping[str, Any] | None = None) -> AtrHash | Refusal:
        """H as the payment's tempoSettlementSalt, lower-case, where the signed nonce is the one it makes with the
        option's network and extra.tempoSettlement, else x402/nonce-not-payment; a salt that is not 32 bytes of hex is
        x402/salt-malformed. Where the payment echoes an extensions.legalContext that decodes, its H must be the salt,
        else x402/signed-not-bound. Given the act agreement, x402/nonce-not-agreement. The signature is not verified
        here."""
        p = _payment_of(presented)
        if isinstance(p, Refusal):
            return p
        if isinstance(given, Mapping) and given.get("act") == "agreement":
            return Refusal("x402/nonce-not-agreement")
        accepted, payload = p["accepted"], p["payload"]
        salt = normal_hash(payload.get("tempoSettlementSalt"))
        if salt is None:
            return Refusal("x402/salt-malformed")
        made = tempo_settlement_nonce(accepted["network"], accepted["extra"]["tempoSettlement"], salt)
        if normal_hash(payload["authorization"]["nonce"]) != made:
            return Refusal("x402/nonce-not-payment")
        echoed = legal_context_of(p.get("extensions"))
        if not isinstance(echoed, Refusal) and echoed[0].lower() != salt:
            return Refusal("x402/signed-not-bound")
        return salt

    def broadcaster(self, presented: Json) -> Broadcaster | Refusal:
        """The payee broadcasts: Tempo's facilitator submits the authorization the payer signed. A payment that carries
        a refused member is x402/payload-malformed."""
        return x402_broadcaster(presented, "payee", refused="x402/payload-malformed")
