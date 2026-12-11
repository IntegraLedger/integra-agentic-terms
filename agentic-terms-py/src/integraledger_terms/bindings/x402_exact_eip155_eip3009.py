"""The buyer half of the pairing x402/exact/eip155/eip3009: read, build with complete, and bound.

The ATR hash rides as the nonce of an EIP-3009 TransferWithAuthorization. Nothing here fetches, hashes or signs.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from .._core import AtrHash, agreement_value, is_hash
from .._types import Act, Advertised, AgreementData, Broadcaster, Coverage, Json, Refusal
from ._evm import signable_address
from ._lcp import chain_id_of, checksum_refusal, is_address, safe_int, uint256_of
from ._tempo_settlement import asks_tempo_binding
from ._x402 import accepted_by, carried_as, chosen, filter_of, is_amount, read_for, timeout_seconds, x402_broadcaster

ID = "x402/exact/eip155/eip3009"
# The agreement's floor: an agreement payment on this pairing may move zero of the token.
FLOOR = "0"

MIN_SIGNATURE_BYTES = 65
MAX_SIGNATURE_BYTES = 8192

_HEX_BYTES = re.compile(r"0x(?:[0-9a-fA-F]{2})*")

_EIP712_DOMAIN = [
    {"name": "name", "type": "string"},
    {"name": "version", "type": "string"},
    {"name": "chainId", "type": "uint256"},
    {"name": "verifyingContract", "type": "address"},
]
_TRANSFER_WITH_AUTHORIZATION = [
    {"name": "from", "type": "address"},
    {"name": "to", "type": "address"},
    {"name": "value", "type": "uint256"},
    {"name": "validAfter", "type": "uint256"},
    {"name": "validBefore", "type": "uint256"},
    {"name": "nonce", "type": "bytes32"},
]


def passes(option: object) -> bool:
    """The pairing's filter: scheme exact, an eip155 network, EIP-3009 as the transfer method, a known flow, and no
    request for Tempo's settlement binding, which is x402/exact/eip155/tempo-settlement's alone."""
    if not isinstance(option, Mapping) or asks_tempo_binding(option):
        return False
    if option.get("scheme") != "exact":
        return False
    if chain_id_of(option.get("network")) is None:
        return False
    extra = option.get("extra", {})
    if not isinstance(extra, Mapping):
        return False
    if "assetTransferMethod" in extra and extra["assetTransferMethod"] != "eip3009":
        return False
    if "paymentFlow" in extra and extra["paymentFlow"] not in ("authorization", "upfront"):
        return False
    return True


def _payable(option: Mapping[str, Any]) -> bool | Refusal:
    """True for an option build can turn into typed data: the token's EIP-712 name and version, the asset and payee
    addresses (eip155/address-checksum where the first that fails fails its checksum), an amount below 2^256 that is
    positive (is_amount) or the agreement's floor, "0", and a time bound that is a safe integer above zero."""
    extra = option.get("extra")
    if not isinstance(extra, Mapping):
        return False
    name, version = extra.get("name"), extra.get("version")
    if not isinstance(name, str) or name == "" or not isinstance(version, str) or version == "":
        return False
    pays = (
        is_address(option.get("asset"))
        and is_address(option.get("payTo"))
        and (is_amount(option.get("amount")) or option.get("amount") == FLOOR)
        and uint256_of(option.get("amount")) is not None
        and timeout_seconds(option.get("maxTimeoutSeconds")) is not None
    )
    return pays or checksum_refusal(option.get("asset"), option.get("payTo")) or False


_SERVED = filter_of(passes, _payable)


def _filter(option: Mapping[str, Any]) -> Literal[True] | Refusal | None:
    """The pairing's one option filter, which read, build and bound apply: an option the pairing names and build can
    pay. An option it names that is signed under another domain than the token's, Circle Gateway's batched option
    (extra.name GatewayWalletBatched) or any whose extra.verifyingContract is an address and not its asset's, is
    x402/batched-not-eip3009: signed under the token's domain it would be valid nowhere. An extra.verifyingContract that
    is no address is x402/option-malformed, or eip155/address-checksum where its checksum fails."""
    if passes(option):
        extra = option.get("extra", {})
        if extra.get("name") == "GatewayWalletBatched":
            return Refusal("x402/batched-not-eip3009")
        if "verifyingContract" in extra:
            verifying, asset = extra["verifyingContract"], option.get("asset")
            if not is_address(verifying):
                return checksum_refusal(verifying) or Refusal("x402/option-malformed")
            if not isinstance(asset, str) or verifying.lower() != asset.lower():
                return Refusal("x402/batched-not-eip3009")
    return _SERVED(option)


_FILTER = _filter
_READ = read_for(_FILTER)


@dataclass(frozen=True, slots=True)
class _Unsigned:
    typed_data: dict[str, Any]
    _required: Mapping[str, Any]
    _accepted: Mapping[str, Any]
    _authorization: Mapping[str, str]

    def complete(self, signature: str) -> dict[str, Any] | Refusal:
        """The PaymentPayload for this authorization: its value is the option's amount as written, and the other
        numbers are decimal strings."""
        if not isinstance(signature, str) or _HEX_BYTES.fullmatch(signature) is None:
            return Refusal("x402/signature-malformed")
        size = (len(signature) - 2) // 2
        if size < MIN_SIGNATURE_BYTES or size > MAX_SIGNATURE_BYTES:
            return Refusal("x402/signature-malformed")
        payload: dict[str, Any] = {"x402Version": 2}
        if "resource" in self._required:
            payload["resource"] = self._required["resource"]
        payload["accepted"] = self._accepted
        payload["payload"] = {"signature": signature, "authorization": dict(self._authorization)}
        if "extensions" in self._required:
            payload["extensions"] = self._required["extensions"]
        return payload


@dataclass(frozen=True, slots=True)
class X402ExactEip155Eip3009:
    id: str = ID
    coverage: Coverage = "full"
    agreement: AgreementData | None = AgreementData(floor=FLOOR)

    def read(self, doc: Json) -> Advertised | Refusal:
        """H, the link, the agreement URL when the legal context names one, and the options the pairing's filter
        serves, in document order."""
        return _READ(doc)

    def build(self, choice: Json, h: AtrHash, act: Act | None = None) -> _Unsigned | Refusal:
        """The EIP-712 TransferWithAuthorization request whose nonce is h, or for the act agreement the agreement's own
        value for h (agreement_value). H is checked first, then the choice's from and now, then its document and
        option."""
        if not is_hash(h):
            return Refusal("x402/payload-malformed")
        nonce = agreement_value(h) if act == "agreement" else h.lower()
        if not isinstance(choice, Mapping):
            return Refusal("x402/not-v2")
        payer = choice.get("from")
        now = safe_int(choice.get("now"))
        if not is_address(payer) or now is None or now < 0:
            return checksum_refusal(payer) or Refusal("x402/option-malformed")
        required = choice.get("required")
        accepted = choice.get("accepted")
        served = chosen(required, accepted, _FILTER)
        if isinstance(served, Refusal):
            return served
        assert isinstance(required, Mapping) and isinstance(accepted, Mapping)
        extra = accepted["extra"]
        name, version = extra["name"], extra["version"]
        asset, pay_to, amount = accepted["asset"], accepted["payTo"], accepted["amount"]
        chain_id = chain_id_of(accepted["network"])
        value = uint256_of(amount)
        max_timeout = safe_int(accepted["maxTimeoutSeconds"])
        assert chain_id is not None and value is not None and max_timeout is not None
        # The protocol package's signableAddress: as given when lower case, else EIP-55, as the stock client writes
        # them; the stock facilitator hashes the authorization's addresses with viem, which refuses an all-capitals one.
        asset, pay_to, payer = signable_address(asset), signable_address(pay_to), signable_address(payer)
        typed_data: dict[str, Any] = {
            "domain": {"name": name, "version": version, "chainId": chain_id, "verifyingContract": asset},
            "types": {
                "EIP712Domain": [dict(field) for field in _EIP712_DOMAIN],
                "TransferWithAuthorization": [dict(field) for field in _TRANSFER_WITH_AUTHORIZATION],
            },
            "primaryType": "TransferWithAuthorization",
            "message": {
                "from": payer,
                "to": pay_to,
                "value": value,
                "validAfter": 0,
                "validBefore": now + max_timeout,
                "nonce": nonce,
            },
        }
        authorization = {
            "from": payer,
            "to": pay_to,
            "value": amount,
            "validAfter": "0",
            "validBefore": str(now + max_timeout),
            "nonce": nonce,
        }
        return _Unsigned(typed_data=typed_data, _required=required, _accepted=accepted, _authorization=authorization)

    def bound(self, presented: Json, given: Mapping[str, Any] | None = None) -> AtrHash | Refusal:
        """The authorization's nonce, as a lower-case hash, from a payment whose accepted the pairing's filter serves
        (accepted_by); for the act agreement, given {"act": "agreement", "h": H}, H where the nonce is the agreement's
        own value (carried_as). A payment that carries a refused member, the member refusals use, is
        x402/payload-malformed. The signature is not verified here."""
        if not isinstance(presented, Mapping) or safe_int(presented.get("x402Version")) != 2:
            return Refusal("x402/not-v2")
        if "refused" in presented:
            return Refusal("x402/payload-malformed")
        accepted = accepted_by(presented.get("accepted"), _FILTER)
        if isinstance(accepted, Refusal):
            return accepted
        payload = presented.get("payload")
        if not isinstance(payload, Mapping):
            return Refusal("x402/payload-malformed")
        authorization = payload.get("authorization")
        if not isinstance(authorization, Mapping):
            return Refusal("x402/payload-malformed")
        for member in ("from", "to", "value", "validAfter", "validBefore", "nonce"):
            if not isinstance(authorization.get(member), str):
                return Refusal("x402/payload-malformed")
        signature = payload.get("signature")
        if (
            not isinstance(signature, str)
            or _HEX_BYTES.fullmatch(signature) is None
            or not 1 <= (len(signature) - 2) // 2 <= MAX_SIGNATURE_BYTES
        ):
            return Refusal("x402/signature-malformed")
        nonce = authorization["nonce"]
        if not is_hash(nonce):
            return Refusal("x402/payload-malformed")
        assert isinstance(nonce, str)
        return carried_as(nonce.lower(), given)

    def broadcaster(self, presented: Json) -> Broadcaster | Refusal:
        """The payee broadcasts: the seller's facilitator submits transferWithAuthorization with the authorization the
        payer signed, and names its transaction. A payment that carries a refused member is x402/payload-malformed, as
        bound refuses it. The payment is held to x402_shape's gate, the one bound applies first; any other gets its
        refusal."""
        return x402_broadcaster(presented, "payee", refused="x402/payload-malformed")
