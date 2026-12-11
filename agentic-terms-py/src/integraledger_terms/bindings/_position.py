"""The two members a seller's offer may state beside its terms, as the protocol package reads their form:
legalContextPosition, the block of the payment's ledger the seller read before it made H, and legalContextAgreement, the
agreement a payment at coverage none follows. Each is held to the spelling of the ledger the offer's network names. Each
protocol reads the members from its own offer (_x402, _mpp and spend_permissions_eip155), refusing a malformed one with
its own code."""

import re
from collections.abc import Callable, Mapping
from typing import Any

from ._codec import b58_decode
from ._lcp import is_object

LEGAL_CONTEXT_POSITION = "legalContextPosition"
LEGAL_CONTEXT_AGREEMENT = "legalContextAgreement"

_DECIMAL = re.compile(r"0|[1-9][0-9]{0,19}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX64_UPPER = re.compile(r"[0-9A-F]{64}")
_HEX64_0X = re.compile(r"0x[0-9a-f]{64}")
_FELT_0X = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]{0,63})")
# The STARK prime, below which every field element lies.
_FELT_LIMIT = (1 << 251) + 17 * (1 << 192) + 1
# The base64 of 32 bytes with its padding, in the one spelling RFC 4648 writes: the last character's two spare bits 0.
_BASE64_DIGEST = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")
_HEDERA_0X = re.compile(r"0x(?:[0-9a-f]{64}|[0-9a-f]{96})")
# The base32 of 32 bytes with no padding: the last character holds one bit of them and four zero bits.
_BASE32_DIGEST = re.compile(r"[A-Z2-7]{51}[AQ]")
# A hash or a transaction on a network no pairing reads a ledger on.
_TOKEN = re.compile(r"[\x21-\x7e]{1,128}")
# A Hedera transaction id, as an x402 receipt gives it or in the Mirror Node's form.
_HEDERA_ENTITY = r"(?:0|[1-9][0-9]{0,18})"
_HEDERA_ID = re.compile(
    rf"{_HEDERA_ENTITY}\.{_HEDERA_ENTITY}\.{_HEDERA_ENTITY}(?:@{_HEDERA_ENTITY}\.[0-9]{{1,9}}|-{_HEDERA_ENTITY}-[0-9]{{9}})"
)


def _full(pattern: re.Pattern[str]) -> Callable[[str], bool]:
    return lambda s: pattern.fullmatch(s) is not None


def _is_base58(s: str, size: int, longest: int) -> bool:
    """The base58 of exactly size bytes, of size to longest characters."""
    if not size <= len(s) <= longest:
        return False
    raw = b58_decode(s)
    return raw is not None and len(raw) == size


def _is_base58_digest(s: str) -> bool:
    return _is_base58(s, 32, 44)


def _is_felt(s: str) -> bool:
    return _FELT_0X.fullmatch(s) is not None and int(s, 16) < _FELT_LIMIT


_U64_LIMIT = 1 << 64
_U32_LIMIT = 1 << 32

# A block's hash as each ledger writes it, and the width of the block's number, by the namespace of the network's CAIP-2
# id.
_SPELLING: Mapping[str, tuple[Callable[[str], bool], int]] = {
    "eip155": (_full(_HEX64_0X), _U64_LIMIT),
    "solana": (_is_base58_digest, _U64_LIMIT),
    "xrpl": (_full(_HEX64_UPPER), _U32_LIMIT),
    "stellar": (_full(_HEX64), _U32_LIMIT),
    "hedera": (_full(_HEDERA_0X), _U64_LIMIT),
    "algorand": (_full(_BASE32_DIGEST), _U64_LIMIT),
    "aptos": (_full(_HEX64_0X), _U64_LIMIT),
    "cardano": (_full(_HEX64), _U64_LIMIT),
    "cip34": (_full(_HEX64), _U64_LIMIT),
    "polkadot": (_full(_HEX64_0X), _U64_LIMIT),
    "tron": (_full(_HEX64), _U64_LIMIT),
    "sui": (_is_base58_digest, _U64_LIMIT),
    "starknet": (_is_felt, _U64_LIMIT),
    "near": (_is_base58_digest, _U64_LIMIT),
    "tvm": (_full(_BASE64_DIGEST), _U64_LIMIT),
    "casper": (_full(_HEX64), _U64_LIMIT),
    "ccd": (_full(_HEX64), _U64_LIMIT),
    "stacks": (_full(_HEX64_0X), _U64_LIMIT),
}
_ANY: tuple[Callable[[str], bool], int] = (_full(_TOKEN), _U64_LIMIT)

# A transaction as each ledger a coverage-none read reads names it; on any other, a token.
_TRANSACTION: Mapping[str, Callable[[str], bool]] = {
    "eip155": _full(_HEX64_0X),
    "aptos": _full(_HEX64_0X),
    "xrpl": _full(_HEX64_UPPER),
    "hedera": _full(_HEDERA_ID),
    "solana": lambda s: _is_base58(s, 64, 88),
}


def namespace_of(network: str) -> str:
    """The namespace of a CAIP-2 network id: its text before the first ":", the whole value where it has none."""
    return network.split(":", 1)[0]


def issue_position_in(value: object, namespace: str) -> dict[str, str] | None:
    """The position at issue in value, as the protocol package's issuePositionIn reads it: an object with exactly the
    members number, a decimal string with no sign and no leading zero below 2^64 (2^32 on the XRP Ledger and Stellar),
    and hash, a block's hash in the spelling of the ledger namespace names; None for any other value."""
    if not is_object(value) or set(value) != {"number", "hash"}:
        return None
    number, block = value["number"], value["hash"]
    if not isinstance(number, str) or _DECIMAL.fullmatch(number) is None or not isinstance(block, str):
        return None
    is_hash, below = _SPELLING.get(namespace, _ANY)
    return {"number": number, "hash": block} if int(number) < below and is_hash(block) else None


def stated_agreement_in(value: object, namespace: str) -> dict[str, Any] | None:
    """The agreement in value, as the protocol package's statedAgreementIn reads it: an object with exactly one member,
    transaction, in the spelling of the ledger namespace names, or position, a position of it (issue_position_in); None
    for any other value."""
    if not is_object(value) or len(value) != 1:
        return None
    if "transaction" in value:
        transaction = value["transaction"]
        named = isinstance(transaction, str) and _TRANSACTION.get(namespace, _full(_TOKEN))(transaction)
        return {"transaction": transaction} if named else None
    at = issue_position_in(value.get("position"), namespace)
    return None if at is None else {"position": at}
