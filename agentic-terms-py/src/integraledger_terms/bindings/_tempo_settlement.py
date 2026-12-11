"""Tempo's settlement binding on an x402 exact option: which options name a settlement on Tempo, and the EIP-3009 nonce
the binding nonce-v1 makes from H and the seller's address on Tempo."""

from collections.abc import Mapping

from .._types import Refusal
from ._evm import address_word, bytes32_word, keccak_hex, uint_word
from ._lcp import chain_id_of, checksum_refusal, is_address, normal_hash

# The string nonce-v1 writes first in the nonce's preimage.
_TAG = b"tempo:x402:settlement:v1"


def _holds(option: Mapping[str, object], key: str) -> bool:
    """Whether an exact option on an eip155 network holds key in its extra."""
    if option.get("scheme") != "exact" or chain_id_of(option.get("network")) is None:
        return False
    extra = option.get("extra")
    return isinstance(extra, Mapping) and key in extra


def asks_tempo_binding(option: Mapping[str, object]) -> bool:
    """Whether an option asks for Tempo's settlement binding, extra.tempoSettlementBinding: it asks the payer for a
    nonce that no pairing but x402/exact/eip155/tempo-settlement makes."""
    return _holds(option, "tempoSettlementBinding")


def names_tempo_settlement(option: Mapping[str, object]) -> bool:
    """Whether an option names a settlement on Tempo, extra.tempoSettlement or extra.tempoSettlementBinding: one paid to
    Tempo's deposit address, which every seller shares."""
    return _holds(option, "tempoSettlement") or asks_tempo_binding(option)


def tempo_settlement_nonce(network: object, tempo_settlement: object, h: object) -> str | Refusal:
    """keccak256(abi.encode("tempo:x402:settlement:v1", chainId, tempoSettlement, h)), the four encoded as string,
    uint256, address and bytes32. A network that is not eip155:<chain id> is evm/network-malformed; an address whose
    checksum fails eip155/address-checksum; any other address or h that is not one evm/field-malformed."""
    chain_id, salt = chain_id_of(network), normal_hash(h)
    if chain_id is None:
        return Refusal("evm/network-malformed")
    if not is_address(tempo_settlement):
        return checksum_refusal(tempo_settlement) or Refusal("evm/field-malformed")
    if salt is None:
        return Refusal("evm/field-malformed")
    # The string's offset, the three words, then its length and its bytes padded to a word.
    words = uint_word(128) + uint_word(chain_id) + address_word(tempo_settlement) + bytes32_word(salt)
    return keccak_hex(words + uint_word(len(_TAG)) + _TAG.ljust(32, b"\0"))
