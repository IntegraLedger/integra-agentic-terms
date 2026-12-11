"""The two members a seller's offer may state beside its terms: legalContextPosition, the block the seller read before
it made H, and, at coverage none, legalContextAgreement, the agreement the payment follows. The gate reads no ledger, so
it checks their form alone, as the protocol package reads it, and holds a stated agreement transaction to the agreement
it holds for the ATR."""

import re

from ._types import AgreementReceipt, Chosen, Refusal
from .bindings import _mpp, _x402
from .bindings._lcp import is_list, is_object

_FAULT = re.compile(r"[a-z0-9]+/(?:issue-position|agreement)-malformed")
_HEX32 = re.compile(r"(?:0x)?([0-9a-f]{64})", re.IGNORECASE | re.ASCII)
_HEDERA_RECEIPT = re.compile(r"([0-9]+\.[0-9]+\.[0-9]+)@([0-9]+)\.([0-9]+)", re.ASCII)


def stated_fault(protocol: str, options: object) -> str | None:
    """The protocol package's code for the first of options, x402's or MPP's challenges, whose stated position or
    agreement is malformed; None where none is. The reads pass over such an option, so it is never paid: this names
    why, where no other option can be."""
    if protocol not in ("x402", "mpp") or not is_list(options):
        return None
    for option in options[:32]:
        if not is_object(option):
            continue
        read = (
            (_x402.position_of(option), _x402.agreement_of(option))
            if protocol == "x402"
            else (_mpp.position_of(option), _mpp.agreement_of(option))
        )
        for stated in read:
            if isinstance(stated, Refusal) and _FAULT.fullmatch(stated.code) is not None:
                return stated.code
    return None


def _spelled(transaction: str) -> str:
    """A transaction's id in one spelling: 32 bytes of hex in lower case with no 0x, a Hedera id in the Mirror Node's
    form."""
    digits = _HEX32.fullmatch(transaction)
    if digits is not None:
        return digits.group(1).lower()
    receipt = _HEDERA_RECEIPT.fullmatch(transaction)
    return transaction if receipt is None else "-".join(receipt.groups())


def states_another_agreement(chosen: Chosen, receipt: AgreementReceipt) -> bool:
    """Whether the charge chosen states, in legalContextAgreement, an agreement transaction other than the one receipt
    names, the agreement held for the ATR. A charge that states none, or a block, states no other."""
    accepted, challenge = chosen.choice.get("accepted"), chosen.choice.get("challenge")
    stated = (
        _x402.agreement_of(accepted)
        if accepted is not None
        else _mpp.agreement_of(challenge)
        if challenge is not None
        else None
    )
    if stated is None or isinstance(stated, Refusal) or "transaction" not in stated:
        return False
    return _spelled(stated["transaction"]) != _spelled(receipt.transaction)
