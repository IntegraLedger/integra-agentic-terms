"""What every x402 pairing's buyer half shares: reading the legal context and the options a pairing's filter serves,
checking the chosen option is one the document offers, the payment for it, and reading a presented payment."""

import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal, TypeGuard

from .._core import AtrHash, agreement_value, hash_equals, is_hash
from .._types import Advertised, Broadcaster, Refusal
from ._codec import canonical_or_none
from ._jose import js_length
from ._lcp import (
    AgreementFault,
    MAX_LINK_CHARS,
    agreement_in,
    is_hash_with_non_https_link,
    is_list,
    is_object,
    legal_context_info,
    safe_int,
)
from ._position import LEGAL_CONTEXT_AGREEMENT, LEGAL_CONTEXT_POSITION, issue_position_in, namespace_of, stated_agreement_in

LEGAL_CONTEXT = "legalContext"
MAX_OPTIONS = 32
MAX_SIGNATURE_BYTES = 8192
_AMOUNT = re.compile(r"[1-9][0-9]*")

# A pairing's option filter: True for an option the pairing serves, a refusal naming why an option of this pairing
# cannot be served, and None for an option that is not this pairing's.
OptionFilter = Callable[[Mapping[str, Any]], "Literal[True] | Refusal | None"]


def filter_of(
    pairs: Callable[[Mapping[str, Any]], bool], payable: Callable[[Mapping[str, Any]], bool | Refusal] | None = None
) -> OptionFilter:
    """The filter for the options pairs accepts: those payable also accepts (every one, without it) are served, and
    the rest are refused with the refusal payable gives, x402/option-malformed where it gives False."""

    def check(option: Mapping[str, Any]) -> Literal[True] | Refusal | None:
        if not pairs(option):
            return None
        pays = True if payable is None else payable(option)
        if isinstance(pays, Refusal):
            return pays
        return True if pays else Refusal("x402/option-malformed")

    return check


def timeout_seconds(value: object) -> int | None:
    """An option's maxTimeoutSeconds as an int when it is a positive safe integer, the one rule every x402 pairing's
    option filter holds the member to; None otherwise. A JSON number with an integral value reads as that integer, so
    60.0 is 60. A pairing's own upper bound, where it has one, applies beside it."""
    seconds = safe_int(value)
    return seconds if seconds is not None and seconds > 0 else None


def is_amount(value: object) -> TypeGuard[str]:
    """True when an option's amount is the canonical decimal string of a positive integer: digits only, the first not
    0, so no sign, point, exponent, space or leading zero. The one rule every x402 pairing's option filter holds the
    member to; a pairing's own width bound applies beside it. The batch-settlement EVM and Solana filters also take
    "0", and the XRPL filter takes an issued currency's value in the canonical decimal form of a positive STAmount
    value, as those schemes define the member."""
    return isinstance(value, str) and _AMOUNT.fullmatch(value) is not None


def is_v2(doc: object) -> bool:
    return is_object(doc) and safe_int(doc.get("x402Version")) == 2 and not isinstance(doc.get("x402Version"), bool)


def same_json(a: object, b: object) -> bool:
    """Equal RFC 8785 forms; False when either has none."""
    if a is None or b is None:
        return False
    x = canonical_or_none(a)
    return x is not None and x == canonical_or_none(b)


def is_offered(accepts: Sequence[Any], offer: object) -> bool:
    return any(a is offer or same_json(a, offer) for a in accepts)


def legal_context_of(extensions: object) -> tuple[AtrHash, str] | Refusal:
    """The hash and link in a document's extensions.legalContext, or the refusal that names what is wrong: only an
    absent member is x402/no-legal-context, and one present as anything but a legal context, null included, is
    x402/legal-context-malformed. A link is bounded at 2048 UTF-16 code units."""
    if not is_object(extensions) or LEGAL_CONTEXT not in extensions:
        return Refusal("x402/no-legal-context")
    lc = extensions[LEGAL_CONTEXT]
    info = lc.get("info") if is_object(lc) else None
    decoded = legal_context_info(info)
    if decoded is None:
        return Refusal("x402/link-not-https" if is_hash_with_non_https_link(info) else "x402/legal-context-malformed")
    if js_length(decoded[1]) > MAX_LINK_CHARS:
        return Refusal("x402/legal-context-malformed")
    return decoded


def position_of(option: object) -> dict[str, str] | None | Refusal:
    """The position at issue an x402 option states in extra.legalContextPosition, as the protocol package's positionOf
    reads it: None where it states none, and x402/issue-position-malformed for a member that is no block of the option's
    network (issue_position_in)."""
    malformed = Refusal("x402/issue-position-malformed")
    if not is_object(option):
        return malformed
    extra, network = option.get("extra"), option.get("network")
    if not is_object(extra) or LEGAL_CONTEXT_POSITION not in extra:
        return None
    if not isinstance(network, str):
        return malformed
    return issue_position_in(extra[LEGAL_CONTEXT_POSITION], namespace_of(network)) or malformed


def agreement_of(option: object) -> dict[str, Any] | None | Refusal:
    """The agreement an x402 option's payment follows, stated in extra.legalContextAgreement, as the protocol package's
    agreementOf reads it: None where it states none, and x402/agreement-malformed for a member that is neither a
    transaction nor a block of the option's network (stated_agreement_in)."""
    malformed = Refusal("x402/agreement-malformed")
    if not is_object(option):
        return malformed
    extra, network = option.get("extra"), option.get("network")
    if not is_object(extra) or LEGAL_CONTEXT_AGREEMENT not in extra:
        return None
    if not isinstance(network, str):
        return malformed
    return stated_agreement_in(extra[LEGAL_CONTEXT_AGREEMENT], namespace_of(network)) or malformed


def stated_fault(option: object) -> Refusal | None:
    """The refusal of an option whose position at issue, or whose agreement, is malformed; None where neither is."""
    for stated in (position_of(option), agreement_of(option)):
        if isinstance(stated, Refusal):
            return stated
    return None


def read_for(check: OptionFilter) -> Callable[[object], Advertised | Refusal]:
    """The hash, the link, the agreement URL when extensions.legalContext carries one, and the options the filter
    serves, in document order, as offer {"required", "options"}. An option whose position at issue or agreement is
    malformed (stated_fault) is passed over, as one the filter refuses is."""

    def read(doc: object) -> Advertised | Refusal:
        if not is_v2(doc):
            return Refusal("x402/not-v2")
        assert is_object(doc)
        accepts = doc.get("accepts")
        if not is_list(accepts) or len(accepts) > MAX_OPTIONS:
            return Refusal("x402/option-malformed")
        extensions = doc.get("extensions")
        lc = legal_context_of(extensions)
        if isinstance(lc, Refusal):
            return lc
        present = extensions.get(LEGAL_CONTEXT) if is_object(extensions) else None
        agreement = agreement_in(present.get("info") if is_object(present) else None)
        if isinstance(agreement, AgreementFault):
            return Refusal(f"x402/{agreement.fault}")
        options = [o for o in accepts if is_object(o) and check(o) is True and stated_fault(o) is None]
        if not options:
            return Refusal("x402/no-payable-option")
        offer = {"required": doc, "options": options}
        return Advertised(h=lc[0], link=lc[1], offer=offer, agreement=agreement if isinstance(agreement, str) else None)

    return read


def chosen(required: object, accepted: object, check: OptionFilter) -> Literal[True] | Refusal:
    """The checks build makes on the buyer's choice before anything pairing-specific: the document is x402 v2 with
    at most 32 options, the chosen option is one it offers, the filter serves it, and its position at issue and the
    agreement it follows, where it states one, are well formed (stated_fault)."""
    if not is_v2(required):
        return Refusal("x402/not-v2")
    assert is_object(required)
    accepts = required.get("accepts")
    if not is_list(accepts) or len(accepts) > MAX_OPTIONS:
        return Refusal("x402/option-malformed")
    if not is_offered(accepts, accepted):
        return Refusal("x402/option-not-in-document")
    served = check(accepted) if is_object(accepted) else None
    if served is None:
        return Refusal("x402/option-not-this-pairing")
    return served if isinstance(served, Refusal) else stated_fault(accepted) or True


def payment_with(required: Mapping[str, Any], accepted: Mapping[str, Any], payload: Any) -> dict[str, Any]:
    """The payment for the chosen option: the challenge's resource and extensions unchanged, omitted when absent."""
    payment: dict[str, Any] = {"x402Version": 2}
    if "resource" in required:
        payment["resource"] = required["resource"]
    payment["accepted"] = accepted
    payment["payload"] = payload
    if "extensions" in required:
        payment["extensions"] = required["extensions"]
    return payment


def accepted_by(accepted: object, check: OptionFilter) -> Mapping[str, Any] | Refusal:
    """A presented payment's accepted, held to the option filter the pairing's read applies. Every x402 pairing's
    bound takes the presented accepted through this one step, passing that filter, so it binds no payment whose option
    its own read would not offer: an option the filter serves comes back, one it refuses gives the filter's refusal,
    one whose position at issue or agreement is malformed gives stated_fault's, and one that is not the pairing's is
    x402/option-not-this-pairing, as build answers for the same option. An accepted that is not an object is
    x402/payload-malformed."""
    if not is_object(accepted):
        return Refusal("x402/payload-malformed")
    served = check(accepted)
    if served is None:
        return Refusal("x402/option-not-this-pairing")
    return served if isinstance(served, Refusal) else stated_fault(accepted) or accepted


def presented_with(presented: object, check: OptionFilter) -> tuple[Mapping[str, Any], Mapping[str, Any], Any] | Refusal:
    """A presented payment's accepted, held to the filter by accepted_by, its payload object and its extensions."""
    if not is_v2(presented):
        return Refusal("x402/not-v2")
    assert is_object(presented)
    accepted = accepted_by(presented.get("accepted"), check)
    if isinstance(accepted, Refusal):
        return accepted
    payload = presented.get("payload")
    if not is_object(payload):
        return Refusal("x402/payload-malformed")
    return accepted, payload, presented.get("extensions")


def x402_shape(
    presented: object,
    envelope: str = "x402/not-v2",
    refused: str | None = None,
    payload: str | None = "x402/payload-malformed",
) -> Literal[True] | Refusal:
    """The shape gate an x402 pairing's bound applies before anything else: the payment is an x402 v2 object, its
    accepted an object and its payload an object, each refused with the code the pairing's bound gives: envelope for a
    payment that is not x402 v2; refused for one that carries a refused member, where bound reads that member before
    accepted; x402/payload-malformed for an accepted that is not an object; and payload for a payload that is not an
    object, None where bound reads no payload. Which option accepted is, and what the payload carries, are not read."""
    if not is_v2(presented):
        return Refusal(envelope)
    assert is_object(presented)
    if refused is not None and "refused" in presented:
        return Refusal(refused)
    if not is_object(presented.get("accepted")):
        return Refusal("x402/payload-malformed")
    if payload is None or is_object(presented.get("payload")):
        return True
    return Refusal(payload)


def x402_broadcaster(
    presented: object,
    answer: Broadcaster,
    envelope: str = "x402/not-v2",
    refused: str | None = None,
    payload: str | None = "x402/payload-malformed",
) -> Broadcaster | Refusal:
    """The broadcaster of an x402 pairing whose every payment takes one path: answer for a payment within x402_shape's
    gate, with the pairing's codes, and that gate's refusal for any other."""
    shape = x402_shape(presented, envelope, refused, payload)
    return shape if isinstance(shape, Refusal) else answer


def carried_as(nonce: AtrHash, given: object = None) -> AtrHash | Refusal:
    """H as a signed nonce carries it: the nonce itself for a payment; for the act agreement, given {"act":
    "agreement", "h": H}, H where the nonce is the agreement's own value for H (agreement_value), else
    x402/nonce-not-agreement. A given H that is not a hash is x402/payload-malformed."""
    if not isinstance(given, Mapping) or given.get("act") != "agreement":
        return nonce
    h = given.get("h")
    if not is_hash(h):
        return Refusal("x402/payload-malformed")
    assert isinstance(h, str)
    return h.lower() if hash_equals(agreement_value(h), nonce) else Refusal("x402/nonce-not-agreement")
