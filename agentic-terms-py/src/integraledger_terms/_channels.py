"""The buyer's channel steps. One ATR covers a whole channel: the gate compares it once, at the opening, and the caller
keeps the result as a channel hold, the ATR's bytes together with the signed opening and the channel it names.
within signs a later voucher only for a channel held this way: the ATR's bytes, its hash and the channel come from the
hold, and the amount from the new challenge. On x402's batch channels that challenge must advertise the held ATR's hash.
On MPP's sessions a challenge that names another channel or another hash is declined, and one with no legal context is
signed under the held hash. Both are served through the binding's build_within. record_charge records the server's
cumulative charge, bounded by what was signed.

The channel members come from the pairing's binding (build_within, channel_kind, channel_ref, bound_within)."""

import base64
import copy
import inspect
import json
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeVar

from . import _gate
from ._core import MAX_ATR_BYTES, atr_hash, hash_equals
from ._checks import network_of
from ._summary import Opened, summary_of
from ._summary_session import held_tempo_opening
from ._summary_sol import held_solana_batch_opening
from ._types import Advertised, Approver, Declined, DeclineCode, Json, Refusal, Signer, SigningStep, ToSign
from .bindings._channel import BatchUnsigned, ChannelRef
from .bindings._codec import b58_encode, b64_decode, hex_bytes
from .bindings._jose import json_bytes, within_depth
from .bindings._lcp import from_lcp_string
from .bindings._mpp import Held, fetched_of
from .bindings._mpp import network as mpp_network
from .bindings._mpp_checks import decode_string_map
from .bindings.mpp_session import session_resume
from .pieces._common import with_payment_identifier
from .pieces._mpp import pairings_of_placed, request_of
from .pieces.x402_batch_settlement_solana import KEY

# A channel the buyer opened for an ATR it compared, as JSON the caller keeps and hands back: pairing, network,
# channel, h, atr (padded standard base64, in its canonical form, of the ATR bytes the opening compared), opening (the
# signed opening as the gate returned it, written as plain JSON: its own members, as signed, none of them, landed or any
# other, ever read as the read made for the opening), landed (the read made for the opening, a JSON object: the landed
# receipt open_channel took, else the read the opening held in Held, as @integraledger/lcp holds it under the
# payment's own FETCHED member: an attribute no JSON decode makes; absent when there is neither; within holds it in
# Held with the opening, as bound reads it), charged (the server's cumulative charge last recorded, decimal, "0" at the
# opening) and signedMax (the largest maxClaimableAmount signed in the channel, decimal).
ChannelHold = dict[str, Any]

_DECIMAL = re.compile(r"[0-9]{1,78}")
_U32_MAX = 2**32 - 1
_U64_LIMIT = 2**64
# The pairing whose refunds carry a payer-signed request_close when taken again.
_SOLANA_BATCH = "x402/batch-settlement/solana"
# The code a seller answers a Solana refund with when the receiver's binding is unavailable, as a settle failure's
# PAYMENT-RESPONSE errorReason or a payment request's error: x402 then takes the refund again, carrying the payer-signed
# request_close.
_BINDING_UNAVAILABLE = "invalid_batch_settlement_svm_receiver_binding_unavailable"
_NOT_BOUND_WITHIN = re.compile(r".*/not-bound-within")
_HOLD_KEYS = ("pairing", "network", "channel", "h", "atr", "charged", "signedMax")
_REF_BYTES = 24
_MEMBERS = ("channel_kind", "channel_ref", "bound_within")
# At most this many challenges of a within document are looked at, as the MPP entry point reads a document.
_MAX_CHALLENGES = 32
# For each request kind an in-channel build returns, an answer of the form that kind takes, of zero bytes: 65 bytes in
# 0x hex for eip712, 64 bytes in base58 for ed25519-raw and solana-message. It completes a build without a signature,
# so that the channel its payment names can be read before the signer is called.
_UNSIGNED_ANSWER = {"eip712": "0x" + "00" * 65, "ed25519-raw": "1" * 64, "solana-message": "1" * 64}

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class Within:
    """A later payment signed in a held channel, and the hold with its largest signed amount updated."""

    signed: dict[str, Any]
    hold: ChannelHold


def _declined(code: DeclineCode, detail: str) -> Declined:
    return Declined(code, detail)


def _guarded(run: Callable[[], T]) -> T | Refusal:
    """Calls a binding member, reading a raise as a refusal."""
    try:
        return run()
    except Exception:
        return Refusal("member-failed")


def _has_channel(binding: Any) -> bool:
    return isinstance(getattr(binding, "id", None), str) and all(callable(getattr(binding, m, None)) for m in _MEMBERS)


def _as_json(value: object) -> Any:
    """The value as plain JSON, as json.dumps writes it with allow_nan=False and json.loads reads it back, its arrays
    and objects nested at most 64 levels, as the protocol package reads JSON; None when it nests deeper, holds a member
    name that is not a string (RFC 8259 section 4), which json.dumps would write as a string, or json.dumps cannot
    write it."""
    if not within_depth(value) or json_bytes(value) is None:
        return None
    try:
        return json.loads(json.dumps(value, allow_nan=False))
    except (TypeError, ValueError):
        return None


def _is_hold(value: object) -> bool:
    return (
        isinstance(value, Mapping)
        and all(isinstance(value.get(k), str) for k in _HOLD_KEYS)
        and _DECIMAL.fullmatch(value["charged"]) is not None
        and _DECIMAL.fullmatch(value["signedMax"]) is not None
        and isinstance(value.get("opening"), Mapping)
        and ("landed" not in value or isinstance(value["landed"], Mapping))
    )


def _opening_max(signed: object) -> str:
    """The largest amount the opening signs: its voucher's maxClaimableAmount, where the payment carries one (x402's
    batch channels), else its own voucher's cumulative amount (_opening_charged)."""
    payload = signed.get("payload") if isinstance(signed, Mapping) else None
    voucher = payload.get("voucher") if isinstance(payload, Mapping) else None
    most = voucher.get("maxClaimableAmount") if isinstance(voucher, Mapping) else None
    return most if isinstance(most, str) and _DECIMAL.fullmatch(most) is not None else _opening_charged(signed)


def _opening_charged(signed: object) -> str:
    """The cumulative amount an MPP session's opening voucher signs, payload.cumulativeAmount, where the payment
    carries one as a decimal, else "0". The opening pays the request it opens for (mppx's server takes the opening's
    voucher as that request's charge, and refuses a later voucher that adds nothing to it), so the hold starts charged
    with it."""
    payload = signed.get("payload") if isinstance(signed, Mapping) else None
    amount = payload.get("cumulativeAmount") if isinstance(payload, Mapping) else None
    return amount if isinstance(amount, str) and _DECIMAL.fullmatch(amount) is not None else "0"


def _atr_of(hold: Mapping[str, Any]) -> bytes | None:
    """The held ATR's bytes, read from padded standard base64 in its canonical form only (b64_decode); None for any
    other value."""
    return b64_decode(hold["atr"])


def _held_opening(hold: Mapping[str, Any]) -> Any:
    """A hold's opening as the binding reads it: the opening as signed, with the hold's landed, where it has one, in
    Held, as @integraledger/lcp holds it under the payment's own FETCHED member. A member of the opening's own, landed
    or any other, is not read."""
    return Held(hold["opening"], hold["landed"]) if "landed" in hold else hold["opening"]


def open_channel(atr_bytes: bytes, opened: Json, binding: Any, landed: Json | None = None) -> ChannelHold | Declined:
    """Takes a channel pairing's signed opening and the ATR bytes the gate compared for it, with the landed receipt
    transact returned beside the opening, where it returned one. The caller passes as landed only the receipt its own
    reader read for the opening, as transact returned it, never a value another party sent. The opening, with that
    receipt in Held, must be of kind open, the pairing must read the hash of these bytes from it, and it must name its
    channel; the hold keeps all three together. Without landed, an opening that holds its read in Held, as
    @integraledger/lcp holds it under the payment's own FETCHED member, is read with that read, and the hold keeps it.
    The hold keeps the opening as signed, and the read as its own landed member; a member of the opening's own, landed
    or any other, is never read as the read."""
    if not _has_channel(binding):
        return _declined("pairing-not-supported", "The pairing has no channel.")
    if landed is not None and (not isinstance(landed, Mapping) or not isinstance(opened, Mapping)):
        return _declined("signed-not-bound", "The landed receipt is not a JSON object beside the opening.")
    signed = opened if landed is None else Held(opened, landed)
    if not isinstance(atr_bytes, bytes):
        return _declined("signed-not-bound", "The ATR bytes are missing.")
    if len(atr_bytes) > MAX_ATR_BYTES:
        return _declined("atr-too-large", f"The ATR is larger than {MAX_ATR_BYTES} bytes.")
    if _guarded(lambda: binding.channel_kind(signed)) != "open":
        return _declined("signed-not-bound", "The payment does not open a channel.")
    h = atr_hash(atr_bytes)
    inside = _guarded(lambda: binding.bound(signed))
    if not isinstance(inside, str) or not hash_equals(inside, h):
        return _declined(
            "signed-not-bound", "The pairing does not read the hash of the compared bytes from the opening."
        )
    ref = _guarded(lambda: binding.channel_ref(signed))
    if isinstance(ref, Refusal):
        return _declined("signed-not-bound", ref.code)
    if not isinstance(ref, ChannelRef):
        return _declined("signed-not-bound", "The opening names no channel.")
    opening = _as_json(opened)
    if not isinstance(opening, dict):
        return _declined("signed-not-bound", "The opening is not plain JSON.")
    held = landed if landed is not None else fetched_of(opened)
    read = None if held is None else _as_json(held)
    if held is not None and not isinstance(read, dict):
        return _declined("signed-not-bound", "The read held for the opening is not plain JSON.")
    return {
        "pairing": binding.id,
        "network": ref.network,
        "channel": ref.channel,
        "h": h,
        "atr": base64.b64encode(atr_bytes).decode("ascii"),
        "opening": opening,
        **({} if read is None else {"landed": read}),
        "charged": _opening_charged(signed),
        "signedMax": _opening_max(signed),
    }


def _refund_inputs(inputs: Mapping[str, Any]) -> dict[str, Any] | None:
    """The buyer's own chain values a Solana refund's request_close takes, each optional: recentBlockhash, a base58
    blockhash; computeUnitLimit, a u32 (a float with an integral value is read as that integer, as JSON reads it); and
    computeUnitPrice, a u64 as a decimal string. None when one is given in another form. Only the refund taken again
    after the seller answers _BINDING_UNAVAILABLE carries a request_close, and it needs the blockhash; the refund before
    it is the voucher alone, and takes none of these."""
    out: dict[str, Any] = {}
    if "recentBlockhash" in inputs:
        blockhash = inputs["recentBlockhash"]
        if not isinstance(blockhash, str) or KEY.fullmatch(blockhash) is None:
            return None
        out["recentBlockhash"] = blockhash
    if "computeUnitLimit" in inputs:
        limit = inputs["computeUnitLimit"]
        if isinstance(limit, float) and limit.is_integer():
            limit = int(limit)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 0 <= limit <= _U32_MAX:
            return None
        out["computeUnitLimit"] = limit
    if "computeUnitPrice" in inputs:
        price = inputs["computeUnitPrice"]
        if not isinstance(price, str) or _DECIMAL.fullmatch(price) is None or int(price) >= _U64_LIMIT:
            return None
        out["computeUnitPrice"] = int(price)
    return out


def _taken_again(refund: Mapping[str, Any], required: object) -> bool | None:
    """Whether a Solana refund is taken again after the receiver's binding is unavailable, as x402's reference client
    decides it: the errorReason of refund's paymentResponse, the settle failure's decoded PAYMENT-RESPONSE, read first,
    or else the payment request's error, is _BINDING_UNAVAILABLE. None when paymentResponse is given and is not a
    mapping, or its errorReason is given and is not a string."""
    response = refund.get("paymentResponse")
    if "paymentResponse" in refund and not isinstance(response, Mapping):
        return None
    reason = response.get("errorReason") if isinstance(response, Mapping) else None
    if reason is not None and not isinstance(reason, str):
        return None
    if reason is None and isinstance(required, Mapping):
        reason = required.get("error")
    return reason == _BINDING_UNAVAILABLE


def _same_channel(ref: object, hold: Mapping[str, Any]) -> bool:
    return isinstance(ref, ChannelRef) and ref.network == hold["network"] and ref.channel == hold["channel"]


def _would_be_channel(unsigned: BatchUnsigned, binding: Any) -> ChannelRef | Declined:
    """The channel an in-channel build's payment would name, read by the binding's channel_ref from the build completed
    with _UNSIGNED_ANSWER's answers, before anything is signed."""
    unreadable = _declined("offer-unreadable", "The in-channel payment's channel cannot be read before it is signed.")
    answers: list[str] = []
    for request in unsigned.requests:
        kind = request.get("kind") if isinstance(request, Mapping) else None
        answer = _UNSIGNED_ANSWER.get(kind) if isinstance(kind, str) else None
        if answer is None:
            return unreadable
        answers.append(answer)
    completed = _guarded(lambda: unsigned.complete(answers))
    if isinstance(completed, Refusal):
        return _declined("offer-unreadable", completed.code)
    ref = _guarded(lambda: binding.channel_ref(completed))
    if isinstance(ref, Refusal):
        return _declined("offer-unreadable", ref.code)
    return ref if isinstance(ref, ChannelRef) else unreadable


async def within(
    doc: object,
    hold: ChannelHold,
    binding: Any,
    signer: Signer,
    refund: Mapping[str, Any] | None = None,
    inputs: Mapping[str, Any] | None = None,
    approver: Approver | None = None,
) -> Within | Declined:
    """Signs one later voucher, or a refund, in a held channel. doc is the seller's document as given: an x402
    document, or MPP's list of challenges. The ATR bytes, the opening's hash and the opening's channel are re-derived
    from the hold. An x402 challenge must advertise the held hash. An MPP session's challenge that names another
    channel or another hash is declined, and one with no legal context is signed under the held hash. A voucher's
    maxClaimableAmount is the recorded charge plus the option's amount; a refund's is the recorded charge. inputs are
    the buyer's own chain values a refund's build takes; inputs that are not a mapping are declined no-payable-option
    with <namespace>/input-malformed. within calls no approver for a voucher of the held channel, computes no summary
    of it and holds it to no ceiling: the opening was shown and approved. It recognises one by a list of the known kind:
    one request, of the form the pairing's in-channel build writes for a voucher, naming the held channel
    (_is_held_voucher). Every other build is another kind of signing, a Tempo v2 close's CloseAuthorization and the
    request_close of a Solana refund taken again among them: within shows it to approver with its summary, and act
    "close" where the payment is the channel's close, before the signer is called, and declines it summary-missing where
    it has no summary, and not-approved where approver is not given or answers anything but True
    (_shown_unless_voucher).

    A Solana refund is the voucher alone. Taken again after the receiver's binding is unavailable, it also carries the
    payer-signed request_close, built with the recentBlockhash, computeUnitLimit and computeUnitPrice of inputs: when
    the errorReason of refund's paymentResponse, the settle failure's decoded PAYMENT-RESPONSE, read first, or else
    the challenge's error, is invalid_batch_settlement_svm_receiver_binding_unavailable. A Solana refund value given in
    another form, or a paymentResponse that is not a mapping or whose errorReason is not a string, is declined
    no-payable-option with x402/input-malformed, and the refund taken again without a recentBlockhash with
    x402/input-missing. No other pairing's refund reads these values or this code.

    On x402's batch channels, the channel the built payment would name must be the held one before the signer is called.
    On MPP's sessions, a channel the challenge names must be the held one and a legal context, where present, must name
    the held hash, before the signer is called, and the voucher is built from the held opening. In both, the signed
    payment must then be of the expected kind, commit to the held hash where the pairing's voucher carries one, and
    name the held channel, or it is dropped."""
    if not _has_channel(binding):
        return _declined("pairing-not-supported", "The pairing has no channel.")
    ns = binding.id.split("/")[0]
    if not callable(getattr(binding, "build_within", None)):
        return _declined("pairing-not-supported", f"The pairing {binding.id} has no in-channel payment.")
    if not _is_hold(hold):
        return _declined("signed-not-bound", "The channel hold is malformed.")
    if hold["pairing"] != binding.id:
        return _declined("pairing-not-supported", f"The hold is not for the pairing {binding.id}.")
    refund_amount: int | None = None
    if refund is not None:
        amount = refund.get("amount") if isinstance(refund, Mapping) else None
        if not isinstance(refund, Mapping) or (
            "amount" in refund and (not isinstance(amount, str) or _DECIMAL.fullmatch(amount) is None)
        ):
            return _declined("no-payable-option", f"{ns}/input-missing")
        refund_amount = int(amount) if isinstance(amount, str) else None
    if inputs is not None and not isinstance(inputs, Mapping):
        return _declined("no-payable-option", f"{ns}/input-malformed")

    atr = _atr_of(hold)
    if atr is None or len(atr) > MAX_ATR_BYTES:
        return _declined("signed-not-bound", "The held ATR is unreadable.")
    h = atr_hash(atr)
    if not hash_equals(hold["h"], h):
        return _declined("hash-mismatch", "The held ATR does not hash to the held hash.")
    held = _held_opening(hold)
    opened = _guarded(lambda: binding.bound(held))
    if not isinstance(opened, str) or not hash_equals(opened, h):
        return _declined("signed-not-bound", "The pairing does not read the held ATR's hash from the held opening.")
    if not _same_channel(_guarded(lambda: binding.channel_ref(held)), hold):
        return _declined("signed-not-bound", "The held opening does not name the held channel.")

    if ns == "mpp":
        return await _session_within(binding, doc, hold, h, signer, refund, approver)
    read = _guarded(lambda: binding.read(doc))
    if isinstance(read, Refusal):
        return _declined("offer-unreadable", read.code)
    if not isinstance(read, Advertised):
        return _declined("offer-unreadable", f"{ns}/offer-unreadable")
    if not hash_equals(read.h, h):
        return _declined(
            "hash-mismatch", "The challenge advertises another ATR's hash than the one this channel opened for."
        )
    offer = read.offer
    options = offer.get("options") if isinstance(offer, Mapping) else None
    accepted = next(
        (o for o in (options if isinstance(options, list) else []) if isinstance(o, Mapping) and o.get("network") == hold["network"]),
        None,
    )  # fmt: skip
    if accepted is None:
        return _declined("no-payable-option", f"{ns}/no-payable-option")
    price = accepted.get("amount")
    if not isinstance(price, str) or _DECIMAL.fullmatch(price) is None:
        return _declined("offer-unreadable", f"{ns}/option-malformed")
    charged = int(hold["charged"])
    max_claimable = charged if refund is not None else charged + int(price)
    payload = hold["opening"].get("payload")
    channel_config = payload.get("channelConfig") if isinstance(payload, Mapping) else None
    required = offer.get("required") if isinstance(offer, Mapping) else None
    solana_refund = refund is not None and binding.id == _SOLANA_BATCH
    values = _refund_inputs(inputs if inputs is not None else {}) if solana_refund else {}
    retry = _taken_again(refund, required) if refund is not None and solana_refund else False
    if values is None or retry is None:
        return _declined("no-payable-option", f"{ns}/input-malformed")
    if retry and "recentBlockhash" not in values:
        return _declined("no-payable-option", f"{ns}/input-missing")

    w: dict[str, Any] = {
        "required": required,
        "accepted": accepted,
        "channelConfig": channel_config,
        "maxClaimableAmount": max_claimable,
    }
    if refund is not None:
        w["refund"] = {} if refund_amount is None else {"amount": refund_amount}
    if retry:
        w.update(values)
    unsigned = _guarded(lambda: binding.build_within(w, h))
    if isinstance(unsigned, Refusal):
        return _declined("offer-unreadable", unsigned.code)
    if not isinstance(unsigned, BatchUnsigned):
        return _declined("offer-unreadable", f"{ns}/build-failed")
    would_be = _would_be_channel(unsigned, binding)
    if isinstance(would_be, Declined):
        return would_be
    if not _same_channel(would_be, hold):
        return _declined("no-payable-option", "The challenge asks for a payment in a channel this hold did not open.")
    request = _gate.json_form({"kind": "batch", "requests": list(unsigned.requests)})
    expected = "close" if refund is not None and refund_amount is None else "within"
    unshown = await _shown_unless_voucher(binding.id, request, hold, signer, approver, expected)
    if unshown is not None:
        return unshown

    try:
        answer = await signer.sign(request)
    except Exception:
        return _declined("signer-failed", "The signer did not sign.")
    if not isinstance(answer, list) or len(answer) != len(unsigned.requests) or not all(isinstance(s, str) for s in answer):
        return _declined("signed-not-bound", "The signer's answer did not complete the payment.")
    completed = _guarded(lambda: unsigned.complete(answer))
    if isinstance(completed, Refusal):
        return _declined("signed-not-bound", completed.code)
    if not isinstance(completed, dict):
        return _declined("signed-not-bound", "The signer's answer did not complete the payment.")
    signed = with_payment_identifier(completed, required, secrets.token_urlsafe(_REF_BYTES))
    if isinstance(signed, Refusal):
        return _declined("signed-not-bound", signed.code)

    if _guarded(lambda: binding.channel_kind(signed)) != expected:
        return _declined("signed-not-bound", f"The signed payment is not a {expected} payment.")
    inside = _guarded(lambda: binding.bound_within(signed))
    if isinstance(inside, Refusal):
        unbound = _NOT_BOUND_WITHIN.fullmatch(inside.code) is None
    else:
        unbound = not isinstance(inside, str) or not hash_equals(inside, h)
    if unbound:
        return _declined("signed-not-bound", "The signed voucher does not commit to the held ATR's hash.")
    if not _same_channel(_guarded(lambda: binding.channel_ref(signed)), hold):
        return _declined("signed-not-bound", "The signed voucher does not name the held channel.")
    signed_max = hold["signedMax"] if int(hold["signedMax"]) > max_claimable else str(max_claimable)
    return Within(signed=signed, hold={**hold, "signedMax": signed_max})


async def _session_within(
    binding: Any,
    doc: object,
    hold: ChannelHold,
    h: str,
    signer: Signer,
    refund: Mapping[str, Any] | None,
    approver: Approver | None,
) -> Within | Declined:
    """One voucher, or the close, in a held MPP session. The within challenge is the first of the document that either
    offers the pairing on the held network, or names a channel of the pairing on the held network, as session_resume
    reads it for the pairing's method. A named channel must be the held one, the challenge's opaque, where present,
    must be MPP's flat string-to-string map, and a legal context in it must name the held hash; each is checked before
    the signer is called. The voucher's cumulative amount is the recorded charge plus the challenge's amount, and the
    close's is the recorded charge. Every channel value comes from the held opening, through the binding's
    build_within. A build that is not a voucher of the held channel is shown to approver first
    (_shown_unless_voucher)."""
    if refund is not None and "amount" in refund:
        return _declined("pairing-not-supported", "mpp/within-action-not-built")
    challenge: Any = None
    candidates: list[Any] = doc[:_MAX_CHALLENGES] if isinstance(doc, list) else []
    for c in candidates:
        if not isinstance(c, Mapping):
            continue
        named = _named_channel(c, binding.id)
        if named is _NONE:
            if binding.id in pairings_of_placed(c) and mpp_network(c) == hold["network"]:
                challenge = c
                break
            continue
        if named is None or named.network != hold["network"]:
            continue
        if named.channel != hold["channel"]:
            return _declined("no-payable-option", "The challenge names a channel this hold did not open.")
        challenge = c
        break
    if challenge is None:
        return _declined("no-payable-option", "mpp/no-payable-option")
    named_h = _legal_context_of(challenge)
    if isinstance(named_h, Refusal):
        return _declined("offer-unreadable", named_h.code)
    if named_h is not None and not hash_equals(named_h, h):
        return _declined("hash-mismatch", "The challenge names another ATR's hash than the one this channel opened for.")
    request_body = request_of(challenge)
    amount = request_body.get("amount") if request_body is not None else None
    if not isinstance(amount, str) or _DECIMAL.fullmatch(amount) is None:
        return _declined("offer-unreadable", "mpp/request-malformed")
    action = "close" if refund is not None else "voucher"
    cumulative = int(hold["charged"]) if action == "close" else int(hold["charged"]) + int(amount)

    w = {"challenge": challenge, "opening": _held_opening(hold), "cumulativeAmount": cumulative, "action": action}
    unsigned = _guarded(lambda: binding.build_within(w, h))
    if isinstance(unsigned, Refusal):
        code: DeclineCode = "pairing-not-supported" if unsigned.code.endswith("/within-action-not-built") else "offer-unreadable"
        return _declined(code, unsigned.code)
    if not isinstance(unsigned, BatchUnsigned):
        return _declined("offer-unreadable", "mpp/build-failed")
    request = _gate.json_form({"kind": "batch", "requests": list(unsigned.requests)})
    expected = "close" if action == "close" else "within"
    unshown = await _shown_unless_voucher(binding.id, request, hold, signer, approver, expected)
    if unshown is not None:
        return unshown
    try:
        answer = await signer.sign(request)
    except Exception:
        return _declined("signer-failed", "The signer did not sign.")
    if not isinstance(answer, list) or len(answer) != len(unsigned.requests) or not all(isinstance(s, str) for s in answer):
        return _declined("signed-not-bound", "The signer's answer did not complete the payment.")
    signed = _guarded(lambda: unsigned.complete(answer))
    if isinstance(signed, Refusal):
        return _declined("signed-not-bound", signed.code)
    if not isinstance(signed, dict):
        return _declined("signed-not-bound", "The signer's answer did not complete the payment.")

    if _guarded(lambda: binding.channel_kind(signed)) != expected:
        return _declined("signed-not-bound", f"The signed payment is not a {expected} payment.")
    inside = _guarded(lambda: binding.bound_within(signed))
    if isinstance(inside, Refusal):
        unbound = _NOT_BOUND_WITHIN.fullmatch(inside.code) is None
    else:
        unbound = not isinstance(inside, str) or not hash_equals(inside, h)
    if unbound:
        return _declined("signed-not-bound", "The signed voucher does not commit to the held ATR's hash.")
    if not _same_channel(_guarded(lambda: binding.channel_ref(signed)), hold):
        return _declined("signed-not-bound", "The signed voucher does not name the held channel.")
    signed_max = hold["signedMax"] if int(hold["signedMax"]) > cumulative else str(cumulative)
    return Within(signed=signed, hold={**hold, "signedMax": signed_max})


# An EIP-712 voucher's form, as a pairing's in-channel build writes it: its domain's name, its amount member, and that
# member's type.
_VoucherForm = tuple[str, str, str]

# The EIP-712 vouchers within signs with no approver, by pairing: Voucher(bytes32 channelId, <width> <amount>) under
# the domain {name, version "1", chainId, verifyingContract}, as the protocol package's in-channel build of each
# pairing writes one.
_EIP712_VOUCHERS: dict[str, tuple[_VoucherForm, ...]] = {
    "mpp/session/evm": (("EVM Payment Channel", "cumulativeAmount", "uint128"),),
    "mpp/session/tempo": (
        ("TIP20 Channel Reserve", "cumulativeAmount", "uint96"),
        ("Tempo Stream Channel", "cumulativeAmount", "uint128"),
    ),
    "x402/batch-settlement/eip155": (("x402 Batch Settlement", "maxClaimableAmount", "uint128"),),
}
_HASH32 = re.compile(r"0x[0-9a-fA-F]{64}")
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


def _members_are(v: object, members: list[tuple[str, str]]) -> bool:
    """Whether v is a list of {name, type} members, exactly members in order."""
    return (
        isinstance(v, list)
        and len(v) == len(members)
        and all(isinstance(m, Mapping) and len(m) == 2 and (m.get("name"), m.get("type")) == want for m, want in zip(v, members))
    )


def _amount_below(v: object, bits: int) -> int | None:
    """A non-negative integer below 2**bits: an int (a bool is none) or a decimal string; else None."""
    n = v if isinstance(v, int) and not isinstance(v, bool) else int(v) if isinstance(v, str) and _DECIMAL.fullmatch(v) else None
    return n if n is not None and 0 <= n < 2**bits else None


def _eip712_voucher(r: Mapping[str, Any], hold: ChannelHold, forms: tuple[_VoucherForm, ...]) -> bool:
    """Whether r is an eip712 voucher of the held channel, in one of forms: primaryType "Voucher", its type the form's
    two members and no other type but EIP712Domain, the domain the form's name and version "1" on the held network's
    chain, and the message exactly the channel id, the held channel's, and the amount, below 2**width."""
    td = r.get("typedData")
    if r.get("kind") != "eip712" or not isinstance(td, Mapping) or td.get("primaryType") != "Voucher":
        return False
    types, d, m = td.get("types"), td.get("domain"), td.get("message")
    if not isinstance(types, Mapping) or not isinstance(d, Mapping) or not isinstance(m, Mapping):
        return False
    if any(k not in ("Voucher", "EIP712Domain") for k in types):
        return False
    form = next((f for f in forms if d.get("name") == f[0]), None)
    if form is None or d.get("version") != "1":
        return False
    parts = hold["network"].split(":")
    chain = _amount_below(d.get("chainId"), 256)
    if len(parts) != 2 or parts[0] != "eip155" or chain is None or str(chain) != parts[1]:
        return False
    _, amount, width = form
    if not _members_are(types.get("Voucher"), [("channelId", "bytes32"), (amount, width)]):
        return False
    if len(m) != 2 or "channelId" not in m or amount not in m:
        return False
    if _amount_below(m[amount], 96 if width == "uint96" else 128) is None:
        return False
    id_ = m["channelId"]
    return isinstance(id_, str) and _HASH32.fullmatch(id_) is not None and id_.lower() == hold["channel"].lower()


def _svm_voucher(r: Mapping[str, Any], hold: ChannelHold) -> bool:
    """Whether r is an x402/batch-settlement/solana voucher of the held channel: ed25519-raw, for the held opening's
    authorized signer (its channelConfig.payerAuthorizer), over the 50 bytes x402's scheme signs
    (scheme_batch_settlement_svm.md): 56 01, the held channel's id, the amount as a u64 and the expiry, 0, as an i64,
    little-endian."""
    payload = hold["opening"].get("payload")
    config = payload.get("channelConfig") if isinstance(payload, Mapping) else None
    signer = config.get("payerAuthorizer") if isinstance(config, Mapping) else None
    m = hex_bytes(r.get("message"))
    if r.get("kind") != "ed25519-raw" or not isinstance(signer, str) or r.get("signer") != signer or m is None:
        return False
    if len(m) != 50 or m[:2] != b"\x56\x01" or any(m[42:]):
        return False
    return bool(b58_encode(m[2:34]) == hold["channel"])


def _xrpl_claim(r: Mapping[str, Any], hold: ChannelHold) -> bool:
    """Whether r is an mpp/session/xrpl claim of the held channel: xrpl-claim whose channelId is the held channel's, and
    whose bytes, the bytes signed, are the XRPL claim of that channel and drops (CLM\\0, the channel id, the drops as a
    big-endian u64)."""
    channel, drops, data = r.get("channelId"), r.get("drops"), hex_bytes(r.get("bytes"))
    if r.get("kind") != "xrpl-claim" or not isinstance(channel, str) or _HEX64.fullmatch(channel) is None:
        return False
    if not isinstance(drops, int) or isinstance(drops, bool) or not 0 <= drops < _U64_LIMIT or data is None:
        return False
    if channel.upper() != hold["channel"].upper():
        return False
    return data == b"CLM\x00" + bytes.fromhex(channel) + drops.to_bytes(8, "big")


def _eip712_of(forms: tuple[_VoucherForm, ...]) -> Callable[[Mapping[str, Any], ChannelHold], bool]:
    return lambda r, hold: _eip712_voucher(r, hold, forms)


# The one-request vouchers within signs with no approver, by pairing: the list of the known kind. A pairing not here has
# none, and every request its in-channel build hands the signer is shown first.
_VOUCHERS: dict[str, Callable[[Mapping[str, Any], ChannelHold], bool]] = {
    **{pairing: _eip712_of(forms) for pairing, forms in _EIP712_VOUCHERS.items()},
    _SOLANA_BATCH: _svm_voucher,
    "mpp/session/xrpl": _xrpl_claim,
}


def _is_held_voucher(pairing: str, request: Mapping[str, Any], hold: ChannelHold) -> bool:
    """Whether a build, the batch the signer would be handed, is a voucher of the held channel, which within signs with
    no approver: one request, which the pairing's entry in _VOUCHERS recognises as its voucher of the held channel."""
    known = _VOUCHERS.get(pairing)
    requests = request.get("requests")
    return (
        known is not None
        and isinstance(requests, list)
        and len(requests) == 1
        and isinstance(requests[0], Mapping)
        and known(requests[0], hold)
    )


def _held_opened(pairing: str, hold: ChannelHold) -> Opened | None:
    """The held opening, read as the step that opened the channel, for a pairing whose later steps a summary row reads
    with it: a Tempo session's (held_tempo_opening) and an x402/batch-settlement/solana channel's
    (held_solana_batch_opening). None for any other."""
    if pairing == "mpp/session/tempo":
        return held_tempo_opening(hold.get("opening"))
    if pairing == _SOLANA_BATCH:
        return held_solana_batch_opening(hold.get("opening"), hold["network"])
    return None


async def _shown_unless_voucher(
    pairing: str, request: dict[str, Any], hold: ChannelHold, signer: Signer, approver: Approver | None, expected: str
) -> Declined | None:
    """Nothing of a new kind is signed unshown. A build that is a voucher of the held channel (_is_held_voucher) is
    signed with no approver: None. Any other build, a Tempo v2 close's close authorization and a Solana refund's
    request_close among them, is shown first: the summary of request, the batch the signer will be handed, read with
    the held opening as the step that opened the channel (_held_opened) and the signer's account as the payer, is given
    to approver with the act "close" where the payment is the channel's close, else "payment", and the one signing,
    SigningStep(0, 1). None once the approver answers True; else the decline: summary-missing where the batch has no
    summary, not-approved where no approver is given or it answers anything but True, raises or fails. No ceiling is
    applied: such a build signs no deadline of its own, and pays from the deposit the opening moved."""
    if _is_held_voucher(pairing, request, hold):
        return None
    atr_bytes = _atr_of(hold)
    account = signer.account
    summary = (
        None
        if atr_bytes is None
        else summary_of(pairing, request, atr_bytes, network_of(account), _held_opened(pairing, hold), account)
    )
    if summary is None:
        return _declined("summary-missing", f"The gate has no summary of the in-channel payment of {pairing}.")
    if approver is None:
        return _declined("not-approved", "No approver was given for the in-channel payment.")
    act: Literal["close", "payment"] = "close" if expected == "close" else "payment"
    to_sign = ToSign(act=act, pairing=pairing, request=copy.deepcopy(request), summary=summary, step=SigningStep(0, 1))
    try:
        answer: object = approver(to_sign)
        if inspect.isawaitable(answer):
            answer = await answer
    except Exception:
        answer = None
    return None if answer is True else _declined("not-approved", "The approver did not approve the in-channel payment.")


_NONE = ChannelRef("", "")


def _named_channel(c: Mapping[str, Any], pairing: str) -> ChannelRef | None:
    """The channel a challenge of the pairing names for the client to resume: _NONE when it names none, None when the
    challenge is not of the pairing, and otherwise session_resume's network and channel, spelled as the pairing's
    channel_ref spells a held channel. A named channel that session_resume cannot read names a channel no hold
    opened."""
    ref = session_resume(c)
    if ref is None:
        return _NONE
    if f"mpp/{c.get('intent')}/{c.get('method')}" != pairing:
        return None
    return ChannelRef("unread", "unread") if isinstance(ref, Refusal) else ref


def _legal_context_of(c: Mapping[str, Any]) -> str | Refusal | None:
    """The hash a challenge's opaque names as its legal context: None when there is no opaque or it has no
    legalContext member; mpp/opaque-malformed when the opaque is not MPP's flat string-to-string map (decode_string_map:
    base64url without padding, at most 8 KiB decoded, UTF-8, a JSON object of string members with an RFC 8785 form);
    mpp/legal-context-malformed when its legalContext is not an LCP string."""
    if "opaque" not in c:
        return None
    opaque = decode_string_map(c["opaque"])
    if opaque is None:
        return Refusal("mpp/opaque-malformed")
    if "legalContext" not in opaque:
        return None
    named = from_lcp_string(opaque["legalContext"])
    return Refusal("mpp/legal-context-malformed") if named is None else named


def record_charge(hold: ChannelHold, charged_cumulative_amount: str) -> ChannelHold | Declined:
    """Records the server's cumulative charge for the channel. It must be a decimal no lower than the charge last
    recorded and no higher than the largest amount signed in the channel."""
    if not _is_hold(hold):
        return _declined("signed-not-bound", "The channel hold is malformed.")
    if not isinstance(charged_cumulative_amount, str) or _DECIMAL.fullmatch(charged_cumulative_amount) is None:
        return _declined("offer-unreadable", "The charged amount is not a decimal.")
    charged = int(charged_cumulative_amount)
    if charged < int(hold["charged"]):
        return _declined("offer-unreadable", "The charged amount is below the charge already recorded.")
    if charged > int(hold["signedMax"]):
        return _declined("offer-unreadable", "The charged amount is above the largest amount signed in the channel.")
    return {**hold, "charged": str(charged)}
