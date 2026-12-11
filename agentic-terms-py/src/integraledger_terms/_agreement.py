"""The agreement payment, in two calls. Called without an approved payment, agree asks the agreement URL for its
challenge and returns the agreement payment for the buyer's agent to approve, signing nothing: the challenge's first
option, in document order, that the signer can pay with one of the agreement pairings the caller gives, whose payment
can itself be the agreement (a pairing at coverage full whose registry data holds agreement), and that the charge's
agreementOn admits, where the charge is given. The payment is built and checked for the act agreement, so on a pairing
whose single-use value is H itself it carries the agreement's own value. Called with the payment the agent approved, it
builds exactly that payment, holds it to its summary and its own pairing's ceiling, signs it, sends it, and returns the
resource's receipt once the payment is recorded. Nothing is signed when the challenge advertises another hash, and
nothing is sent unless the pairing reads the hash from the completed payment. Once sent, the same signed payment is sent
again after each 202, 5xx or timeout, each paid request bounded by min(maxTimeoutSeconds, 120) + 60 + 10 seconds and the
whole exchange by the paid option's maxTimeoutSeconds + 180 seconds; no second agreement payment is signed, and every
decline after it was sent carries it as moved. Setting the caller's signal ends the exchange at its next step. The
exchange's bound ends that one attempt and nothing else: asked again without the approved payment, the gate reads from
the agreement URL whether the payment is recorded, and signs nothing."""

import asyncio
import base64
import re
import time
from collections.abc import Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, TypeVar

import httpx

from . import _gate
from ._checks import Approval, is_ceilings
from ._core import AtrHash, hash_equals, is_hash
from ._core import atr_hash as hash_of
from ._stated import stated_fault
from .bindings._codec import b64_decode, js_json
from .bindings._jose import UNPARSED, parse_json
from .bindings._lcp import is_https_link, is_other_scheme_link
from .bindings._mpp import network as mpp_network
from .bindings._mpp import parse_challenges
from .bindings._mpp import read as mpp_read
from .bindings._x402 import MAX_OPTIONS, is_offered, timeout_seconds
from ._types import (
    agreement_of,
    Advertised,
    AgreementChallenges,
    AgreementPayment,
    AgreementReceipt,
    Agreed,
    Binding,
    Ceilings,
    Chosen,
    Declined,
    Inputs,
    Moved,
    Refusal,
    Signer,
    ToApprove,
)

UNPAID_DEADLINE_S = 10.0
EXCHANGE_CAP_S = 120
SETTLE_S = 60
VERIFY_S = 10
WINDOW_EXTRA_S = 180
MAX_ANSWER_BYTES = 65_536
RETRY_DEFAULT_S = 2
RETRY_MIN_S = 1

_DECIMAL = re.compile(r"[0-9]{1,9}")
# The answers whose content the exchange reads: a receipt, and a payment request.
_READ_STATUSES = (200, 402)

T = TypeVar("T")


def _clock() -> float:
    return time.monotonic()


async def _sleep(seconds: float) -> None:
    await asyncio.sleep(seconds)


@dataclass(frozen=True, slots=True)
class _Answer:
    status: int
    payment_required: str | None
    www_authenticate: tuple[str, ...]
    retry_after: str | None
    body: bytes | None


@dataclass(frozen=True, slots=True)
class _Unanswered:
    """A request that reached no answer: its deadline passed, or the URL could not be reached."""


@dataclass(frozen=True, slots=True)
class _Ended:
    """The caller's signal ended the step before it finished."""


def _failed(detail: str, moved: Moved | None = None) -> Declined:
    return Declined("agreement-failed", detail, moved)


def _ended() -> Declined:
    return _failed("The caller's signal ended the agreement exchange before the payment was sent.")


def _is_ended(signal: asyncio.Event | None) -> bool:
    return signal is not None and signal.is_set()


async def _until(signal: asyncio.Event | None, work: Coroutine[Any, Any, T]) -> T | _Ended:
    """The result of work, or _Ended when the caller's signal is set first; work is then cancelled."""
    if signal is None:
        return await work
    if signal.is_set():
        work.close()
        return _Ended()
    task = asyncio.ensure_future(work)
    waiter = asyncio.ensure_future(signal.wait())
    try:
        await asyncio.wait({task, waiter}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for pending in (task, waiter):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(task, waiter, return_exceptions=True)
    if task.done() and not task.cancelled():
        return task.result()
    return _Ended()


def _server_error(status: int) -> bool:
    """A 5xx answer to the paid request, which is read as a timeout: the same payment is sent again."""
    return 500 <= status <= 599


def _to_base64(value: object) -> str | None:
    """Standard base64 of the UTF-8 bytes of the JSON text JSON.stringify writes for value, each lone surrogate
    escaped and each number that is not finite written as null, as JSON.stringify writes them; None when js_json
    cannot write it: nested more than 64 levels, as the protocol package reads JSON, or not JSON data."""
    try:
        text = js_json(value, null_non_finite=True)
    except (TypeError, ValueError):
        return None
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _from_base64_json(header: str) -> object | None:
    """The JSON value a header of at most 64 KiB carries as padded standard base64 (RFC 4648 section 4) whose final
    character's unused bits are zero, of UTF-8 JSON text nested at most 64 levels deep whose leading byte order mark is
    kept as a character; None for anything else."""
    raw = b64_decode(header) if len(header) <= MAX_ANSWER_BYTES else None
    if raw is None:
        return None
    try:
        loaded: object = parse_json(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return None if loaded is UNPARSED else loaded


def _retry_seconds(header: str | None) -> int:
    """retry-after as one to nine decimal digits of seconds, surrounding spaces, tabs, CRs and LFs aside, at least 1; 2
    for any other value or none."""
    value = _gate._trim_http_whitespace(header) if header is not None else None
    if value is None or _DECIMAL.fullmatch(value) is None:
        return RETRY_DEFAULT_S
    return max(RETRY_MIN_S, int(value))


async def _get(
    fetch: httpx.AsyncClient, url: str, signature: str | None, seconds: float
) -> _Answer | _Unanswered | Declined:
    """One GET of the agreement URL, asking for the identity coding, with no redirect and a deadline of seconds over
    headers and body, which is also the request's own httpx timeout. A 200 or a 402, the answers the exchange reads,
    whose Content-Encoding names any coding is agreement-failed with its body unread; a 200 body is read as sent, up to
    64 KiB, and nothing is decoded; any other body is left unread."""
    headers = dict(_gate.IDENTITY) if signature is None else {**_gate.IDENTITY, "PAYMENT-SIGNATURE": signature}
    too_large = _failed("The agreement receipt is larger than 64 KiB.")
    try:
        async with asyncio.timeout(seconds):
            async with fetch.stream("GET", url, headers=headers, follow_redirects=False, timeout=seconds) as response:
                answer = _Answer(
                    status=response.status_code,
                    payment_required=response.headers.get("payment-required"),
                    www_authenticate=tuple(response.headers.get_list("www-authenticate")),
                    retry_after=response.headers.get("retry-after"),
                    body=None,
                )
                if response.status_code in _READ_STATUSES and not _gate.is_identity(
                    response.headers.get("content-encoding")
                ):
                    return _failed("The agreement URL served a content coding other than identity.")
                if response.status_code != 200:
                    return answer
                if _gate._declared_over(response.headers.get("content-length"), MAX_ANSWER_BYTES):
                    return too_large
                if response.is_stream_consumed:
                    return too_large if len(response.content) > MAX_ANSWER_BYTES else replace(answer, body=response.content)
                body = bytearray()
                async for chunk in response.aiter_raw():
                    body += chunk
                    if len(body) > MAX_ANSWER_BYTES:
                        return too_large
                return replace(answer, body=bytes(body))
    except Exception:
        return _Unanswered()


def _receipt(body: bytes | None, h: AtrHash, unpaid: bool = False) -> Agreed | Declined:
    """The receipt a 200 carries, when it is the agreement receipt for h: its form (agreed True, a string network and
    transaction) and its atrHash are checked, and the transaction it names is not read. unpaid, where the 200 answered
    the unpaid request, marks the receipt unpaid=True: this call made no agreement payment and read none."""
    try:
        parsed: object = parse_json((body or b"").decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _failed("The agreement URL answered 200 without a JSON receipt.")
    if parsed is UNPARSED or not isinstance(parsed, Mapping):
        return _failed("The agreement URL answered 200 without a JSON receipt.")
    atr_hash = parsed.get("atrHash")
    if not isinstance(atr_hash, str) or not is_hash(atr_hash) or not hash_equals(atr_hash, h):
        return _failed("The agreement receipt names another ATR hash.")
    network = parsed.get("network")
    transaction = parsed.get("transaction")
    if parsed.get("agreed") is not True or not isinstance(network, str) or not isinstance(transaction, str):
        return _failed("The agreement receipt is not a recorded agreement.")
    return Agreed(AgreementReceipt(atr_hash=atr_hash, agreed=True, network=network, transaction=transaction, unpaid=unpaid))


def is_agreement_pairings(value: object) -> bool:
    """Whether value is a list of the agreement pairings a caller gives: a list or a tuple, each entry the binding of an
    x402 pairing the gate has a buyer piece for. The list may be empty, and then no x402 agreement option is payable."""
    return isinstance(value, (list, tuple)) and all(
        _gate._piece(binding) is not None and str(binding.id).startswith("x402/") for binding in value
    )


# Whether an agreement option, paid with the pairing given, is one the charge can follow.
_Admits = Callable[[Binding, Mapping[str, Any]], bool]


def _any(agreement: Binding, option: Mapping[str, Any]) -> bool:
    return True


def _charge_network(chosen: Chosen) -> str | None:
    """The network the charge chosen pays on, as its choice names it: an x402 choice's accepted.network, or the network
    the MPP read gives its challenge; None where the choice names neither."""
    choice = chosen.choice if isinstance(chosen, Chosen) else None
    if not isinstance(choice, Mapping):
        return None
    accepted = choice.get("accepted")
    if isinstance(accepted, Mapping):
        network = accepted.get("network")
        return network if isinstance(network, str) else None
    challenge = choice.get("challenge")
    if not isinstance(challenge, Mapping):
        return None
    try:
        read = mpp_network(challenge)
    except Exception:
        return None
    return read if isinstance(read, str) else None


def _admitting(charge: Binding, chosen: Chosen) -> _Admits:
    """The agreement options the charge paid through charge as chosen can follow, by the agreementOn of the pairing's
    registry data (agreement_on): any, or none stated, any option; same-network, an option on the charge's own network;
    a pairing id, an option of that pairing on that network. A charge whose network its choice does not name follows
    none but under any."""
    on = getattr(charge, "agreement_on", None)
    if on is None or on == "any":
        return _any
    network = _charge_network(chosen)

    def admits(agreement: Binding, option: Mapping[str, Any]) -> bool:
        return network is not None and option.get("network") == network and (on == "same-network" or agreement.id == on)

    return admits


@dataclass(frozen=True, slots=True)
class _Selected:
    """What the gate pays for an agreement: the option, which is the accepts entry itself, so that the agreement payment
    handed back unchanged holds it by identity (is_offered); its pairing, its read, the gate's choice, and the deadlines
    the option's maxTimeoutSeconds gives."""

    option: dict[str, Any]
    binding: Binding
    read: Advertised
    chosen: Chosen
    limits: tuple[int, int]


def _select(
    pairings: Sequence[Binding],
    required: Mapping[str, Any],
    account: str,
    inputs: Inputs,
    approved: Mapping[str, Any] | None = None,
    admits: _Admits = _any,
) -> _Selected | Declined:
    """The option the agreement is paid with, by the main payment's rule: the options in document order, and the first
    one the signer can pay whose pairing's payment can itself be the agreement (agreement_of) and which the charge can
    follow (admits). An option's pairing is the first of the caller's agreement pairings, pairings, in the order given,
    whose read accepts the challenge holding only that option. An option whose maxTimeoutSeconds gives no deadline
    (_bounds) is not payable, whichever pairing reads it. An accepts that is not a list, holds more than 32 entries or
    holds no mapping serves no option, and is declined offer-unreadable with the code the reads of pairings give the
    whole challenge (_unserved_code). With approved, the challenge is checked whole in the
    same way and for a fault of its own (_challenge_fault), declined offer-unreadable with that code; then approved
    must be one of accepts (is_offered: by identity or by equal RFC 8785 form), else it is declined offer-unreadable
    with x402/option-not-in-document; and it is the one option read and chosen."""
    accepts = required.get("accepts")
    if (
        not isinstance(accepts, Sequence)
        or isinstance(accepts, (str, bytes))
        or len(accepts) > MAX_OPTIONS
        or not any(isinstance(option, Mapping) for option in accepts)
    ):
        return Declined("offer-unreadable", _unserved_code(pairings, required))
    if approved is not None:
        fault = _challenge_fault(pairings, required)
        if fault is not None:
            return Declined("offer-unreadable", fault)
        if not is_offered(accepts, approved):
            return Declined("offer-unreadable", "x402/option-not-in-document")
    now = _gate._now()
    unreadable: str | None = None
    unpayable: str | None = None
    for option in accepts if approved is None else [approved]:
        if not isinstance(option, Mapping):
            continue
        only = {**required, "accepts": [option]}
        found: tuple[Binding, Advertised] | None = None
        for binding in pairings:
            read = binding.read(only)
            if isinstance(read, Advertised):
                found = (binding, read)
                break
            if read.code != "x402/no-payable-option" and unreadable is None:
                unreadable = read.code
        if found is None and unreadable is None:
            unreadable = stated_fault("x402", [option])
        if found is None or agreement_of(found[0]) is None or not admits(found[0], option):
            continue
        limits = _bounds(option)
        if limits is None:
            continue
        piece = _gate._piece(found[0])
        if piece is None:
            continue
        chosen = piece.choose(found[1], account, inputs, now, _gate._ref(), only)
        if isinstance(chosen, Refusal):
            unpayable = unpayable if unpayable is not None else chosen.code
            continue
        kept = option if isinstance(option, dict) else dict(option)
        return _Selected(option=kept, binding=found[0], read=found[1], chosen=replace(chosen, act="agreement"), limits=limits)
    if unpayable is None and unreadable is not None:
        return Declined("offer-unreadable", unreadable)
    return Declined("no-payable-option", unpayable if unpayable is not None else "x402/no-payable-option")


def _unserved_code(pairings: Sequence[Binding], required: Mapping[str, Any]) -> str:
    """The code the reads of pairings give a challenge that serves no option: the first refusal, in the order given,
    that is not x402/no-payable-option (a fault of the whole challenge, such as its version or legal context, or an
    accepts that is not a list of at most 32 entries), else x402/no-payable-option."""
    for binding in pairings:
        read = binding.read(required)
        if isinstance(read, Refusal) and read.code != "x402/no-payable-option":
            return read.code
    return "x402/no-payable-option"


def _challenge_fault(pairings: Sequence[Binding], required: Mapping[str, Any]) -> str | None:
    """The code the reads of pairings give a challenge that none of them serves for a fault of its own beside its
    options, such as its version, legal context or agreement URL (_unserved_code); None when a read serves it, or when
    none refuses it with a code other than x402/no-payable-option."""
    if any(isinstance(binding.read(required), Advertised) for binding in pairings):
        return None
    code = _unserved_code(pairings, required)
    return None if code == "x402/no-payable-option" else code


def _bounds(option: Mapping[str, Any]) -> tuple[int, int] | None:
    """The paid request's deadline and the whole exchange's, in seconds, from the option's maxTimeoutSeconds: a JSON
    number with an integral value from 1 to 2^53 - 1, whether written 60 or 60.0."""
    t = timeout_seconds(option.get("maxTimeoutSeconds"))
    if t is None:
        return None
    return min(t, EXCHANGE_CAP_S) + SETTLE_S + VERIFY_S, t + WINDOW_EXTRA_S


def _is_agreement_payment(value: object) -> bool:
    """Whether value has the form of an agreement payment: an agreement URL, an option and a payment request."""
    return (
        isinstance(value, AgreementPayment)
        and isinstance(value.url, str)
        and isinstance(value.option, Mapping)
        and isinstance(value.required, Mapping)
    )


def _paying(
    pairings: Sequence[Binding],
    required: Mapping[str, Any],
    h: AtrHash,
    account: str,
    inputs: Inputs,
    approved: Mapping[str, Any] | None = None,
    admits: _Admits = _any,
) -> tuple[_Selected, tuple[int, int]] | Declined:
    """The option chosen from required for h with pairings, approved when given, with its bounds, once the challenge is
    found to advertise h."""
    selected = _select(pairings, required, account, inputs, approved, admits)
    if isinstance(selected, Declined):
        return selected
    if not hash_equals(selected.read.h, h):
        return Declined("hash-mismatch", "The agreement challenge advertises another ATR hash.")
    return selected, selected.limits


async def agree(
    atr_bytes: bytes,
    url: str,
    signer: Signer,
    fetch: httpx.AsyncClient,
    *,
    agreement_pairings: Sequence[Binding],
    approved: AgreementPayment | None = None,
    inputs: Inputs | None = None,
    ceilings: Ceilings | None = None,
    signal: asyncio.Event | None = None,
    chosen: Chosen | None = None,
    charge: Binding | None = None,
) -> ToApprove | AgreementChallenges | Agreed | Declined:
    """Without approved: ask the agreement URL for its challenge and return the agreement payment to approve, signing
    nothing, or, where the agreement URL answers that unpaid request with a receipt, that receipt, marked unpaid=True: no
    agreement payment was made or read, and the receipt is the agreement URL's statement alone (terms' profile
    buyer-gate.md, rule 18). With approved: sign exactly that payment with
    signer, send it to url, and return the receipt once recorded; a payment whose challenge the protocol package's read
    refuses for a fault of its own (its version, legal context or agreement URL, or an accepts that is not a list of at
    most 32 entries holding a mapping) is declined as the unpaid request declines that challenge, and one whose option
    is not one of that challenge's accepts, by RFC 8785 form, is declined offer-unreadable with
    x402/option-not-in-document, each before any fetch or signer call. Before the signer is called, the agreement
    payment is held to its summary and its own pairing's ceiling, as transact holds it (terms' profile buyer-gate.md,
    checks 9 to 11, rule 12): a request the gate has no summary for is declined summary-missing, one payable past the
    ceiling past-ceiling or no-end, and a wallet that picks its expiry is handed the latest deadline it may sign and
    held to it. ceilings raises that ceiling as it does in transact. agree calls no approver: showing the agreement
    payment before it is approved is the caller's step.
    atr_bytes are the ATR the gate compared, whose hash the agreement payment carries; agreement_pairings are the x402
    pairings the agreement may be paid with, the bindings the caller imports from this package, and an option's pairing
    is the first of them, in the order given, whose read accepts the challenge holding only that option; inputs are the
    buyer's own chain values; setting signal ends the exchange; chosen is the charge the agreement is for, exactly as
    confirm returned it, and charge the binding it was chosen through, and only an option that pairing's agreementOn
    admits is paid (any option where chosen is not given). An agreement_pairings that is not a list or a tuple of
    bindings of x402 pairings the gate has a buyer piece for, an approved value that is not of the agreement payment's
    form, inputs or ceilings that are not a mapping, a signal that is not an asyncio.Event, a chosen that is not a
    Chosen or is given without a charge that is the binding of the pairing it names, a charge given without chosen, or a
    signer whose account is not a string is declined no-payable-option with x402/input-malformed before any fetch or
    signer call; a ceilings value not of the profile's rule 8 form for the pairing paid is declined so before the
    signer is called. A url that is not an https URL is declined link-not-https with x402/link-not-https for an
    absolute URL of another scheme and x402/legal-context-malformed for any other value, before any fetch.

    The bound on the exchange is one attempt, and ends nothing: the agreement payment, kept as moved, may settle yet.
    Ask again without approved, at any time and as often as needed, with no clock of the caller's own: while the
    agreement URL answers the unpaid request 202, an agreement payment for this ATR settling, the call declines
    agreement-pending and signs nothing, and once it answers 200 it returns the receipt. A call with approved signs and
    sends a new agreement payment, so it is never made again for the same agreement."""
    return await exchange(
        atr_bytes,
        url,
        signer,
        fetch,
        agreement_pairings=agreement_pairings,
        approved=approved,
        inputs=inputs,
        ceilings=ceilings,
        signal=signal,
        ns=None,
        chosen=chosen,
        charge=charge,
    )


def _charged_through(charge: Binding, chosen: Chosen | None) -> bool:
    """Whether charge is the binding chosen was chosen through: chosen is a Chosen, and charge the binding of the
    pairing it names, one the gate has a buyer piece for."""
    return isinstance(chosen, Chosen) and _gate._piece(charge) is not None and charge.id == chosen.pairing


async def exchange(
    atr_bytes: bytes,
    url: str,
    signer: Signer,
    fetch: httpx.AsyncClient,
    *,
    agreement_pairings: Sequence[Binding],
    approved: AgreementPayment | None,
    inputs: Inputs | None,
    signal: asyncio.Event | None,
    ns: str | None,
    ceilings: Ceilings | None = None,
    approval: Approval | None = None,
    chosen: Chosen | None = None,
    charge: Binding | None = None,
) -> ToApprove | AgreementChallenges | Agreed | Declined:
    """agree, where ns is the namespace of the pairing whose offer named the URL, x402 when none did: a refused URL
    declines link-not-https, its detail the protocol package's code in that namespace, link-not-https for an absolute
    URL of another scheme and legal-context-malformed for any other value. The agreement payment is held to its summary
    and its own pairing's ceiling before it is signed, ceilings raising it: approval's, transact's, which also asks its
    approver, as the act agreement; else ceilings, agree's, with no approver. An option is paid with the first of
    agreement_pairings, in the order given, whose read accepts the challenge holding only that option. With chosen, the
    charge the agreement is for as confirm chose it, and charge, the binding it was chosen through, only an agreement
    option that pairing's agreementOn admits is paid (_admitting)."""
    if not is_https_link(url):
        fault = "link-not-https" if is_other_scheme_link(url) else "legal-context-malformed"
        return Declined("link-not-https", f"{ns if ns is not None else 'x402'}/{fault}")
    if (
        not is_agreement_pairings(agreement_pairings)
        or (approved is not None and not _is_agreement_payment(approved))
        or (inputs is not None and not isinstance(inputs, Mapping))
        or not is_ceilings(ceilings)
        or (signal is not None and not isinstance(signal, asyncio.Event))
        or not isinstance(_gate._account(signer), str)
        or (chosen is None) != (charge is None)
        or (charge is not None and not _charged_through(charge, chosen))
    ):
        return Declined("no-payable-option", f"{ns if ns is not None else 'x402'}/input-malformed")
    given: Inputs = inputs if inputs is not None else {}
    admits = _any if chosen is None or charge is None else _admitting(charge, chosen)
    if _is_ended(signal):
        return _ended()
    h = hash_of(atr_bytes)
    if approved is None:
        return await _offer(agreement_pairings, atr_bytes, h, url, signer, fetch, given, signal, admits)
    if approved.url != url:
        return _failed("The approved agreement payment names another agreement URL.")

    found = _paying(agreement_pairings, approved.required, h, _gate._account(signer), given, approved.option, admits)
    if isinstance(found, Declined):
        return found
    selected, (request_s, exchange_s) = found
    held = Approval(approver=None, ceilings=ceilings, inputs=given) if approval is None else replace(approval, inputs=given)
    paid = await _gate.pay(selected.binding, selected.chosen, signer, atr_bytes, held)
    if isinstance(paid, Declined):
        return paid
    if paid is None:
        return Declined("offer-unreadable", "The agreement payment gave nothing to sign.")
    if _is_ended(signal):
        return _ended()
    payment = _to_base64(paid.signed)
    if payment is None:
        return Declined("signed-not-bound", "The agreement payment is not plain JSON.")
    moved = Moved(paid.signed, atr_bytes, h)
    pending = Declined("agreement-pending", "The agreement payment was sent and is not yet recorded.", moved)
    stopped = Declined(
        "agreement-pending", "The caller's signal ended the exchange after the agreement payment was sent.", moved
    )

    end = _clock() + exchange_s
    while True:
        remaining = end - _clock()
        if remaining <= 0:
            return pending
        answer = await _until(signal, _get(fetch, url, payment, min(request_s, remaining)))
        if isinstance(answer, _Ended) or _is_ended(signal):
            return stopped
        if isinstance(answer, Declined):
            return replace(answer, moved=moved)
        wait = float(RETRY_DEFAULT_S)
        if isinstance(answer, _Answer) and not _server_error(answer.status):
            if answer.status == 200:
                receipt = _receipt(answer.body, h)
                return replace(receipt, moved=moved) if isinstance(receipt, Declined) else receipt
            if answer.status != 202:
                return _failed(f"The agreement URL answered status {answer.status} to the payment.", moved)
            wait = float(_retry_seconds(answer.retry_after))
        slept = await _until(signal, _sleep(max(0.0, min(wait, end - _clock()))))
        if isinstance(slept, _Ended) or _is_ended(signal):
            return stopped


def _mpp_only(fields: tuple[str, ...], atr_bytes: bytes, h: AtrHash) -> AgreementChallenges | Declined:
    """The agreement resource's MPP agreement challenges, where its 402 carries no PAYMENT-REQUIRED: its WWW-Authenticate
    field values read by parse_challenges, the protocol package's parseChallenges, and the Payment challenges its MPP
    read finds placed for one H, in the seller's order, returned for the caller's own MPP client to pay; terms builds no
    MPP credential, so it signs none of them. Values parse_challenges refuses, or challenges read refuses, are
    offer-unreadable with that code; challenges placed for another H are hash-mismatch; values with no Payment
    challenge are read as a 402 with no payment request."""
    parsed = parse_challenges(list(fields))
    if isinstance(parsed, Refusal):
        return Declined("offer-unreadable", parsed.code)
    if not parsed:
        return _failed("The agreement URL answered 402 without a readable PAYMENT-REQUIRED.")
    read = mpp_read(parsed)
    if isinstance(read, Refusal):
        return Declined("offer-unreadable", read.code)
    if not hash_equals(read.h, h):
        return Declined("hash-mismatch", "The agreement challenge advertises another ATR hash.")
    challenges = read.offer.get("challenges") if isinstance(read.offer, Mapping) else None
    return AgreementChallenges(tuple(challenges if isinstance(challenges, list) else []), atr_bytes, h)


async def _offer(
    pairings: Sequence[Binding],
    atr_bytes: bytes,
    h: AtrHash,
    url: str,
    signer: Signer,
    fetch: httpx.AsyncClient,
    inputs: Inputs,
    signal: asyncio.Event | None,
    admits: _Admits = _any,
) -> ToApprove | AgreementChallenges | Agreed | Declined:
    """The unpaid request: the agreement payment to approve; the receipt the agreement URL answered it with,
    unpaid=True, no agreement payment having been made or read; or a decline. The option is paid with pairings, the
    caller's agreement pairings."""
    unpaid = await _until(signal, _get(fetch, url, None, UNPAID_DEADLINE_S))
    if isinstance(unpaid, _Ended) or _is_ended(signal):
        return _ended()
    if isinstance(unpaid, Declined):
        return unpaid
    if isinstance(unpaid, _Unanswered):
        return _failed("The agreement URL could not be reached.")
    # A 200 to the unpaid request is the agreement URL's statement alone: no agreement payment was made or read.
    if unpaid.status == 200:
        return _receipt(unpaid.body, h, unpaid=True)
    if unpaid.status == 202:
        return Declined("agreement-pending", "An agreement payment for this ATR is already settling.")
    if unpaid.status != 402:
        return _failed(f"The agreement URL answered status {unpaid.status}.")
    if unpaid.payment_required is None and unpaid.www_authenticate:
        return _mpp_only(unpaid.www_authenticate, atr_bytes, h)

    required = None if unpaid.payment_required is None else _from_base64_json(unpaid.payment_required)
    if not isinstance(required, Mapping):
        return _failed("The agreement URL answered 402 without a readable PAYMENT-REQUIRED.")
    found = _paying(pairings, required, h, _gate._account(signer), inputs, None, admits)
    if isinstance(found, Declined):
        return found
    selected, _limits = found
    approve = AgreementPayment(url=url, option=selected.option, required=dict(required))
    return ToApprove(approve=approve, atr_bytes=atr_bytes, h=h)
