"""The agreement step's rows BA1-BA7 against the gate, read from the same buyer vectors as the TypeScript gate, except
the bounds of the agreement exchange: each paid request is bounded by min(maxTimeoutSeconds, 120) + 60 + 10 seconds,
the whole exchange by the agreement option's maxTimeoutSeconds + 180 seconds, a timeout or a 202 is pending and the same payment is sent again after retry-after,
and the end of the bound is agreement-pending with the signed agreement payment kept as moved."""

import asyncio
import base64
import dataclasses
import json
import re
from collections.abc import Awaitable
from dataclasses import dataclass, field
from typing import Any, TypeVar

import httpx
import pytest

import integraledger_terms as terms
from integraledger_terms._core import agreement_value
from integraledger_terms import X402_EXACT_EIP155_EIP3009 as BINDING
from support import confirm, transact
from integraledger_terms import (
    AgreementChallenges,
    Advertised,
    Agreed,
    AgreementPayment,
    AgreementReceipt,
    Checked,
    Confirmed,
    X402_EXACT_EIP155_ERC7710,
    Declined,
    Finished,
    Json,
    Moved,
    Refusal,
    ToApprove,
    ToReturn,
    Transacted,
    _agreement,
    _gate,
    agree,
    check,
)
from integraledger_terms.bindings._codec import canonical_or_none

from support import AGREEMENT_PAIRINGS, RESOURCE_REQUEST, A, ACCOUNT, BUYER, D, HASH_A, LINK_A, NOW, CountingSigner, approve_all, Link, StubBinding, digest, load, migrating, recover, row, sign_typed

AG: dict[str, Any] = BUYER["fixed"]["agreement"]
URL: str = AG["url"]
# The exchange bounds for the agreement option, whose maxTimeoutSeconds is 60: 130 s per paid request, 240 s in all.
PAID_REQUEST_S = min(AG["option"]["maxTimeoutSeconds"], 120) + 60 + 10
EXCHANGE_S = AG["option"]["maxTimeoutSeconds"] + 180
B6_SIGNATURE: str = row("B6")["expect"]["signature"]

T = TypeVar("T")


@dataclass
class Clock:
    now: float = 1000.0


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Freezes the gate's clock at NOW, and gives the agreement step a clock that its waits advance."""
    fake = Clock()

    async def sleep(seconds: float) -> None:
        fake.now += seconds

    monkeypatch.setattr(_gate, "_now", lambda: NOW)
    monkeypatch.setattr(_agreement, "_clock", lambda: fake.now)
    monkeypatch.setattr(_agreement, "_sleep", sleep)
    return fake


@dataclass
class RecordingSigner:
    """A signer over the published Anvil key, through eth-account, that records each request."""

    account: str = ACCOUNT
    requests: list[Json] = field(default_factory=list)

    async def sign(self, request: Json) -> str:
        self.requests.append(request)
        return sign_typed(request["typedData"])


def b64(value: object) -> str:
    return base64.b64encode(json.dumps(value).encode("utf-8")).decode("ascii")


@dataclass
class Seller:
    """Serves A at the ATR link and plays a script at the agreement URL, recording each request."""

    script: list[dict[str, Any]]
    requests: list[httpx.Request] = field(default_factory=list)
    step: int = 0

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if str(request.url) == LINK_A:
            return httpx.Response(200, content=A)
        s = self.script[min(self.step, len(self.script) - 1)]
        if not s.get("repeats"):
            self.step += 1
        headers = {}
        if "paymentRequired" in s:
            headers["payment-required"] = b64(AG[s["paymentRequired"]])
        if "retryAfter" in s:
            headers["retry-after"] = s["retryAfter"]
        content = json.dumps(AG[s["body"]]).encode("utf-8") if "body" in s else s.get("raw", "").encode("utf-8")
        return httpx.Response(s["status"], headers=headers, content=content)

    def link(self) -> Link:
        return Link(self.handle)

    def agreement_requests(self) -> list[httpx.Request]:
        return [r for r in self.requests if str(r.url) != LINK_A]

    def paid(self) -> list[str]:
        return [r.headers["payment-signature"] for r in self.agreement_requests() if "payment-signature" in r.headers]


def with_agreement(url: str) -> StubBinding:
    real = BINDING.read(D)
    assert isinstance(real, Advertised)
    return StubBinding(inner=BINDING, coverage="none", read_answer=dataclasses.replace(real, agreement=url))


def run(link: Link, go: Any) -> Any:
    async def main() -> Any:
        async with link.client() as client:
            return await go(client)

    return asyncio.run(main())


async def approve_and_agree(signer: Any, client: httpx.AsyncClient, **options: Any) -> ToApprove | AgreementChallenges | Agreed | Declined:
    """agree in its two calls: the agreement payment to approve, then that payment, approved unchanged."""
    first = await agree(A, URL, signer, client, agreement_pairings=AGREEMENT_PAIRINGS, **options)
    if not isinstance(first, ToApprove):
        return first
    return await agree(A, URL, signer, client, agreement_pairings=AGREEMENT_PAIRINGS, approved=first.approve, **options)


async def approve_and_transact(
    doc: Any, binding: Any, signer: Any, client: httpx.AsyncClient, **options: Any
) -> Transacted | ToApprove | AgreementChallenges | ToReturn | Declined:
    """transact in its two calls: the agreement payment to approve, then the call with that payment approved
    unchanged."""
    first = await transact(doc, binding, signer, client, **options)
    if not isinstance(first, ToApprove):
        return first
    return await transact(doc, binding, signer, client, approved=first.approve, **options)


def declined(result: object, code: str) -> bool:
    return isinstance(result, Declined) and result.code == code


def test_the_agreement_challenges_read_as_the_agreement_option_for_each_hash() -> None:
    read = BINDING.read(AG["required"])
    assert isinstance(read, Advertised)
    assert read.h == HASH_A and read.link == LINK_A and read.offer["options"] == [AG["option"]]
    other = BINDING.read(AG["requiredOtherHash"])
    assert isinstance(other, Advertised)
    assert other.h == BUYER["fixed"]["hashC"]


def test_confirm_carries_the_agreement_url_the_binding_read_in_chosen() -> None:
    seller = Seller([])
    with_url = run(seller.link(), lambda c: confirm(D, with_agreement(URL), ACCOUNT, c))
    assert isinstance(with_url, Confirmed) and with_url.chosen.agreement == URL
    without = run(seller.link(), lambda c: confirm(D, BINDING, ACCOUNT, c))
    assert isinstance(without, Confirmed) and without.chosen.agreement is None


def test_ba1_the_agreement_is_signed_and_paid_first_then_the_full_payment_once(clock: Clock) -> None:
    r = row("BA1")
    seller = Seller(r["input"]["agreement"])
    signer = RecordingSigner()
    start = clock.now
    out = run(seller.link(), lambda c: approve_and_transact(D, with_agreement(URL), signer, c))
    assert isinstance(out, Transacted)
    assert clock.now - start == int(r["input"]["agreement"][1]["retryAfter"])

    assert len(signer.requests) == r["expect"]["signCalls"]
    agreement, payment = signer.requests
    # BA1's agreement message carries the agreement's own value for H as its nonce (x402-exact-eip155-eip3009.json AG),
    # never the payment's nonce H.
    m = r["expect"]["agreementMessage"]
    assert agreement["typedData"]["message"] == {
        "from": m["from"],
        "to": m["to"],
        "value": int(m["value"]),
        "validAfter": int(m["validAfter"]),
        "validBefore": int(m["validBefore"]),
        "nonce": m["nonce"],
    }
    assert payment["typedData"]["message"]["nonce"] == HASH_A
    assert payment["typedData"]["message"]["value"] == int(D["accepts"][0]["amount"])

    paid = seller.paid()
    assert len(paid) == r["expect"]["paidRequests"]
    assert len(set(paid)) == 1
    sent = json.loads(base64.b64decode(paid[0]))
    assert sent["payload"]["authorization"]["nonce"] == agreement_value(HASH_A)
    assert sent["payload"]["authorization"]["value"] == m["value"]
    assert sent["accepted"] == AG["option"]
    assert recover(agreement["typedData"], sent["payload"]["signature"]) == m["from"]
    # Held later, the agreement payment as sent is confirmed against A given the act agreement: its nonce is the
    # agreement's own value for H, from which the pairing's bound reads H when given that act and H.
    assert check(A, sent, BINDING, act="agreement") == Checked(h=HASH_A)

    assert out.signed is not None and out.signed["payload"]["signature"] == B6_SIGNATURE
    assert out.h == HASH_A and out.atr_bytes == A
    assert [str(q.url) for q in seller.requests] == [LINK_A, URL, LINK_A, URL, URL]
    assert "payment-signature" not in seller.agreement_requests()[0].headers


def test_ba1_agree_returns_the_receipt_and_an_agreement_signer_signs_the_agreement() -> None:
    r = row("BA1")
    receipt = AG[r["expect"]["receipt"]]
    out = run(Seller(r["input"]["agreement"]).link(), lambda c: approve_and_agree(RecordingSigner(), c))
    assert out == Agreed(
        AgreementReceipt(
            atr_hash=receipt["atrHash"],
            agreed=True,
            network=receipt["network"],
            transaction=receipt["transaction"],
        )
    )

    signer = RecordingSigner()
    agreement_signer = RecordingSigner()
    whole = run(
        Seller(r["input"]["agreement"]).link(),
        lambda c: approve_and_transact(D, with_agreement(URL), signer, c, agreement_signer=agreement_signer),
    )
    assert isinstance(whole, Transacted)
    assert [q["typedData"]["message"]["value"] for q in agreement_signer.requests] == [1]
    assert [q["typedData"]["message"]["value"] for q in signer.requests] == [10000]


def test_ba2_the_plant_an_agreement_challenge_for_another_hash_is_never_signed() -> None:
    r = row("BA2")
    assert r["plant"] is True
    seller = Seller(r["input"]["agreement"])
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: approve_and_transact(D, with_agreement(URL), signer, c))
    assert declined(out, r["expect"]["decline"])
    assert len(signer.requests) == r["expect"]["signCalls"]
    assert len(seller.paid()) == r["expect"]["paidRequests"]

    direct = RecordingSigner()
    assert declined(
        run(Seller(r["input"]["agreement"]).link(), lambda c: approve_and_agree(direct, c)), r["expect"]["decline"]
    )
    assert len(direct.requests) == r["expect"]["signCalls"]


def test_ba3_a_202_that_never_becomes_200_is_pending_at_the_exchange_bound_with_the_agreement_payment_kept(
    clock: Clock,
) -> None:
    r = row("BA3")
    seller = Seller(r["input"]["agreement"])
    signer = RecordingSigner()
    start = clock.now
    out = run(seller.link(), lambda c: approve_and_transact(D, with_agreement(URL), signer, c))
    assert declined(out, "agreement-pending")
    assert clock.now - start == EXCHANGE_S
    assert len(signer.requests) == r["expect"]["signCalls"]
    assert signer.requests[0]["typedData"]["message"]["value"] == 1
    retry = int(r["input"]["agreement"][1]["retryAfter"])
    assert len(seller.paid()) == EXCHANGE_S // retry
    assert len(set(seller.paid())) == 1
    assert isinstance(out, Declined) and out.moved is not None
    assert out.moved.h == HASH_A and out.moved.atr_bytes == A
    assert json.loads(base64.b64decode(seller.paid()[0])) == out.moved.signed


@pytest.mark.parametrize(
    ("retry_after", "paid"),
    [(None, 120), ("0", 240), ("Wed, 21 Oct 2026 07:28:00 GMT", 120)],
    ids=["absent", "0", "an HTTP-date"],
)
def test_a_202_whose_retry_after_is_in_another_form_is_pending_at_the_exchange_bound(
    retry_after: str | None, paid: int, clock: Clock
) -> None:
    # The 202's retry-after in its other forms, as buyer.json's BA15 writes them: the gate waits
    # retry-after's delay-seconds (RFC 9110 section 10.2.3), at least 1 s, and 2 s when it is absent or in any other
    # form, an HTTP-date included, so within the 240 s exchange the payment goes 120 times, or 240 times after "0".
    pending: dict[str, Any] = {"status": 202, "repeats": True}
    if retry_after is not None:
        pending["retryAfter"] = retry_after
    seller = Seller([{"status": 402, "paymentRequired": "required"}, pending])
    signer = RecordingSigner()
    start = clock.now
    out = run(seller.link(), lambda c: approve_and_agree(signer, c))
    assert declined(out, "agreement-pending")
    assert clock.now - start == EXCHANGE_S
    assert len(signer.requests) == 1
    assert len(seller.paid()) == paid
    assert len(set(seller.paid())) == 1
    assert isinstance(out, Declined) and isinstance(out.moved, Moved)


def test_ba3_the_exchange_bound_runs_from_the_payments_first_sending_not_from_the_signers_call(clock: Clock) -> None:
    r = row("BA3")
    seller = Seller(r["input"]["agreement"])

    @dataclass
    class SlowSigner(RecordingSigner):
        async def sign(self, request: Json) -> str:
            clock.now += 30
            return await RecordingSigner.sign(self, request)

    start = clock.now
    out = run(seller.link(), lambda c: approve_and_agree(SlowSigner(), c))
    assert declined(out, "agreement-pending")
    assert clock.now - start == 30 + EXCHANGE_S


def test_a_paid_request_that_never_answers_is_bounded_and_sent_again_until_the_exchange_bound(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    seconds: list[float] = []
    real_get = _agreement._get

    async def unanswered(fetch: httpx.AsyncClient, url: str, signature: str | None, s: float) -> Any:
        if signature is None:
            return await real_get(fetch, url, signature, s)
        seconds.append(s)
        clock.now += s
        return _agreement._Unanswered()

    monkeypatch.setattr(_agreement, "_get", unanswered)
    signer = RecordingSigner()
    start = clock.now
    out = run(Seller([{"status": 402, "paymentRequired": "required"}]).link(), lambda c: approve_and_transact(D, with_agreement(URL), signer, c))
    assert declined(out, "agreement-pending")
    assert clock.now - start == EXCHANGE_S
    assert seconds == [PAID_REQUEST_S, EXCHANGE_S - PAID_REQUEST_S - 2]
    assert len(signer.requests) == 1


def test_a_paid_request_answered_200_after_15_s_is_waited_for(clock: Clock, monkeypatch: pytest.MonkeyPatch) -> None:
    """The seller bounds its paid request by min(maxTimeoutSeconds, 120) s for the exchange, 10 s for /verify and
    60 s for /settle; an answer at 15 s is inside them."""
    seller = Seller([{"status": 402, "paymentRequired": "required"}, {"status": 200, "body": "receipt"}])
    handle = seller.handle

    def slow(request: httpx.Request) -> httpx.Response:
        if "payment-signature" in request.headers:
            clock.now += 15
        return handle(request)

    signer = RecordingSigner()
    out = run(Link(slow), lambda c: approve_and_transact(D, with_agreement(URL), signer, c))
    assert isinstance(out, Transacted) and out.agreement is not None
    assert len(seller.paid()) == 1 and len(signer.requests) == 2


def test_an_answer_that_does_not_complete_the_agreement_payment_sends_nothing() -> None:
    seller = Seller([{"status": 402, "paymentRequired": "required"}])

    @dataclass
    class Wrong(RecordingSigner):
        async def sign(self, request: Json) -> str:
            return "0x00"

    out = run(seller.link(), lambda c: approve_and_agree(Wrong(), c))
    assert declined(out, "signed-not-bound")
    assert seller.paid() == []


def test_an_agreement_placed_by_another_public_proof_pairing_is_paid_by_that_pairing() -> None:
    """The agreement pairing is any pairing whose registry data holds an agreement, and the build is that pairing's.
    The option is the permit2 vector file's; the rest is buyer.json's."""
    option = load("x402-exact-eip155-permit2.json")["fixed"]["option"]
    required = {**AG["required"], "accepts": [option]}
    seller = Seller([{"status": 402, "paymentRequired": "required"}, {"status": 200, "body": "receipt"}])
    AGP = {**AG, "required": required}
    handle = seller.handle

    def permit2(request: httpx.Request) -> httpx.Response:
        response = handle(request)
        if response.status_code == 402:
            return httpx.Response(402, headers={"payment-required": b64(AGP["required"])})
        return response

    signer = RecordingSigner()
    out = run(Link(permit2), lambda c: approve_and_transact(D, with_agreement(URL), signer, c))
    assert isinstance(out, Transacted), out
    assert out.agreement is not None
    assert [q["typedData"]["primaryType"] for q in signer.requests][1] == "TransferWithAuthorization"
    assert len(signer.requests) == 2


def test_an_unpaid_202_is_agreement_pending_and_nothing_is_signed() -> None:
    """Another sending of the agreement is still settling: the gate never pays a second agreement."""
    signer = RecordingSigner()
    out = run(Seller([{"status": 202, "retryAfter": "2"}]).link(), lambda c: approve_and_agree(signer, c))
    assert declined(out, "agreement-pending")
    assert isinstance(out, Declined) and out.moved is None
    assert signer.requests == []


def test_ba4_a_receipt_naming_another_hash_fails_and_the_payment_is_never_signed() -> None:
    r = row("BA4")
    signer = RecordingSigner()
    out = run(Seller(r["input"]["agreement"]).link(), lambda c: approve_and_transact(D, with_agreement(URL), signer, c))
    assert declined(out, r["expect"]["decline"])
    assert len(signer.requests) == r["expect"]["signCalls"]
    assert signer.requests[0]["typedData"]["message"]["value"] == 1


def test_ba5_an_http_agreement_url_is_declined_before_any_fetch_of_it() -> None:
    r = row("BA5")
    seller = Seller([])
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: agree(A, r["input"]["agreementUrl"], signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert declined(out, r["expect"]["decline"])
    assert len(seller.requests) == r["expect"]["agreementFetches"]
    assert len(signer.requests) == r["expect"]["signCalls"]

    through = Seller([])
    again = RecordingSigner()
    out = run(through.link(), lambda c: approve_and_transact(D, with_agreement(r["input"]["agreementUrl"]), again, c))
    assert declined(out, r["expect"]["decline"])
    assert len(through.agreement_requests()) == r["expect"]["agreementFetches"]
    assert len(again.requests) == r["expect"]["signCalls"]


@pytest.mark.parametrize(
    ("url", "detail"),
    [
        ("http://pay.seller.example/agreement", "x402/link-not-https"),
        ("not a url", "x402/legal-context-malformed"),
        ("https://u@pay.seller.example/agreement", "x402/legal-context-malformed"),
    ],
)
def test_an_agreement_url_the_gate_refuses_carries_the_protocol_packages_code(url: str, detail: str) -> None:
    seller = Seller([])
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: approve_and_transact(D, with_agreement(url), signer, c))
    assert out == Declined("link-not-https", detail)
    assert len(seller.agreement_requests()) == 0
    assert len(signer.requests) == 0


@pytest.mark.parametrize(
    ("url", "detail"),
    [
        ("http://api.seller.example/agreement/b9d3d4b7-2c99-4d5f-9178-837645f75273", "x402/link-not-https"),
        ("api.seller.example/agreement/b9d3d4b7-2c99-4d5f-9178-837645f75273", "x402/legal-context-malformed"),
        ("not a url", "x402/legal-context-malformed"),
        ("https://u@pay.seller.example/agreement", "x402/legal-context-malformed"),
    ],
)
def test_agree_called_with_an_agreement_url_it_refuses_carries_x402s_code(url: str, detail: str) -> None:
    # buyer.json's BA5, with its detail and its agree entry: agree, called with the agreement URL alone, declines a URL
    # it refuses link-not-https with the protocol package's code in x402's namespace, before any fetch or signer call.
    seller = Seller([])
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: agree(A, url, signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == Declined("link-not-https", detail)
    assert (len(seller.requests), len(signer.requests)) == (0, 0)


@pytest.mark.parametrize("binding", [BINDING, X402_EXACT_EIP155_ERC7710], ids=lambda b: str(b.id))
def test_ba5_read_refuses_an_http_agreement_url_as_link_not_https(binding: Any) -> None:
    # BA5 declines an http agreement URL link-not-https; read refuses a well-formed legal context carrying one.
    r = row("BA5")
    doc = json.loads(json.dumps(D))
    doc["extensions"]["legalContext"]["info"]["legalContextAgreementUrl"] = r["input"]["agreementUrl"]
    assert binding.read(doc) == Refusal(f"x402/{r['expect']['decline']}")


def test_ba6_a_pairing_whose_payment_is_a_public_proof_does_not_pay_the_agreement_url() -> None:
    r = row("BA6")
    legal_context = D["extensions"]["legalContext"]
    info = {**legal_context["info"], "legalContextAgreementUrl": URL}
    doc = {**D, "extensions": {**D["extensions"], "legalContext": {**legal_context, "info": info}}}
    seller = Seller([{"status": 402, "paymentRequired": "required"}])
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: transact(doc, BINDING, signer, c))
    assert isinstance(out, Transacted)
    assert len(seller.agreement_requests()) == r["expect"]["agreementFetches"]
    assert len(signer.requests) == r["expect"]["signCalls"]
    assert out.signed is not None and out.signed["payload"]["signature"] == row(r["expect"]["paymentSignature"])["expect"]["signature"]
    assert out.agreement is None


def test_ba7_transact_returns_the_agreements_receipt_beside_the_payment() -> None:
    r = row("BA7")
    out = run(Seller(r["input"]["agreement"]).link(), lambda c: approve_and_transact(D, with_agreement(URL), RecordingSigner(), c))
    assert isinstance(out, Transacted)
    receipt = AG[r["expect"]["agreement"]]
    assert out.agreement == AgreementReceipt(
        atr_hash=receipt["atrHash"], agreed=True, network=receipt["network"], transaction=receipt["transaction"]
    )
    assert out.signed is not None and out.signed["payload"]["signature"] == row(r["expect"]["signed"])["expect"]["signature"]
    plain = run(Seller([]).link(), lambda c: transact(D, BINDING, RecordingSigner(), c))
    assert isinstance(plain, Transacted) and plain.agreement is None


# Profile rule 18: a 200 to the unpaid request is the agreement URL's statement alone, and the gate says so.
def test_a_200_to_the_unpaid_request_its_receipt_marked_unpaid_no_agreement_payment_made_or_read_nothing_signed() -> None:
    signer = RecordingSigner()
    seller = Seller([{"status": 200, "body": "receipt"}])
    out = run(seller.link(), lambda c: approve_and_agree(signer, c))
    assert isinstance(out, Agreed), out
    r = AG["receipt"]
    fields = {"atr_hash": r["atrHash"], "agreed": True, "network": r["network"], "transaction": r["transaction"]}
    assert dataclasses.asdict(out.receipt) == {**fields, "unpaid": True}
    assert [len(signer.requests), len(seller.paid())] == [0, 0]


@pytest.mark.parametrize(
    "script",
    [[{"status": 404}], [{"status": 402}]],
    ids=["an unpaid 404", "a 402 with no PAYMENT-REQUIRED"],
)
def test_other_unpaid_answers_fail_and_nothing_is_signed(script: list[dict[str, Any]]) -> None:
    signer = RecordingSigner()
    assert declined(run(Seller(script).link(), lambda c: approve_and_agree(signer, c)), "agreement-failed")
    assert signer.requests == []


def test_a_paid_402_rechallenge_fails_after_one_signature() -> None:
    signer = RecordingSigner()
    script = [{"status": 402, "paymentRequired": "required"}, {"status": 402, "paymentRequired": "required"}]
    assert declined(run(Seller(script).link(), lambda c: approve_and_agree(signer, c)), "agreement-failed")
    assert len(signer.requests) == 1


def test_a_signer_on_no_offered_chain_has_no_payable_option() -> None:
    signer = RecordingSigner(account="eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
    script = [{"status": 402, "paymentRequired": "required"}]
    assert declined(run(Seller(script).link(), lambda c: approve_and_agree(signer, c)), "no-payable-option")
    assert signer.requests == []


def test_an_agreement_url_that_never_answers_fails_at_the_request_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_agreement, "UNPAID_DEADLINE_S", 0.05)

    async def never(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(3600)
        raise AssertionError("unreachable")

    def handler(request: httpx.Request) -> Awaitable[httpx.Response]:
        return never(request)

    out = run(Link(handler), lambda c: approve_and_agree(RecordingSigner(), c))
    assert declined(out, "agreement-failed")


# Once the agreement payment is sent, no decline is bare: a 5xx to the paid request is read as a
# timeout, so the same payment is sent again until the exchange bound, which ends agreement-pending with the payment
# kept as moved; any other answer that is not a receipt naming H is agreement-failed with the payment kept as moved.
def _kept_as_moved(out: object, seller: Seller) -> None:
    assert isinstance(out, Declined) and out.moved is not None
    assert json.loads(base64.b64decode(seller.paid()[0])) == out.moved.signed
    assert out.moved.atr_bytes == A
    assert out.moved.h == HASH_A


@pytest.mark.parametrize("status", [504, 500])
def test_a_5xx_to_the_paid_request_is_sent_again_then_agreement_pending_with_moved(status: int, clock: Clock) -> None:
    seller = Seller([{"status": 402, "paymentRequired": "required"}, {"status": status, "repeats": True}])
    signer = RecordingSigner()
    start = clock.now
    out = run(seller.link(), lambda c: approve_and_agree(signer, c))
    assert declined(out, "agreement-pending")
    assert clock.now - start == EXCHANGE_S
    assert len(signer.requests) == 1
    assert len(seller.paid()) > 1 and len(set(seller.paid())) == 1
    _kept_as_moved(out, seller)


@pytest.mark.parametrize(
    "answer",
    [
        {"status": 402, "paymentRequired": "required"},
        {"status": 404},
        {"status": 200, "raw": "not json"},
        {"status": 200, "raw": json.dumps({**AG["receipt"], "atrHash": "0x" + "11" * 32})},
        {"status": 200, "raw": "x" * 65_537},
    ],
    ids=["a paid 402", "a paid 404", "a 200 not JSON", "a 200 naming another hash", "a 200 over 64 KiB"],
)
def test_any_other_answer_to_the_paid_request_is_agreement_failed_with_moved(answer: dict[str, Any]) -> None:
    seller = Seller([{"status": 402, "paymentRequired": "required"}, answer])
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: approve_and_agree(signer, c))
    assert declined(out, "agreement-failed")
    assert len(signer.requests) == 1
    assert len(seller.paid()) == 1
    _kept_as_moved(out, seller)


# The one JSON nesting cap for binding reads, 64 levels of arrays and objects (core-vectors.json jsonDepth.max): a
# PAYMENT-REQUIRED or a receipt nested deeper is not read.
def test_the_agreement_reads_its_json_within_the_nesting_cap() -> None:
    cap = load("core-vectors.json")["jsonDepth"]["max"]

    def nested(depth: int) -> str:
        inner = depth - 1
        return "[" * inner + "{}" + "]" * inner

    from integraledger_terms._agreement import _from_base64_json

    within = base64.b64encode(nested(cap).encode()).decode()
    past = base64.b64encode(nested(cap + 1).encode()).decode()
    assert _from_base64_json(within) is not None
    assert _from_base64_json(past) is None


# A facilitator's settle failure after the agreement payment is sent, as the agreement URL relays it (x402 §9's
# unexpected_settle_error; SettleResponse {success, errorReason, payer, transaction, network}; a failed settle is
# answered 402 with PAYMENT-REQUIRED carrying error). After the payment is sent, a 5xx is read as a timeout and ends agreement-pending with
# moved; a 402, or a 200 whose body is not a receipt naming H, is agreement-failed with moved.
_SETTLE_ERROR = {
    "success": False,
    "errorReason": "unexpected_settle_error",
    "payer": ACCOUNT,
    "transaction": "",
    "network": AG["option"]["network"],
}


@dataclass
class Relaying(Seller):
    """The unpaid request answers the agreement challenge; every paid request answers `status` with the settle error."""

    status: int = 402
    rechallenge: bool = False

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if str(request.url) == LINK_A:
            return httpx.Response(200, content=A)
        if "payment-signature" not in request.headers:
            return httpx.Response(402, headers={"payment-required": b64(AG["required"])})
        headers = {"content-type": "application/json", "payment-response": b64(_SETTLE_ERROR)}
        if self.rechallenge:
            headers["payment-required"] = b64({**AG["required"], "error": "unexpected_settle_error"})
        return httpx.Response(self.status, headers=headers, content=json.dumps(_SETTLE_ERROR).encode("utf-8"))


@pytest.mark.parametrize(
    ("status", "rechallenge", "expected"),
    [(402, True, "agreement-failed"), (502, False, "agreement-pending"), (200, False, "agreement-failed")],
    ids=["a 402 re-challenge whose error is unexpected_settle_error", "a 502 whose body is the settle error", "a 200 whose body is the settle error, naming no receipt"],
)
def test_a_relayed_settle_failure_declines_with_the_sent_payment_kept_as_moved(status: int, rechallenge: bool, expected: str) -> None:
    seller = Relaying([], status=status, rechallenge=rechallenge)
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: approve_and_agree(signer, c))
    assert declined(out, expected)
    assert len(signer.requests) == 1
    assert len(set(seller.paid())) == 1
    _kept_as_moved(out, seller)


def test_through_transact_the_402_settle_failure_declines_agreement_failed_with_moved() -> None:
    seller = Relaying([], status=402, rechallenge=True)
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: approve_and_transact(D, with_agreement(URL), signer, c))
    assert declined(out, "agreement-failed")
    assert len(signer.requests) == 1
    _kept_as_moved(out, seller)


# The agreement payment is a payment the buyer's agent approves like any other. The first call fetches the agreement
# URL's challenge and returns the payment it would make, signing nothing; only a second call carrying that payment back
# signs it. The option paid is chosen with the main payment's rule: the challenge's options in document order, the first
# the signer can pay whose pairing's payment is itself a public proof. The exchange is bounded by that option's
# maxTimeoutSeconds, a JSON number with an integral value, plus 180 s. Options are the vector files': buyer.json's
# agreement option, x402-exact-solana.json's option and x402-exact-eip155-erc7710.json's option.

SOLANA_OPTION: dict[str, Any] = load("x402-exact-solana.json")["fixed"]["option"]
ERC7710_OPTION: dict[str, Any] = load("x402-exact-eip155-erc7710.json")["fixed"]["option"]
OPTION: dict[str, Any] = AG["option"]
RECORDED = [{"status": 200, "body": "receipt"}]
PENDING = [{"status": 202, "retryAfter": "2", "repeats": True}]


@dataclass
class Challenging(Seller):
    """A seller whose unpaid agreement answer is 402 with header as PAYMENT-REQUIRED, then plays the script."""

    header: str = ""

    def handle(self, request: httpx.Request) -> httpx.Response:
        if str(request.url) != LINK_A and "payment-signature" not in request.headers:
            self.requests.append(request)
            return httpx.Response(402, headers={"payment-required": self.header})
        return Seller.handle(self, request)


def with_accepts(accepts: list[Any]) -> str:
    return b64({**AG["required"], "accepts": accepts})


def written(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def test_transact_returns_the_agreement_payment_for_approval_and_signs_nothing() -> None:
    seller = Seller(row("BA1")["input"]["agreement"])
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: transact(D, with_agreement(URL), signer, c))
    assert out == ToApprove(approve=AgreementPayment(url=URL, option=OPTION, required=AG["required"]), atr_bytes=A, h=HASH_A)
    assert signer.requests == []
    assert seller.paid() == []
    assert len(seller.agreement_requests()) == 1


def test_transact_with_no_agreement_pairings_pays_no_agreement_option_and_signs_nothing() -> None:
    # A pairing paid after its agreement, with no agreement_pairings: no x402 agreement option is payable, so the
    # agreement URL's 402 is declined no-payable-option, and nothing is signed or paid.
    seller = Seller(row("BA1")["input"]["agreement"])
    signer = RecordingSigner()
    out = run(
        seller.link(),
        lambda c: terms.transact(D, with_agreement(URL), signer, c, approver=approve_all, resource_request=RESOURCE_REQUEST),
    )
    assert out == Declined("no-payable-option", "x402/no-payable-option")
    assert signer.requests == [] and seller.paid() == []
    assert len(seller.agreement_requests()) == 1


def test_agree_returns_the_agreement_payment_for_approval_and_signs_nothing() -> None:
    seller = Seller(row("BA1")["input"]["agreement"])
    signer = RecordingSigner()
    out = run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == ToApprove(approve=AgreementPayment(url=URL, option=OPTION, required=AG["required"]), atr_bytes=A, h=HASH_A)
    assert signer.requests == [] and seller.paid() == []


def test_the_approved_payment_is_signed_as_shown() -> None:
    seller = Seller(row("BA1")["input"]["agreement"])
    signer = RecordingSigner()

    async def go(c: httpx.AsyncClient) -> Any:
        first = await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS)
        assert isinstance(first, ToApprove)
        return first, await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=first.approve)

    first, out = run(seller.link(), go)
    assert isinstance(out, Agreed) and out.receipt.atr_hash == HASH_A
    assert len(signer.requests) == 1
    typed = signer.requests[0]["typedData"]
    option = first.approve.option
    assert [typed["message"]["to"], int(typed["message"]["value"]), typed["domain"]["verifyingContract"]] == [
        option["payTo"],
        int(option["amount"]),
        option["asset"],
    ]
    assert f"eip155:{typed['domain']['chainId']}" == option["network"]
    assert typed["message"]["nonce"] == agreement_value(HASH_A)
    assert json.loads(base64.b64decode(seller.paid()[0]))["accepted"] == option
    assert all("payment-signature" in q.headers for q in seller.agreement_requests()[1:])


# Profile rules 12 and 8: the agreement payment is held to its own pairing's ceiling, 600 seconds unless ceilings=
# raises it, before it is signed. agree asks no approver and holds it all the same. The option is AG's, payable for
# 3,600 seconds.
def test_agree_holds_the_approved_payment_to_its_pairings_ceiling_past_600_s_past_ceiling_unsigned_unsent_raised_paid() -> None:
    long = {**OPTION, "maxTimeoutSeconds": 3600}
    signer = RecordingSigner()
    seller = Challenging(RECORDED, header=with_accepts([long]))
    out = run(seller.link(), lambda c: approve_and_agree(signer, c))
    assert [out.code if isinstance(out, Declined) else out, len(signer.requests), len(seller.paid())] == ["past-ceiling", 0, 0]
    raised = Challenging(RECORDED, header=with_accepts([long]))
    out = run(raised.link(), lambda c: approve_and_agree(signer, c, ceilings={"x402/exact/eip155/eip3009": 3600}))
    receipt = AgreementReceipt(
        atr_hash=AG["receipt"]["atrHash"], agreed=True, network=AG["receipt"]["network"], transaction=AG["receipt"]["transaction"]
    )
    assert [out, len(signer.requests), len(raised.paid())] == [Agreed(receipt), 1, 1]


# An agreement paid by hand (profile rules 1 and 12): confirm, given the agreement URL's 402 payment request and
# act="agreement", builds the agreement payment, its message buyer.json's BA1 agreement message, its nonce the
# agreement's own value for H; finish, given BA1's agreement signature and the same act, completes it; and check
# confirms it against A as an agreement. The clock reads buyer.json's fixed.now.
def test_an_agreement_paid_by_hand_confirm_and_finish_with_act_agreement_build_and_complete_ba1s_agreement_payment() -> None:
    ba1 = row("BA1")["expect"]
    request = {"method": "GET", "target": "/" + URL.split("/", 3)[3], "body": b""}
    confirmed = run(
        Seller([]).link(), lambda c: confirm(AG["required"], BINDING, ACCOUNT, c, resource_request=request, act="agreement")
    )
    assert isinstance(confirmed, Confirmed) and confirmed.request is not None, confirmed
    message = confirmed.request["typedData"]["message"]
    assert {k: str(message[k]) for k in ba1["agreementMessage"]} == ba1["agreementMessage"]
    done = _gate.finish(A, confirmed.chosen, ba1["agreementSignature"], BINDING, act="agreement")
    assert isinstance(done, Finished), done
    assert done.signed["payload"]["authorization"]["nonce"] == ba1["agreementMessage"]["nonce"]
    assert check(A, done.signed, BINDING, act="agreement") == Checked(h=HASH_A)


def test_an_approved_payment_for_another_agreement_url_fails_with_nothing_signed_or_sent() -> None:
    seller = Seller(row("BA1")["input"]["agreement"])
    signer = RecordingSigner()
    approved = AgreementPayment(url="https://api.seller.example/agreement/other", option=OPTION, required=AG["required"])
    out = run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=approved))
    assert out == Declined("agreement-failed", "The approved agreement payment names another agreement URL.")
    assert signer.requests == [] and seller.requests == []


@pytest.mark.parametrize("levels", [64, 65, 100_000])
def test_an_agreement_payment_nested_past_64_levels_is_declined_and_not_sent(levels: int) -> None:
    # The signed payment nests `levels` levels: the payment 1, accepted 2, its extra 3, the list from 4. The protocol
    # package reads JSON nested at most 64 levels, so a deeper payment is declined after the signer's one call, unsent.
    # The approved challenge holds the approved option.
    deep: list[Any] = []
    for _ in range(levels - 4):
        deep = [deep]
    seller = Seller(row("BA1")["input"]["agreement"])
    signer = RecordingSigner()

    async def go(c: httpx.AsyncClient) -> Any:
        first = await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS)
        assert isinstance(first, ToApprove)
        option = {**first.approve.option, "extra": {**first.approve.option["extra"], "deep": deep}}
        required = {**first.approve.required, "accepts": [option]}
        return await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=dataclasses.replace(first.approve, option=option, required=required))

    out = run(seller.link(), go)
    assert len(signer.requests) == 1
    if levels <= 64:
        assert isinstance(out, Agreed)
        assert len(seller.paid()) == row("BA1")["expect"]["paidRequests"] and len(set(seller.paid())) == 1
    else:
        assert out == Declined("signed-not-bound", "The agreement payment is not plain JSON.")
        assert seller.paid() == []


@pytest.mark.parametrize("value", [{1: "a"}, {(1, 2): "a"}, b"ab", {1, 2}], ids=["int key", "tuple key", "bytes", "set"])
def test_an_agreement_payment_json_cannot_write_is_declined_and_not_sent(value: Any) -> None:
    # A dict keyed by other than strings (RFC 8259 section 4: member names are strings), bytes and a set have no JSON
    # text, so the payment carrying one is declined after the signer's one call, unsent. The approved challenge holds
    # the approved option.
    seller = Seller(row("BA1")["input"]["agreement"])
    signer = RecordingSigner()

    async def go(c: httpx.AsyncClient) -> Any:
        first = await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS)
        assert isinstance(first, ToApprove)
        option = {**first.approve.option, "extra": {**first.approve.option["extra"], "value": value}}
        required = {**first.approve.required, "accepts": [option]}
        return await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=dataclasses.replace(first.approve, option=option, required=required))

    out = run(seller.link(), go)
    assert len(signer.requests) == 1
    assert out == Declined("signed-not-bound", "The agreement payment is not plain JSON.")
    assert seller.paid() == []


def test_an_approved_value_that_is_not_an_agreement_payment_is_no_payable_option() -> None:
    seller = Seller([])
    out = run(seller.link(), lambda c: agree(A, URL, RecordingSigner(), c, agreement_pairings=AGREEMENT_PAIRINGS, approved={"url": URL}))  # type: ignore[arg-type]
    assert out == Declined("no-payable-option", "x402/input-malformed")
    assert seller.requests == []


def test_an_approved_payment_whose_challenge_advertises_another_hash_is_never_signed() -> None:
    seller = Seller([])
    signer = RecordingSigner()
    approved = AgreementPayment(url=URL, option=OPTION, required=AG["requiredOtherHash"])
    assert declined(run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=approved)), "hash-mismatch")
    assert signer.requests == [] and seller.requests == []


# A charge follows only an agreement option its pairing's agreementOn admits. The charge is D's option, on eip155:84532,
# through a stub of its pairing at coverage none stating agreementOn, as the BA rows stub the pairing; the agreement
# challenge is BA9's requiredMixed, x402-exact-solana.json's option first; the Solana agreement signer is the payer of
# that file's B2 row, with that row's inputs.
def test_a_same_network_charge_is_followed_only_by_an_agreement_option_on_its_own_network() -> None:
    solana = next(r for r in load("x402-exact-solana.json")["buyer"]["rows"] if r["name"] == "B2")["input"]

    def charge(agreement_on: str) -> StubBinding:
        return dataclasses.replace(with_agreement(URL), agreement_on=agreement_on)

    def ba9() -> Seller:
        return Seller(row("BA9")["input"]["agreement"])

    agreement_signer = CountingSigner(account=solana["account"])
    options = {"agreement_signer": agreement_signer, "inputs": solana["inputs"]}
    any_ = run(ba9().link(), lambda c: transact(D, charge("any"), RecordingSigner(), c, **options))
    assert isinstance(any_, ToApprove) and any_.approve.option["network"] == SOLANA_OPTION["network"], any_
    same = run(ba9().link(), lambda c: transact(D, charge("same-network"), RecordingSigner(), c, **options))
    assert declined(same, "no-payable-option"), same
    assert agreement_signer.requests == []
    own = run(ba9().link(), lambda c: transact(D, charge("same-network"), RecordingSigner(), c))
    assert isinstance(own, ToApprove) and own.approve.option == OPTION, own


def test_accepts_solana_then_evm_with_an_evm_signer_approves_and_pays_the_evm_option() -> None:
    seller = Challenging(RECORDED, header=with_accepts([SOLANA_OPTION, OPTION]))
    signer = RecordingSigner()

    async def go(c: httpx.AsyncClient) -> Any:
        first = await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS)
        assert isinstance(first, ToApprove) and first.approve.option == OPTION
        return await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=first.approve)

    out = run(seller.link(), go)
    assert isinstance(out, Agreed)
    assert [int(q["typedData"]["message"]["value"]) for q in signer.requests] == [1]


@pytest.mark.parametrize(
    "first_option",
    [pytest.param(ERC7710_OPTION, id="a pairing with no public proof"), pytest.param({**OPTION, "network": "eip155:1"}, id="another chain")],
)
def test_an_option_the_rule_passes_over_leaves_the_next_one_to_approve(first_option: dict[str, Any]) -> None:
    seller = Challenging(RECORDED, header=with_accepts([first_option, OPTION]))
    out = run(seller.link(), lambda c: agree(A, URL, RecordingSigner(), c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert isinstance(out, ToApprove) and out.approve.option == OPTION


def test_no_option_the_signer_can_pay_with_a_public_proof_pairing_is_no_payable_option() -> None:
    seller = Challenging(RECORDED, header=with_accepts([SOLANA_OPTION, ERC7710_OPTION]))
    signer = RecordingSigner()
    assert declined(run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS)), "no-payable-option")
    assert signer.requests == []


def test_the_exchange_is_bounded_by_the_chosen_options_max_timeout_seconds(clock: Clock) -> None:
    seller = Challenging(PENDING, header=with_accepts([{**SOLANA_OPTION, "maxTimeoutSeconds": 600}, OPTION]))
    start = clock.now
    out = run(seller.link(), lambda c: approve_and_agree(RecordingSigner(), c))
    assert declined(out, "agreement-pending")
    assert clock.now - start == EXCHANGE_S


def test_max_timeout_seconds_written_60_0_is_the_value_60(clock: Clock) -> None:
    text = json.dumps(AG["required"], separators=(",", ":")).replace('"maxTimeoutSeconds":60', '"maxTimeoutSeconds":60.0')
    assert '"maxTimeoutSeconds":60.0' in text
    seller = Challenging(PENDING, header=written(text))
    signer = RecordingSigner()
    start = clock.now
    out = run(seller.link(), lambda c: approve_and_agree(signer, c))
    assert declined(out, "agreement-pending")
    assert clock.now - start == EXCHANGE_S
    assert len(signer.requests) == 1


@pytest.mark.parametrize("value", ["60.5", "0", '"60"', "9007199254740992"])
def test_max_timeout_seconds_that_is_not_an_integral_number_of_seconds_is_an_option_the_pairing_does_not_offer(
    value: str,
) -> None:
    """The pairing's read applies the filter build applies, which takes a maxTimeoutSeconds only as an integral number
    of seconds from 1 to 2^53 - 1, so the agreement challenge offers no option it can pay: x402/no-payable-option, as
    the protocol package's read answers."""
    text = json.dumps(AG["required"], separators=(",", ":")).replace('"maxTimeoutSeconds":60', f'"maxTimeoutSeconds":{value}')
    signer = RecordingSigner()
    out = run(Challenging(RECORDED, header=written(text)).link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == Declined("no-payable-option", "x402/no-payable-option")
    assert signer.requests == []


# The gate's own rule, whichever pairing reads the option: an option whose maxTimeoutSeconds gives no deadline is passed
# over, so it is never chosen. A Sui option is the case here.
SUI: dict[str, Any] = load("x402-exact-sui.json")["fixed"]
SUI_ACCOUNT = f"{SUI['O']['network']}:{SUI['sender']}"


@pytest.mark.parametrize("value", [60.5, "60", 0, 2**53], ids=["60.5", "the string 60", "0", "2^53"])
def test_a_sui_option_whose_max_timeout_seconds_gives_no_deadline_is_no_payable_option(value: object) -> None:
    signer = RecordingSigner(account=SUI_ACCOUNT)
    seller = Challenging(RECORDED, header=with_accepts([{**SUI["O"], "maxTimeoutSeconds": value}]))
    out = run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == Declined("no-payable-option", "x402/no-payable-option")
    assert signer.requests == []


@migrating("x402/exact/sui")
def test_a_sui_option_that_gives_no_deadline_is_passed_over_for_the_next_one() -> None:
    following = {**SUI["O"], "amount": "20000"}
    seller = Challenging(RECORDED, header=with_accepts([{**SUI["O"], "maxTimeoutSeconds": 60.5}, following]))
    out = run(seller.link(), lambda c: agree(A, URL, RecordingSigner(account=SUI_ACCOUNT), c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert isinstance(out, ToApprove) and out.approve.option == following


@pytest.mark.parametrize("accepts", [None, "x", {}], ids=["absent", "a string", "an object"])
def test_accepts_that_is_not_a_list_is_refused_with_the_reads_code(accepts: object) -> None:
    """An accepts that is not a list is refused with the code the protocol package's read gives the same document."""
    required = {k: v for k, v in AG["required"].items() if k != "accepts"}
    if accepts is not None:
        required["accepts"] = accepts
    read = BINDING.read(required)
    assert isinstance(read, Refusal) and read.code == "x402/option-malformed"
    signer = RecordingSigner()
    out = run(Challenging(RECORDED, header=b64(required)).link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == Declined("offer-unreadable", "x402/option-malformed")
    assert signer.requests == []


@pytest.mark.parametrize(
    "accepts", [[], [1], [None], ["x"], [[]]], ids=["an empty list", "[1]", "[None]", "['x']", "[[]]"]
)
def test_accepts_that_holds_no_option_is_refused_offer_unreadable_with_the_reads_code(accepts: list[object]) -> None:
    """An accepts that holds no mapping serves no option: the read gives x402/no-payable-option, which buyer.json's B21
    declines offer-unreadable."""
    required = {**AG["required"], "accepts": accepts}
    read = BINDING.read(required)
    assert isinstance(read, Refusal) and read.code == "x402/no-payable-option"
    signer = RecordingSigner()
    out = run(Challenging(RECORDED, header=b64(required)).link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == Declined("offer-unreadable", "x402/no-payable-option")
    assert signer.requests == []


_LC = AG["required"]["extensions"]["legalContext"]
_HASH_0X12 = {**AG["required"]["extensions"], "legalContext": {**_LC, "info": {**_LC["info"], "value": "0x12"}}}


@pytest.mark.parametrize(
    ("patch", "code"),
    [
        ({"x402Version": 1, "accepts": []}, "x402/not-v2"),
        ({"x402Version": 1, "accepts": [1]}, "x402/not-v2"),
        ({"x402Version": 1, "accepts": "x"}, "x402/not-v2"),
        ({"extensions": _HASH_0X12, "accepts": []}, "x402/legal-context-malformed"),
        ({"extensions": _HASH_0X12, "accepts": [None]}, "x402/legal-context-malformed"),
        ({"extensions": _HASH_0X12, "accepts": "x"}, "x402/option-malformed"),
    ],
    ids=[
        "x402Version 1, accepts []",
        "x402Version 1, accepts [1]",
        "x402Version 1, accepts 'x'",
        "a malformed legal context, accepts []",
        "a malformed legal context, accepts [None]",
        "a malformed legal context, accepts 'x'",
    ],
)
def test_a_fault_of_the_whole_challenge_is_refused_with_the_reads_code_whatever_its_accepts_holds(
    patch: dict[str, Any], code: str
) -> None:
    """The read checks the version, then that accepts is a list of at most 32 entries, then the legal context, before
    it looks for an option."""
    required = {**AG["required"], **patch}
    read = BINDING.read(required)
    assert isinstance(read, Refusal) and read.code == code
    signer = RecordingSigner()
    out = run(Challenging(RECORDED, header=b64(required)).link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == Declined("offer-unreadable", code)
    assert signer.requests == []


def test_a_malformed_legal_context_beside_an_option_that_gives_no_deadline_is_refused_with_the_reads_code() -> None:
    """A fault of the whole document is the read's, whatever its options' timeouts: the read gives that code first."""
    lc = AG["required"]["extensions"]["legalContext"]
    extensions = {**AG["required"]["extensions"], "legalContext": {**lc, "info": {**lc["info"], "value": "0x12"}}}
    required = {**AG["required"], "extensions": extensions, "accepts": [{**OPTION, "maxTimeoutSeconds": 60.5}]}
    read = BINDING.read(required)
    assert isinstance(read, Refusal) and read.code == "x402/legal-context-malformed"
    signer = RecordingSigner()
    out = run(Challenging(RECORDED, header=b64(required)).link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == Declined("offer-unreadable", "x402/legal-context-malformed")
    assert signer.requests == []


def _challenge(patch: dict[str, Any], accepts: object) -> dict[str, Any]:
    """The agreement challenge with patch applied, each member patched to None removed, and accepts, absent when
    None."""
    doc = {**AG["required"], **patch, "accepts": accepts}
    return {k: v for k, v in doc.items() if v is not None}


def _info(**info: Any) -> dict[str, Any]:
    return {**AG["required"]["extensions"], "legalContext": {**_LC, "info": {**_LC["info"], **info}}}


_OPTION_33 = [OPTION] * 33


@pytest.mark.parametrize(
    ("patch", "accepts"),
    [
        pytest.param({}, _OPTION_33, id="a sound challenge, 33 options"),
        pytest.param({"x402Version": 1}, _OPTION_33, id="x402Version 1, 33 options"),
        pytest.param({"x402Version": None}, _OPTION_33, id="no x402Version, 33 options"),
        pytest.param({"x402Version": "2"}, _OPTION_33, id="x402Version '2', 33 options"),
        pytest.param({"extensions": _info(legalContextUrl="http://atr.seller.example/x")}, _OPTION_33, id="an http link, 33 options"),
        pytest.param({"extensions": _info(legalContextUrl="not a url")}, _OPTION_33, id="a link that is not a URL, 33 options"),
        pytest.param({"extensions": _info(value="0x12")}, _OPTION_33, id="a hash value of one byte, 33 options"),
        pytest.param({"extensions": {"other": 1}}, _OPTION_33, id="no legal context, 33 options"),
        pytest.param({"extensions": None}, _OPTION_33, id="no extensions, 33 options"),
        pytest.param({"extensions": "x"}, _OPTION_33, id="extensions a string, 33 options"),
        pytest.param(
            {"extensions": _info(legalContextAgreementUrl="http://agree.seller.example/x")},
            _OPTION_33,
            id="an http agreement URL, 33 options",
        ),
        pytest.param(
            {"extensions": _info(legalContextAgreementUrl="nope")}, _OPTION_33, id="an agreement URL that is not a URL, 33 options"
        ),
        pytest.param({}, None, id="no accepts"),
        pytest.param({}, "x", id="accepts a string"),
        pytest.param({}, {"0": OPTION}, id="accepts an object holding the option"),
        pytest.param({}, [], id="accepts an empty list"),
        pytest.param({}, [1], id="accepts [1]"),
        pytest.param({}, [None], id="accepts [None]"),
        pytest.param({}, [1] * 33, id="accepts 33 entries of 1"),
    ],
)
def test_an_approved_payment_whose_challenge_the_read_refuses_whole_is_declined_as_the_unpaid_request_is(
    patch: dict[str, Any], accepts: object
) -> None:
    """An approved payment's challenge is read whole, as the unpaid request reads the agreement URL's challenge: one the
    protocol package's read refuses as a whole is declined as the unpaid request declines it, before anything is signed
    or sent. Each fault of the challenge is beside an accepts holding the approved option 33 times, more than the read
    takes; the accepts forms are beside a sound challenge."""
    required = _challenge(patch, accepts)
    read = BINDING.read(required)
    assert isinstance(read, Refusal)
    unpaid = run(Challenging(RECORDED, header=b64(required)).link(), lambda c: agree(A, URL, RecordingSigner(), c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert unpaid == Declined("offer-unreadable", read.code)
    signer = RecordingSigner()
    seller = Challenging(RECORDED, header=b64(required))
    approved = AgreementPayment(url=URL, option=OPTION, required=required)
    out = run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=approved))
    assert out == Declined("offer-unreadable", read.code)
    assert signer.requests == [] and seller.requests == []


# The approved option is one its challenge holds, compared as the protocol package compares JSON values, by RFC 8785
# form: member order is not compared, and a number is its JSON value. Any other option is declined offer-unreadable with
# the protocol package's x402/option-not-in-document, the code its build gives a chosen option the document does not
# offer, before anything is signed or sent.
NOT_IN_DOCUMENT = Declined("offer-unreadable", "x402/option-not-in-document")


def _reversed(o: dict[str, Any]) -> dict[str, Any]:
    """o with its members, and those of each mapping in it, in reverse order."""
    return {k: _reversed(v) if isinstance(v, dict) else v for k, v in reversed(list(o.items()))}


@pytest.mark.parametrize(
    ("accepts", "option"),
    [
        pytest.param([SOLANA_OPTION], OPTION, id="an option of another pairing"),
        pytest.param([OPTION], {**OPTION, "amount": "2"}, id="its amount"),
        pytest.param([OPTION], {**OPTION, "payTo": ACCOUNT.split(":")[2]}, id="its payTo"),
        pytest.param([OPTION], {**OPTION, "maxTimeoutSeconds": 61}, id="its maxTimeoutSeconds"),
        pytest.param([OPTION], {**OPTION, "extra": {**OPTION["extra"], "version": "1"}}, id="its extra's version"),
    ],
)
def test_an_approved_option_the_challenge_does_not_hold_is_declined_with_nothing_signed_or_sent(
    accepts: list[dict[str, Any]], option: dict[str, Any]
) -> None:
    required = {**AG["required"], "accepts": accepts}
    signer = RecordingSigner()
    seller = Challenging(RECORDED, header=b64(required))
    approved = AgreementPayment(url=URL, option=option, required=required)
    out = run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=approved))
    assert out == NOT_IN_DOCUMENT
    assert signer.requests == [] and seller.requests == []


@pytest.mark.parametrize(
    "patch",
    [pytest.param({"x402Version": 1}, id="x402Version 1"), pytest.param({"extensions": _info(value="0x12")}, id="a hash value of one byte")],
)
def test_a_fault_of_the_challenge_beside_an_approved_option_it_does_not_hold_is_the_unpaid_requests_decline(
    patch: dict[str, Any],
) -> None:
    required = _challenge(patch, [OPTION])
    read = BINDING.read(required)
    assert isinstance(read, Refusal)
    unpaid = run(Challenging(RECORDED, header=b64(required)).link(), lambda c: agree(A, URL, RecordingSigner(), c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert unpaid == Declined("offer-unreadable", read.code)
    signer = RecordingSigner()
    seller = Challenging(RECORDED, header=b64(required))
    approved = AgreementPayment(url=URL, option={**OPTION, "amount": "2"}, required=required)
    out = run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=approved))
    assert out == Declined("offer-unreadable", read.code)
    assert signer.requests == [] and seller.requests == []


@pytest.mark.parametrize(
    ("required", "option"),
    [
        pytest.param(AG["required"], _reversed(OPTION), id="with its members in another order"),
        pytest.param(
            json.loads(AG["requiredTimeoutText"]), OPTION, id="of a challenge whose JSON text writes maxTimeoutSeconds 60.0"
        ),
    ],
)
def test_an_approved_option_the_challenge_holds_is_paid_as_approved(required: dict[str, Any], option: dict[str, Any]) -> None:
    signer = RecordingSigner()
    seller = Challenging(RECORDED, header=b64(required))
    approved = AgreementPayment(url=URL, option=option, required=required)
    out = run(seller.link(), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=approved))
    assert isinstance(out, Agreed) and out.receipt.atr_hash == HASH_A
    assert len(signer.requests) == 1
    assert list(json.loads(base64.b64decode(seller.paid()[0]))["accepted"]) == list(option)


@pytest.mark.parametrize(
    "value",
    [pytest.param('"\\ud800"', id="a lone surrogate"), pytest.param("1" + "0" * 400, id="an integer of 401 digits")],
)
def test_an_option_with_no_rfc_8785_form_approved_unchanged_is_one_of_accepts_by_identity_and_paid(value: str) -> None:
    """An option whose extra holds a lone surrogate, or an integer JSON.parse reads as infinity, has no RFC 8785 form:
    canonical_json refuses it, as the protocol package's canonicalJson does, so only identity holds it among accepts, as
    the protocol package's build compares. The agreement payment the first call returns, approved unchanged, carries the
    challenge's own entry and is paid; a copy of it is declined offer-unreadable with x402/option-not-in-document,
    nothing signed or sent."""
    text = json.dumps(AG["required"], separators=(",", ":")).replace('"version":"2"}', f'"version":"2","k":{value}}}')
    assert f'"k":{value}}}' in text
    seller = Challenging(RECORDED, header=written(text))
    signer = RecordingSigner()

    async def go(c: httpx.AsyncClient) -> tuple[object, object, int]:
        first = await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS)
        assert isinstance(first, ToApprove)
        assert canonical_or_none(first.approve.option) is None
        copied = dataclasses.replace(first.approve, option=dict(first.approve.option))
        copy = await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=copied)
        before = len(signer.requests) + len(seller.paid())
        return copy, await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=first.approve), before

    copy, paid, before = run(seller.link(), go)
    assert copy == NOT_IN_DOCUMENT and before == 0
    assert isinstance(paid, Agreed) and paid.receipt.atr_hash == HASH_A
    assert len(signer.requests) == 1 and len(seller.paid()) == 1


# The caller's signal, an asyncio.Event, ends the agreement exchange at its next step. Before the agreement payment is
# sent, nothing is signed or sent and the result is agreement-failed; after, the result is agreement-pending with the
# payment as moved.


def test_a_signal_already_set_fails_with_no_request() -> None:
    seller = Seller(row("BA1")["input"]["agreement"])

    async def go(c: httpx.AsyncClient) -> Any:
        signal = asyncio.Event()
        signal.set()
        return await agree(A, URL, RecordingSigner(), c, agreement_pairings=AGREEMENT_PAIRINGS, signal=signal)

    assert declined(run(seller.link(), go), "agreement-failed")
    assert seller.requests == []


def test_a_signal_set_while_the_unpaid_request_is_unanswered_fails_and_nothing_is_signed() -> None:
    signal = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        signal.set()
        await asyncio.sleep(3600)
        return httpx.Response(500)

    signer = RecordingSigner()
    out = run(Link(handler), lambda c: agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, signal=signal))
    assert declined(out, "agreement-failed")
    assert signer.requests == []


def test_a_signal_set_after_the_payment_is_sent_is_agreement_pending_with_the_payment_as_moved() -> None:
    seller = Seller(row("BA3")["input"]["agreement"])
    signer = RecordingSigner()
    signal = asyncio.Event()

    def aborting(request: httpx.Request) -> httpx.Response:
        answer = seller.handle(request)
        if len(seller.paid()) == 2:
            signal.set()
        return answer

    async def go(c: httpx.AsyncClient) -> Any:
        first = await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS)
        assert isinstance(first, ToApprove)
        return await agree(A, URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS, approved=first.approve, signal=signal)

    out = run(Link(aborting), go)
    assert declined(out, "agreement-pending")
    assert len(seller.paid()) == 2 and len(signer.requests) == 1
    assert isinstance(out, Declined) and out.moved is not None
    assert json.loads(base64.b64decode(seller.paid()[0])) == out.moved.signed


def test_through_transact_a_set_signal_ends_the_exchange_before_the_agreement_is_signed() -> None:
    seller = Seller(row("BA1")["input"]["agreement"])
    signer = RecordingSigner()

    async def go(c: httpx.AsyncClient) -> Any:
        first = await transact(D, with_agreement(URL), signer, c)
        assert isinstance(first, ToApprove)
        signal = asyncio.Event()
        signal.set()
        return await transact(D, with_agreement(URL), signer, c, approved=first.approve, signal=signal)

    assert declined(run(seller.link(), go), "agreement-failed")
    assert signer.requests == [] and seller.paid() == []


def test_through_transact_a_signal_that_is_not_an_event_is_declined_before_any_fetch() -> None:
    seller = Seller([])
    out = run(seller.link(), lambda c: transact(D, with_agreement(URL), RecordingSigner(), c, signal=object()))
    assert out == Declined("no-payable-option", "x402/input-malformed")
    assert seller.requests == []


def test_a_lone_surrogate_the_challenge_echoes_is_sent_escaped_as_json_stringify_writes_it() -> None:
    # A seller's challenge whose resource description is a lone surrogate, written as a JSON escape: the paid request's
    # PAYMENT-SIGNATURE carries it escaped, as Node's JSON.stringify writes it, and the agreement is recorded.
    required = {**AG["required"], "resource": {**AG["required"]["resource"], "description": "\ud800"}}
    header = base64.b64encode(json.dumps(required).encode("utf-8")).decode("ascii")
    paid: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if "payment-signature" not in request.headers:
            return httpx.Response(402, headers={"payment-required": header})
        paid.append(request.headers["payment-signature"])
        return httpx.Response(200, json=AG["receipt"])

    out = run(Link(handle), lambda c: approve_and_agree(RecordingSigner(), c))
    assert isinstance(out, Agreed), out
    text = base64.b64decode(paid[0]).decode("utf-8")
    assert '"description":"\\ud800"' in text
    assert json.loads(text)["resource"]["description"] == "\ud800"


def test_a_number_outside_the_double_range_the_challenge_echoes_is_sent_as_null() -> None:
    # A seller's challenge whose resource carries an integer of 401 digits: JSON.parse reads it as Infinity, and
    # JSON.stringify writes a number that is not finite as null (ECMA-262 SerializeJSONProperty; Node's
    # JSON.stringify(JSON.parse("1" + "0".repeat(400))) is "null"). The signer is called once, the paid request's
    # PAYMENT-SIGNATURE carries null, and the agreement is recorded.
    required = {**AG["required"], "resource": {**AG["required"]["resource"], "size": 10**400}}
    header = base64.b64encode(json.dumps(required).encode("utf-8")).decode("ascii")
    assert '"size": 1' + "0" * 400 + "}" in base64.b64decode(header).decode("ascii")
    paid: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if "payment-signature" not in request.headers:
            return httpx.Response(402, headers={"payment-required": header})
        paid.append(request.headers["payment-signature"])
        return httpx.Response(200, json=AG["receipt"])

    signer = RecordingSigner()
    out = run(Link(handle), lambda c: approve_and_agree(signer, c))
    assert isinstance(out, Agreed), out
    assert len(signer.requests) == 1 and len(paid) == 1
    text = base64.b64decode(paid[0]).decode("utf-8")
    assert '"size":null' in text
    assert json.loads(text)["resource"]["size"] is None


@pytest.mark.parametrize(
    ("declared", "over"),
    [
        ("1" + "0" * 4999, True),
        ("65537", True),
        (" 65537 ", True),
        ("65536", False),
        ("0" * 30 + "65536", False),
        ("0" * 30 + "65537", True),
        ("1\u00b2", False),
        ("\u0661\u0662", False),
        ("-1", False),
        ("", False),
        (None, False),
    ],
    ids=["5000 digits", "65537", "65537 in spaces", "65536", "65536 after zeros", "65537 after zeros",
         "a superscript digit", "Arabic-Indic digits", "-1", "empty", "absent"],  # fmt: skip
)
def test_a_declared_length_is_read_as_ascii_digits_by_their_significant_digits(declared: str | None, over: bool) -> None:
    # The TypeScript gate's read: /^[0-9]+$/ on the trimmed value, then Number(value) > 65536, which a value of any
    # length gives (Number of 5000 digits is Infinity).
    assert _gate._declared_over(declared, 65_536) is over


def test_a_declared_length_of_5000_digits_is_larger_than_the_bound_at_both_gets() -> None:
    # As the TypeScript gate declines it: atr-too-large at the ATR's GET, and the receipt larger than 64 KiB at the
    # agreement URL's.
    declared = "1" + "0" * 4999
    link = Link(lambda request: httpx.Response(200, headers={"content-length": declared}, content=b""))
    out = run(link, lambda c: confirm(D, BINDING, ACCOUNT, c))
    assert declined(out, "atr-too-large")
    out = run(link, lambda c: agree(A, URL, RecordingSigner(), c, agreement_pairings=AGREEMENT_PAIRINGS))
    assert out == Declined("agreement-failed", "The agreement receipt is larger than 64 KiB.")


# Each header value the gate reads (retry-after, content-length and content-encoding, at the ATR's GET and at the
# agreement URL's) loses its leading and trailing HTTP whitespace, which the Fetch standard names as tab, LF, CR and space
# and removes from a header value; any other character stays, and the value is read with it. Each of the 256 bytes is put
# on both sides of a value, in the answer's raw header bytes, which httpx decodes as U+0000-U+00FF. The expected answers
# are this rule's, with RFC 9110's delay-seconds for retry-after (one to nine digits here, at least 1 s; 2 s for any other
# value) and the bounds the gate states: 1 MiB for the ATR (B12), 64 KiB for the receipt.
BYTES = [bytes([b]) for b in range(256)]
HTTP_WHITESPACE = (b"\t", b"\n", b"\r", b" ")
ATR_BOUND: int = row("B12")["input"]["bodyLength"]
RECEIPT_BOUND = 64 * 1024


def ruled(c: bytes, inner: bytes) -> str:
    """inner with c on both sides, as the rule reads it."""
    return (inner if c in HTTP_WHITESPACE else c + inner + c).decode("latin-1")


def over(value: str, bound: int) -> bool:
    return re.fullmatch("[0-9]+", value) is not None and int(value) > bound


def outcome(out: object) -> str:
    return out.detail if isinstance(out, Declined) else "read"


def retry_wait(value: bytes, clock: Clock) -> float:
    """The time from the agreement payment's first sending, answered 202 with the retry-after value, to its second,
    answered with the receipt; to the end of the exchange when there is no second."""
    paid_at: list[float] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if "payment-signature" not in request.headers:
            return httpx.Response(402, headers={"payment-required": b64(AG["required"])})
        paid_at.append(clock.now)
        if len(paid_at) == 1:
            return httpx.Response(202, headers=[(b"retry-after", value)])
        return httpx.Response(200, json=AG["receipt"])

    run(Link(handle), lambda c: approve_and_agree(RecordingSigner(), c))
    return (paid_at[1] if len(paid_at) > 1 else clock.now) - paid_at[0]


def test_retry_after_waits_the_rules_seconds_for_each_byte_around_the_digit_5(clock: Clock) -> None:
    want, got = [], []
    for c in BYTES:
        value = ruled(c, b"5")
        seconds = max(1, int(value)) if re.fullmatch("[0-9]{1,9}", value) else 2
        want.append((c.hex(), min(seconds, EXCHANGE_S)))
        got.append((c.hex(), retry_wait(c + b"5" + c, clock)))
    assert got == want


def test_a_declared_length_over_the_bound_is_read_by_the_rule_for_each_byte_around_it_at_both_gets() -> None:
    atr_length, receipt_length = str(ATR_BOUND + 1).encode(), str(RECEIPT_BOUND + 1).encode()
    want, got = [], []
    for c in BYTES:
        want.append((
            c.hex(),
            f"The ATR is larger than {ATR_BOUND} bytes." if over(ruled(c, atr_length), ATR_BOUND) else "read",
            "The agreement receipt is larger than 64 KiB." if over(ruled(c, receipt_length), RECEIPT_BOUND) else "read",
        ))
        atr = [(b"content-length", c + atr_length + c)]
        receipt = [(b"content-length", c + receipt_length + c)]
        got.append((
            c.hex(),
            outcome(run(Link(lambda request: httpx.Response(200, headers=atr, content=A)),
                        lambda client: confirm(D, BINDING, ACCOUNT, client))),
            outcome(run(Link(lambda request: httpx.Response(200, headers=receipt, json=AG["receipt"])),
                        lambda client: agree(A, URL, RecordingSigner(), client, agreement_pairings=AGREEMENT_PAIRINGS))),
        ))
    assert got == want


def test_content_encoding_identity_is_read_by_the_rule_for_each_byte_around_it_at_both_gets() -> None:
    want, got = [], []
    for c in BYTES:
        identity = ruled(c, b"identity").lower() in ("", "identity")
        want.append((
            c.hex(),
            "read" if identity else "The link served a content coding other than identity.",
            "read" if identity else "The agreement URL served a content coding other than identity.",
        ))
        coded = [(b"content-encoding", c + b"identity" + c)]
        got.append((
            c.hex(),
            outcome(run(Link(lambda request: httpx.Response(200, headers=coded, content=A)),
                        lambda client: confirm(D, BINDING, ACCOUNT, client))),
            outcome(run(Link(lambda request: httpx.Response(200, headers=coded, json=AG["receipt"])),
                        lambda client: agree(A, URL, RecordingSigner(), client, agreement_pairings=AGREEMENT_PAIRINGS))),
        ))
    assert got == want


def test_a_header_value_httpx_decodes_as_utf_8_keeps_every_other_space_character(clock: Clock) -> None:
    # httpx decodes a header block that is valid UTF-8 as UTF-8, so a value can hold a character past U+00FF. Every
    # character str.isspace names that is not HTTP whitespace, and U+FEFF, around the digit 5 in its UTF-8 bytes: the
    # wait is 2 s, as for any other value.
    spaces = [chr(c) for c in range(0x110000) if chr(c).isspace() and chr(c) not in "\t\n\r "] + ["\ufeff"]
    assert {"\u0085", "\u00a0", "\u2003", "\u3000"} <= set(spaces)
    waits = {f"U+{ord(s):04X}": retry_wait(s.encode("utf-8") + b"5" + s.encode("utf-8"), clock) for s in spaces}
    assert waits == {name: 2 for name in waits}


def test_each_get_hands_httpx_the_gates_own_deadline() -> None:
    # The gate's 10-second bound is each request's own httpx timeout, whatever the client's default (httpx's is 5 s).
    seen: list[Any] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions.get("timeout"))
        return httpx.Response(200, content=A) if str(request.url) == LINK_A else httpx.Response(200, json=AG["receipt"])

    run(Link(handle), lambda c: confirm(D, BINDING, ACCOUNT, c))
    run(Link(handle), lambda c: agree(A, URL, RecordingSigner(), c, agreement_pairings=AGREEMENT_PAIRINGS))
    ten = {"connect": 10.0, "read": 10.0, "write": 10.0, "pool": 10.0}
    assert seen == [ten, ten]
