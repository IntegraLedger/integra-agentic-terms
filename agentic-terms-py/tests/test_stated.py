"""The members an offer may state beside its terms: legalContextPosition and, at coverage none, legalContextAgreement
(the protocol package's profile read-status, rules 4 and 7). The readers run every x402, MPP and spend-permissions row of
its position-at-issue.json and legal-context-agreement.json; through the gate each malformed EVM value, carried by the
option or challenge of a pairing's own B2 row, is declined with the row's code as its detail. The stated agreements are
legal-context-agreement.json's own. The TypeScript gate runs the same subjects (stated.test.ts)."""

import base64
import copy
import json
from typing import Any

import httpx
import pytest
from breadth import AGREEMENT_URL, LINK, code, run, x402_doc
from support import A, AGREEMENT_PAIRINGS, HASH_A, CountingSigner, Link, confirm, load, receipt_for, serving, transact

from integraledger_terms import (
    MPP_CHARGE_EVM_AUTHORIZATION,
    MPP_CHARGE_EVM_HASH,
    SPEND_PERMISSIONS_EIP155,
    X402_EXACT_EIP155_EIP3009,
    X402_EXACT_EIP155_ERC7710,
    X402_EXACT_EIP155_GATEWAY_BATCHED,
    Advertised,
    Chosen,
    Declined,
    Refusal,
    Transacted,
    agree,
)
from integraledger_terms._checks import slot_holds
from integraledger_terms.bindings import _mpp, _x402, spend_permissions_eip155

POSITION, AGREED = load("position-at-issue.json"), load("legal-context-agreement.json")


def rows(v: dict[str, Any], part: str) -> list[Any]:
    """The part's rows and its refused rows, each with the answer its reader gives."""
    return [
        pytest.param(r, Refusal(r["expect"]) if refused else r["expect"], id=f"{name}: {r['case']}")
        for name, refused in ((part, False), (f"{part}Refused", True))
        for r in v[name]
    ]


@pytest.mark.parametrize(("row", "expect"), rows(POSITION, "x402"))
def test_x402_position(row: dict[str, Any], expect: Any) -> None:
    assert _x402.position_of(row["option"]) == expect


@pytest.mark.parametrize(("row", "expect"), rows(POSITION, "mpp"))
def test_mpp_position(row: dict[str, Any], expect: Any) -> None:
    assert _mpp.position_of(row["challenge"]) == expect


@pytest.mark.parametrize(("row", "expect"), rows(POSITION, "spendPermissions"))
def test_spend_permissions_position(row: dict[str, Any], expect: Any) -> None:
    """The offer's position as read, and the offer placed for H refused, or kept with its position, by the binding."""
    assert spend_permissions_eip155.position_of(row["offer"]) == expect
    placed = copy.deepcopy(row["offer"])
    placed["permission"]["salt"] = str(int(HASH_A, 16))
    placed["legalContext"] = {"type": "sha256", "value": HASH_A, "legalContextUrl": LINK}
    read = SPEND_PERMISSIONS_EIP155.read({"spendPermission": placed})
    assert read == (expect if isinstance(expect, Refusal) else Advertised(h=HASH_A, link=LINK, offer=placed))


@pytest.mark.parametrize(("row", "expect"), rows(AGREED, "x402"))
def test_x402_agreement(row: dict[str, Any], expect: Any) -> None:
    assert _x402.agreement_of(row["option"]) == expect


@pytest.mark.parametrize(("row", "expect"), rows(AGREED, "mpp"))
def test_mpp_agreement(row: dict[str, Any], expect: Any) -> None:
    assert _mpp.agreement_of(row["challenge"]) == expect


# ── Through the gate.


def b2(file: str, pairing: str) -> dict[str, Any]:
    found = [r for r in load(file)["buyer"]["rows"] if r["name"] == "B2" and r["pairing"] == pairing]
    assert len(found) == 1
    given: dict[str, Any] = found[0]["input"]
    return given


X402, EIP3009 = b2("x402-exact-eip155-eip3009.json", "x402/exact/eip155/eip3009"), X402_EXACT_EIP155_EIP3009
MPP = b2("mpp-charge-evm-authorization.json", "mpp/charge/evm/authorization")
X402_FAULTS = [r for v in (POSITION, AGREED) for r in v["x402Refused"] if r["option"]["network"].startswith("eip155:")]
MPP_FAULTS = [r for v in (POSITION, AGREED) for r in v["mppRefused"]]


def decoded(opaque: str) -> dict[str, str]:
    members: dict[str, str] = json.loads(base64.urlsafe_b64decode(opaque + "=" * (-len(opaque) % 4)))
    return members


def declined(doc: Any, binding: Any, account: str) -> tuple[str, str]:
    """The gate's decline of doc, before the link is fetched."""
    link = serving(A)
    out = run(lambda c: confirm(doc, binding, account, c), link)
    assert isinstance(out, Declined) and link.calls == 0, out
    return out.code, out.detail


@pytest.mark.parametrize("row", X402_FAULTS, ids=[r["case"] for r in X402_FAULTS])
def test_an_x402_option_whose_stated_member_is_malformed(row: dict[str, Any]) -> None:
    doc = copy.deepcopy(X402["doc"])
    doc["accepts"][0]["extra"].update(row["option"]["extra"])
    assert declined(doc, EIP3009, X402["account"]) == ("offer-unreadable", row["expect"])


@pytest.mark.parametrize("row", MPP_FAULTS, ids=[r["case"] for r in MPP_FAULTS])
def test_an_mpp_challenge_whose_stated_member_is_malformed(row: dict[str, Any]) -> None:
    c = copy.deepcopy(MPP["doc"][0])
    members = {**decoded(c["opaque"]), **decoded(row["challenge"]["opaque"])}
    c["opaque"] = base64.urlsafe_b64encode(json.dumps(members, separators=(",", ":")).encode()).decode().rstrip("=")
    assert declined([c], MPP_CHARGE_EVM_AUTHORIZATION, MPP["account"]) == ("no-payable-option", row["expect"])


def test_an_agreement_challenge_whose_only_option_states_a_malformed_member() -> None:
    """The agreement URL's 402 whose one option is malformed so: the agreement's decline names the member's code."""
    row = X402_FAULTS[0]
    doc = x402_doc(X402["doc"]["accepts"][0], X402["doc"]["resource"], h=HASH_A)
    doc["accepts"][0]["extra"].update(row["option"]["extra"])
    header = base64.b64encode(json.dumps(doc).encode()).decode()
    link = Link(lambda request: httpx.Response(402, headers={"PAYMENT-REQUIRED": header}))
    signer = CountingSigner()
    out = run(lambda c: agree(A, AGREEMENT_URL, signer, c, agreement_pairings=AGREEMENT_PAIRINGS), link)
    assert isinstance(out, Declined) and (out.code, out.detail) == ("offer-unreadable", row["expect"]), out
    assert signer.requests == []


# ── The ATR's binding slot, which holds an option and a challenge as tied before the agreement.


@pytest.mark.parametrize("row", AGREED["mpp"], ids=[r["case"] for r in AGREED["mpp"]])
def test_the_mpp_slot_holds_the_challenge_once_it_states_its_agreement(row: dict[str, Any]) -> None:
    tied = next(r["challenge"] for r in AGREED["mpp"] if r["case"] == "no member")
    chosen = Chosen(pairing="mpp/charge/evm/hash", choice={"challenge": row["challenge"]}, ref="r")
    assert slot_holds(MPP_CHARGE_EVM_HASH, chosen, {"mpp": {"challenges": [tied]}}) is None


X402_AGREED = [r for r in AGREED["x402"] if r["case"].startswith("eip155:")]


@pytest.mark.parametrize("row", X402_AGREED, ids=[r["case"] for r in X402_AGREED])
def test_the_x402_slot_holds_the_option_once_it_states_its_agreement(row: dict[str, Any]) -> None:
    tied = {k: v for k, v in row["option"].items() if k != "extra"}
    assert list(row["option"]["extra"]) == ["legalContextAgreement"]
    chosen = Chosen(pairing="x402/exact/eip155/erc7710", choice={"accepted": row["option"]}, ref="r")
    assert slot_holds(X402_EXACT_EIP155_ERC7710, chosen, {"x402": {"accepts": [tied]}}) is None


# ── A stated agreement transaction that is not the one the gate holds for the ATR.

GW = load("x402-exact-eip155-gateway-batched.json")["fixed"]


def paid(agreement: Any) -> tuple[str | None, int]:
    """The gate's answer to a Gateway option that states agreement, and the signer's calls."""
    option = copy.deepcopy(GW["O1"])
    option["extra"]["legalContextAgreement"] = agreement
    doc = x402_doc(option, GW["resource"], h=HASH_A, agreement=AGREEMENT_URL)
    signer = CountingSigner(account=f"{option['network']}:{GW['payer']}")
    inputs = {"minValiditySeconds": GW["minValiditySeconds"]}
    out = run(lambda c: transact(doc, X402_EXACT_EIP155_GATEWAY_BATCHED, signer, c, inputs=inputs), serving(A))
    assert isinstance(out, (Declined, Transacted)), out
    return code(out), len(signer.requests)


def test_another_agreements_transaction_is_declined_and_nothing_is_signed() -> None:
    other, block = (r["option"]["extra"]["legalContextAgreement"] for r in X402_AGREED)
    assert paid(other) == ("agreement-failed", 0)
    assert paid({"transaction": receipt_for(HASH_A)["transaction"]}) == (None, 1)
    assert paid(block) == (None, 1)
