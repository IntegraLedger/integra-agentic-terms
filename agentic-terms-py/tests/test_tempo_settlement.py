"""x402/exact/eip155/tempo-settlement: the binding and piece over the protocol package's
x402-exact-eip155-tempo-settlement.json, whose oracles are mppx 0.22.10's client and viem's EIP-712 digest. Every input
and expected value is the file's. The B2 and B6 rows run in test_buyer_rows.py, the boundAccepted rows in
test_x402_bound_accepted.py."""

import copy
from typing import Any

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data
from support import digest, load, piece_confirm

import integraledger_terms as terms
from integraledger_terms import X402_EXACT_EIP155_TEMPO_SETTLEMENT, Confirmed, Refusal, _gate
from integraledger_terms._gate import _finish
from integraledger_terms._types import Finished
from integraledger_terms.bindings._tempo_settlement import tempo_settlement_nonce
from support import STAND_IN

V = load("x402-exact-eip155-tempo-settlement.json")
F = V["fixed"]
H: str = F["H"]
BINDING = X402_EXACT_EIP155_TEMPO_SETTLEMENT
BINDINGS: dict[str, Any] = {
    "x402/exact/eip155/tempo-settlement": BINDING,
    "x402/exact/eip155/eip3009": terms.X402_EXACT_EIP155_EIP3009,
    "x402/exact/eip155/permit2": terms.X402_EXACT_EIP155_PERMIT2,
    "x402/exact/eip155/erc7710": terms.X402_EXACT_EIP155_ERC7710,
}


def doc_of(o: dict[str, Any]) -> dict[str, Any]:
    return {"x402Version": 2, "resource": F["resource"], "accepts": [o], "extensions": F["extensions"]}


def choice_of(o: dict[str, Any]) -> dict[str, Any]:
    return {"required": doc_of(o), "accepted": o, "from": F["payer"], "now": F["now"]}


def at(pointer: str) -> Any:
    """The value at a JSON Pointer (RFC 6901) into the file."""
    v: Any = V
    for k in pointer.split("/")[1:]:
        v = v[int(k)] if isinstance(v, list) else v[k]
    return v


def with_set(v: Any, changes: dict[str, Any]) -> Any:
    """A copy of v with each dotted path set to its value, or removed where the value is None."""
    out = copy.deepcopy(v)
    for path, value in changes.items():
        *parents, last = path.split(".")
        o = out
        for k in parents:
            o = o[k]
        if value is None:
            o.pop(last, None)
        else:
            o[last] = value
    return out


def sign(typed_data: dict[str, Any]) -> str:
    signed = Account.sign_message(encode_typed_data(full_message=copy.deepcopy(typed_data)), F["payerKey"])
    return "0x" + bytes(signed.signature).hex()


@pytest.mark.parametrize("row", V["nonce"], ids=[r["case"] for r in V["nonce"]])
def test_nonce(row: dict[str, Any]) -> None:
    assert tempo_settlement_nonce(row["network"], row["tempoSettlement"], row["salt"]) == row["expect"]


def test_client_the_payment_built_and_signed_with_h_is_the_stock_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    """client's first row, the stock client's payment with H for its random bytes: the binding's, and the piece's."""
    row = V["client"][0]
    unsigned: Any = BINDING.build(choice_of(F["O"]), H)
    assert not isinstance(unsigned, Refusal), unsigned
    assert digest(unsigned.request["typedData"]) == row["digest"]
    assert unsigned.complete(sign(unsigned.request["typedData"])) == row["payment"]
    assert BINDING.build(choice_of(F["O"]), H, act="agreement") == Refusal("x402/nonce-not-agreement")
    assert BINDING.bound(row["payment"], given={"act": "agreement", "h": H}) == Refusal("x402/nonce-not-agreement")
    monkeypatch.setattr(_gate, "_now", lambda: F["now"])
    confirmed = piece_confirm(doc_of(F["O"]), BINDING, f"{F['O']['network']}:{F['payer']}")
    assert isinstance(confirmed, Confirmed) and confirmed.request is not None, confirmed
    finished = _finish(STAND_IN, confirmed.chosen, sign(unsigned.request["typedData"]), BINDING)
    assert isinstance(finished, Finished) and finished.signed == row["payment"], finished


@pytest.mark.parametrize("row", V["filter"], ids=[r["case"] for r in V["filter"]])
def test_filter(row: dict[str, Any]) -> None:
    """An option a pairing is offered is read and built by it; any other is not read, and its build refuses it with the
    row's code."""
    o = row["option"]
    for pairing, expect in row["expect"].items():
        read, built = BINDINGS[pairing].read(doc_of(o)), BINDINGS[pairing].build(choice_of(o), H)
        if expect == "offered":
            assert not isinstance(read, Refusal) and not isinstance(built, Refusal), (pairing, read, built)
        else:
            assert (pairing, read, built) == (pairing, Refusal("x402/no-payable-option"), Refusal(expect))


@pytest.mark.parametrize("row", V["bound"], ids=[r["case"] for r in V["bound"]])
def test_bound(row: dict[str, Any]) -> None:
    got = BINDING.bound(with_set(at(row["payment"]), row["set"]))
    assert got == (Refusal(row["expect"]) if row["expect"].startswith("x402/") else row["expect"])


@pytest.mark.parametrize("row", V["build"], ids=[r["case"] for r in V["build"]])
def test_build_refuses_the_choice(row: dict[str, Any]) -> None:
    assert BINDING.build(with_set(choice_of(F["O"]), row["set"]), H) == Refusal(row["expect"])
