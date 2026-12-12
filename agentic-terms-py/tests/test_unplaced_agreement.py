"""The ATR's binding slot holds an option as it was tied, before the seller wrote the agreement its payment follows,
after H; the pairing's unplaced leaves that agreement out, on every x402 and MPP pairing (@integraledger/lcp 0.9.1), so
the gate holds an option or challenge that states its agreement to the slot's member without it. Each row of
agentic-terms/test/unplaced-agreement.json, which the TypeScript gate runs too, is one pairing's option from its own
vector file, stated with an agreement by lcp's withAgreement, and lcp's unplaced of that (held). An x402 option is held
to lcp's unplaced as written, and an MPP challenge by its bound members (issued_form), stated or not; through the gate,
the slot listing held holds the stated option chosen, and the slot listing the stated option itself does not."""

import json
from functools import reduce
from pathlib import Path
from typing import Any

import pytest

import integraledger_terms
from integraledger_terms import Chosen, Declined
from integraledger_terms._checks import slot_holds
from integraledger_terms._commitment import issued_form, mpp_unplaced, x402_unplaced

from support import load

FIXTURE = Path(__file__).resolve().parents[2] / "agentic-terms" / "test" / "unplaced-agreement.json"
ROWS: list[dict[str, Any]] = json.loads(FIXTURE.read_text("utf-8"))["rows"]

BINDINGS: dict[str, Any] = {
    binding.id: binding
    for binding in (getattr(integraledger_terms, name) for name in integraledger_terms.__all__)
    if isinstance(getattr(binding, "id", None), str) and binding.id.startswith(("x402/", "mpp/"))
}


def option_at(at: str) -> Any:
    """The option a row's at names: the vector file, then the path to the option in it."""
    name, _, path = at.partition(".json.")
    return reduce(lambda v, k: v[int(k)] if isinstance(v, list) else v[k], path.split("."), load(f"{name}.json"))


def slot(pairing: str, member: Any) -> dict[str, Any]:
    return {"x402": {"accepts": [member]}} if pairing.startswith("x402/") else {"mpp": {"challenges": [member]}}


def test_every_x402_and_mpp_pairing_is_checked() -> None:
    assert sorted(r["pairing"] for r in ROWS) == sorted(BINDINGS)


@pytest.mark.parametrize("row", ROWS, ids=[r["pairing"] for r in ROWS])
def test_unplaced_leaves_out_the_agreement(row: dict[str, Any]) -> None:
    pairing, stated, held = row["pairing"], row["stated"], row["held"]
    option = option_at(row["at"])
    if pairing.startswith("x402/"):
        assert x402_unplaced(pairing, stated) == held
        assert x402_unplaced(pairing, option) == held
        choice = {"accepted": stated}
    else:
        assert issued_form(mpp_unplaced(stated)) == issued_form(held)
        assert issued_form(mpp_unplaced(option)) == issued_form(held)
        choice = {"challenge": stated}
    chosen = Chosen(pairing=pairing, choice=choice, ref="stated")
    assert slot_holds(BINDINGS[pairing], chosen, slot(pairing, held)) is None
    not_held = slot_holds(BINDINGS[pairing], chosen, slot(pairing, stated))
    assert isinstance(not_held, Declined) and not_held.code == "option-not-in-atr", not_held
