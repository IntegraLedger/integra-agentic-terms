"""A credential whose echoed challenge carries opaque as the object of its members, as mppx 0.6.3's
Credential.serialize writes it: mpp/charge/evm/authorization's bound reads it by those members, and refuses each
other form with the protocol package's code (mpp-server-checks.json's opaqueObject rows, each row's expect.bound)."""

from typing import Any

import pytest

from integraledger_terms import MPP_CHARGE_EVM_AUTHORIZATION
from integraledger_terms._types import Refusal

from support import load

ROWS = load("mpp-server-checks.json")["opaqueObject"]["rows"]


def expected(v: Any) -> object:
    """A row's expect.bound: the ATR hash, or the refusal of its code."""
    return Refusal(v["code"]) if isinstance(v, dict) else v


def test_the_rows_are_read() -> None:
    assert len(ROWS) == 4


@pytest.mark.parametrize("row", ROWS, ids=[r["case"] for r in ROWS])
def test_bound_reads_an_echoed_opaque_object_as_the_protocol_package_does(row: dict[str, Any]) -> None:
    assert row["credential"]["challenge"]["method"] == "evm"
    assert row["credential"]["payload"]["type"] == "authorization"
    assert MPP_CHARGE_EVM_AUTHORIZATION.bound(row["credential"]) == expected(row["expect"]["bound"])
