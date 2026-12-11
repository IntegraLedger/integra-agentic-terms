"""A buyer account whose letters mix cases and are not its EIP-55 checksum: every EVM pairing's build refuses it
eip155/address-checksum (the protocol package's x402, MPP and spend-permissions builds), which the gate gives as its
decline's detail. The subjects are the vector files' B2 rows whose account is EVM's and whose pairing builds a request
for it, the account with one letter in the other case; each row's own account builds."""

import copy
import json
from typing import Any

import pytest
from breadth import run
from support import A, ACCOUNT, D, VECTORS, confirm, piece_confirm, serving

import integraledger_terms as terms
from integraledger_terms import X402_EXACT_EIP155_EIP3009, Confirmed, Declined, _gate
from integraledger_terms.bindings._lcp import eip55

BINDINGS: dict[str, Any] = {
    v.id: v for n in dir(terms) if n.isupper() and hasattr(v := getattr(terms, n), "id") and hasattr(v, "bound")
}
DECLINE = ("offer-unreadable", "eip155/address-checksum")

# The pairings whose build reads no account of the buyer's: those that hand the signer nothing, and Circle Gateway's burn
# intent, whose payer the buyer's Gateway client names.
NO_ACCOUNT = {
    "mpp/charge/card",
    "mpp/charge/nearintents",
    "mpp/charge/stripe",
    "mpp/charge/tempo/split-memo",
    "mpp/charge/tempo/split-memo/push",
    "mpp/charge/usdc/gateway",
    "mpp/subscription/stripe",
}


def account_of(given: dict[str, Any]) -> str:
    """The row's account, or, for the Tempo settlement's B2, which names the build's payer and option instead, that
    payer on the option's network."""
    account: str = given["account"] if "from" not in given else f"{given['accepted']['network']}:{given['from']}"
    return account


ROWS: dict[str, dict[str, Any]] = {
    r["pairing"]: r["input"]
    for path in sorted(VECTORS.glob("*.json"))
    for r in (json.loads(path.read_bytes()).get("buyer") or {}).get("rows", [])
    if r["name"] == "B2" and ("from" in r["input"] or r["input"].get("account", "").startswith("eip155:"))
}
SUBJECTS = sorted(p for p in ROWS if p.split("/")[0] in ("x402", "mpp", "spend-permissions") and p not in NO_ACCOUNT)


def mistyped(account: str) -> str:
    """The account with the first letter of its address's checksummed spelling in the other case."""
    prefix, address = account.rsplit(":", 1)
    digits = eip55(address[2:].lower())
    i = next(i for i, c in enumerate(digits) if c.isalpha())
    return f"{prefix}:0x{digits[:i]}{digits[i].swapcase()}{digits[i + 1 :]}"


@pytest.mark.parametrize("pairing", SUBJECTS)
def test_a_mistyped_account_is_declined_at_the_build(pairing: str, monkeypatch: pytest.MonkeyPatch) -> None:
    given = ROWS[pairing]
    if "now" in given:
        monkeypatch.setattr(_gate, "_now", lambda: given["now"])
    inputs = {**given.get("inputs", {}), **({"minValiditySeconds": given["minValiditySeconds"]} if "minValiditySeconds" in given else {})}
    built = piece_confirm(copy.deepcopy(given["doc"]), BINDINGS[pairing], account_of(given), inputs)
    assert isinstance(built, Confirmed) and built.request is not None, built
    out = piece_confirm(copy.deepcopy(given["doc"]), BINDINGS[pairing], mistyped(account_of(given)), inputs)
    assert isinstance(out, Declined) and (out.code, out.detail) == DECLINE, out


def test_a_mistyped_account_is_declined_by_the_gate() -> None:
    out = run(lambda c: confirm(copy.deepcopy(D), X402_EXACT_EIP155_EIP3009, mistyped(ACCOUNT), c), serving(A))
    assert isinstance(out, Declined) and (out.code, out.detail) == DECLINE, out
