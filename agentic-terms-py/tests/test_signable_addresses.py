"""The session voucher's escrow, and the gateway-batched authorization's addresses, are written in a spelling viem signs,
as the protocol package's signableAddress writes them: as given when all lower case, else EIP-55 checksummed. viem
refuses an address that is neither lower case nor correctly checksummed. The expected spelling is eth_utils'
to_checksum_address, the EIP-55 form; EIP-712 signs the 20 bytes, so each digest is the vectors'."""

import base64
import copy
import json
from typing import Any

from eth_utils.address import to_checksum_address

from integraledger_terms import MPP_SESSION_EVM, MPP_SESSION_TEMPO, X402_EXACT_EIP155_GATEWAY_BATCHED, Refusal

import test_gw as gw
import test_session_within as sw
from breadth import H
from support import digest

EVM_SESSION: Any = MPP_SESSION_EVM


def caps(a: str) -> str:
    return "0x" + a[2:].upper()


def with_escrow(opening: dict[str, Any], escrow: str) -> dict[str, Any]:
    """The EVM session opening with its challenge's methodDetails.escrowContract replaced by escrow."""
    out = copy.deepcopy(opening)
    request = json.loads(base64.urlsafe_b64decode(out["challenge"]["request"] + "=" * (-len(out["challenge"]["request"]) % 4)))
    request["methodDetails"]["escrowContract"] = escrow
    out["challenge"]["request"] = base64.urlsafe_b64encode(json.dumps(request).encode("utf-8")).decode("ascii").rstrip("=")
    return out


def test_an_evm_session_voucher_names_a_capitals_escrow_checksummed() -> None:
    opening = sw.b6(sw.EVM)
    escrow = json.loads(base64.urlsafe_b64decode(opening["challenge"]["request"] + "=="))["methodDetails"]["escrowContract"]
    upper = with_escrow(opening, caps(escrow))
    w = {"challenge": upper["challenge"], "opening": upper, "cumulativeAmount": 0, "action": "voucher"}
    built = EVM_SESSION.build_within(w, H)
    assert not isinstance(built, Refusal), built
    typed = built.requests[0]["typedData"]
    assert typed["domain"]["verifyingContract"] == to_checksum_address(escrow)
    assert digest(typed) == sw.EVM["ES5"]["expectVoucherDigest"]
    # The twin: a lower-case escrow is written as given.
    lower = with_escrow(opening, escrow.lower())
    built = EVM_SESSION.build_within({**w, "challenge": lower["challenge"], "opening": lower}, H)
    assert not isinstance(built, Refusal), built
    assert built.requests[0]["typedData"]["domain"]["verifyingContract"] == escrow.lower()


def test_a_tempo_voucher_and_close_name_the_vectors_escrow_checksummed() -> None:
    # The Tempo vectors spell the escrow 0x4D505…, which is not its EIP-55 form: it is written as EIP-55 writes it.
    opening = sw.tempo_opened().signed
    assert opening is not None
    close = sw.build(MPP_SESSION_TEMPO, opening, 250, "close")
    for r in close.requests:
        assert r["typedData"]["domain"]["verifyingContract"] == to_checksum_address(sw.TF["escrowV2"])
    assert sw.TF["escrowV2"] != to_checksum_address(sw.TF["escrowV2"])


def test_a_gateway_batched_option_in_capitals_is_written_checksummed() -> None:
    for row in gw.V["S"]:
        o: dict[str, Any] = gw.F[row["option"]]
        upper = {**copy.deepcopy(o), "payTo": caps(o["payTo"]), "extra": {**o["extra"], "verifyingContract": caps(o["extra"]["verifyingContract"])}}
        built = X402_EXACT_EIP155_GATEWAY_BATCHED.build(gw.choice_of(upper, **{"from": caps(gw.F["payer"])}), gw.H)
        plain = X402_EXACT_EIP155_GATEWAY_BATCHED.build(gw.choice_of(o), gw.H)
        assert not isinstance(built, Refusal) and not isinstance(plain, Refusal), (built, plain)
        typed = built.typed_data
        assert typed["domain"]["verifyingContract"] == to_checksum_address(o["extra"]["verifyingContract"])
        assert (typed["message"]["from"], typed["message"]["to"]) == (to_checksum_address(gw.F["payer"]), to_checksum_address(o["payTo"]))
        assert digest(typed) == digest(plain.typed_data)
        # The payment carries the authorization in the same spelling.
        paid = built.complete(row["signature"])
        assert not isinstance(paid, Refusal), paid
        authorization = paid["payload"]["authorization"]
        assert (authorization["from"], authorization["to"]) == (to_checksum_address(gw.F["payer"]), to_checksum_address(o["payTo"]))
