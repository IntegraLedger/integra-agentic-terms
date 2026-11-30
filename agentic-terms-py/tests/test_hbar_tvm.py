"""B2, B6, B10, B16, the payment identifier and the inputs rows for x402/exact/tvm (a deployed wallet and an undeployed
one), and the buyer half's vector rows. Expected values are x402-exact-tvm.json's and RFC 3720's."""

import base64
import json
import math
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from integraledger_terms import X402_EXACT_TVM as BINDING
from integraledger_terms import Declined, Refusal, _gate
from integraledger_terms.bindings._ton_cell import Builder, Cell, Malformed, crc32c, parse_boc
from integraledger_terms.bindings._ton_tlb import MAINNET, message_of, raw_address
from integraledger_terms.bindings.x402_exact_tvm import OP_SEND_MSG, boc_of, lcp_comment, root_of, tvm_carrier

import ed25519
from breadth import Pairing, build_and_sign, plant, x402_doc
from hbar_support import EVM_ACCOUNT, b10, b16, identifier_row, inputs_row
from support import hexb, load, piece_confirm

V = load("x402-exact-tvm.json")
F: dict[str, Any] = V["fixed"]
W: dict[str, Any] = V["V2b"]
SEED = bytes.fromhex(F["seedHex"])


def tvm_answer(request: Any) -> Any:
    if request["kind"] != "ton-w5":
        raise AssertionError(request["kind"])
    return "0x" + ed25519.sign(SEED, hexb(request["hash"])).hex()


def caip10(raw: str) -> str:
    """CAIP-10 writes the raw address's colon as %3A."""
    return raw.replace(":", "%3A")


def placed_for(h: str) -> dict[str, Any]:
    """The document for another hash h: fixed.O with h's comment placed as its forward payload, as the document for H
    places V1.expectBoc (test_x402_exact_tvm_the_document_places_v1_as_forward_payload)."""
    comment = lcp_comment(h)
    assert isinstance(comment, Cell)
    option = {**F["O"], "extra": {**F["O"]["extra"], "forwardPayload": boc_of(comment)}}
    return x402_doc(option, F["resource"], h)


TVM = Pairing(
    binding=BINDING,
    doc=x402_doc(F["placed"], F["resource"]),
    account=f"{F['O']['network']}:{caip10(F['wallet'])}",
    answer=tvm_answer,
    inputs={"walletId": F["walletId"], "seqno": F["seqno"], "jettonWallet": F["jettonWallet"], "attachNanotons": F["attachNanotons"]},
    placed=placed_for,
)
UNDEPLOYED = replace(
    TVM,
    account=f"{F['O']['network']}:{caip10(W['wallet'])}",
    inputs={**(TVM.inputs or {}), "seqno": W["seqno"], "stateInit": W["stateInit"]},
)


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_gate, "_now", lambda: F["now"])


def settlement_root(signed: Any) -> Cell:
    return parse_boc(base64.b64decode(signed["payload"]["settlementBoc"]))


def test_x402_exact_tvm_the_document_places_v1_as_forward_payload() -> None:
    comment = lcp_comment(F["H"])
    assert isinstance(comment, Cell)
    assert F["placed"]["extra"]["forwardPayload"] == boc_of(comment) == V["V1"]["expectBoc"]

def test_x402_exact_tvm_b6_request_is_the_vectors_and_signature_completes() -> None:
    def inspect(request: Any) -> None:
        assert request["kind"] == "ton-w5"
        assert hexb(request["hash"]).hex() == V["V2"]["expectRequestHash"]
        sig = ed25519.sign(SEED, hexb(request["hash"])).hex()
        assert sig.startswith(V["V2"]["expectSignature"]["prefix"]) and sig.endswith(V["V2"]["expectSignature"]["suffix"])

    signed, _ = build_and_sign(TVM, inspect)
    assert settlement_root(signed).hash.hex() == V["V2"]["expectSettlementRootHash"]


def test_x402_exact_tvm_b6_payment_identifier() -> None:
    identifier_row(TVM)


def test_x402_exact_tvm_b10_http_link() -> None:
    b10(TVM)


def test_x402_exact_tvm_b16_other_accounts() -> None:
    b16(TVM, [EVM_ACCOUNT, f"tvm:-3:{caip10(F['wallet'])}"])


def test_x402_exact_tvm_undeployed_b2_plant() -> None:
    plant(UNDEPLOYED)


def test_x402_exact_tvm_undeployed_b6_request_signature_and_state_init() -> None:
    def inspect(request: Any) -> None:
        assert hexb(request["hash"]).hex() == W["expectRequestHash"]
        assert ed25519.sign(SEED, hexb(request["hash"])).hex() == W["expectSignature"]

    signed, _ = build_and_sign(UNDEPLOYED, inspect)
    assert settlement_root(signed).hash.hex() == W["expectSettlementRootHash"]
    # The message carries the state init: its code cell's 32 bits, 0xdeadbeef, are in the bag of cells.
    assert bytes.fromhex("deadbeef") in base64.b64decode(signed["payload"]["settlementBoc"])


def test_x402_exact_tvm_undeployed_b6_payment_identifier() -> None:
    identifier_row(UNDEPLOYED)


def test_x402_exact_tvm_undeployed_b10_http_link() -> None:
    b10(UNDEPLOYED)


def test_x402_exact_tvm_undeployed_b16_other_accounts() -> None:
    b16(UNDEPLOYED, [EVM_ACCOUNT, f"tvm:-3:{caip10(W['wallet'])}"])


def test_x402_exact_tvm_inputs() -> None:
    inputs_row(TVM, {"walletId": 2147483409, "seqno": 5, "jettonWallet": F["jettonWallet"]}, "x402/input-missing")


# ── the buyer half's vector rows ──────────────────────────────────────────────────────────────────────────────────


def tvm_choice(option: dict[str, Any] | None = None, **changes: Any) -> dict[str, Any]:
    offered = option if option is not None else F["placed"]
    value: dict[str, Any] = {
        "required": {"x402Version": 2, "resource": F["resource"], "accepts": [offered]},
        "accepted": offered,
        "wallet": F["wallet"],
        "walletId": F["walletId"],
        "seqno": F["seqno"],
        "jettonWallet": F["jettonWallet"],
        "attachNanotons": int(F["attachNanotons"]),
        "now": F["now"],
    }
    value.update(changes)
    return value


def presented(boc: Any, accepted: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "x402Version": 2,
        "resource": F["resource"],
        "accepted": accepted if accepted is not None else F["placed"],
        "payload": {"settlementBoc": boc, "asset": F["O"]["asset"]},
    }


def test_crc32c_rfc3720_b4() -> None:
    assert crc32c(bytes(32)) == bytes.fromhex("aa36918a")
    assert crc32c(b"\xff" * 32) == bytes.fromhex("43aba862")
    assert crc32c(bytes(range(32))) == bytes.fromhex("4e79dd46")


def test_x402_exact_tvm_v1_comment() -> None:
    comment = lcp_comment(F["H"])
    assert isinstance(comment, Cell)
    assert comment.length == V["V1"]["expectCommentBits"]
    assert comment.hash.hex() == V["V1"]["expectCommentHash"]
    root = root_of(V["V1"]["expectBoc"])
    assert isinstance(root, Cell) and root.equals(comment)


def test_x402_exact_tvm_v2_cells_and_v3_bound() -> None:
    unsigned = BINDING.build(tvm_choice(), F["H"])
    assert not isinstance(unsigned, Refusal)
    assert unsigned.request["hash"].hex() == V["V2"]["expectRequestHash"]
    signed = unsigned.complete(ed25519.sign(SEED, unsigned.request["hash"]))
    assert not isinstance(signed, Refusal)
    root = settlement_root(signed)
    assert root.hash.hex() == V["V2"]["expectSettlementRootHash"]
    request = root.refs[0]
    actions = request.refs[0]
    out = actions.refs[1]
    body = out.refs[0]
    assert actions.hash.hex().startswith(V["V2"]["expectActionsHash"]["prefix"])
    assert actions.hash.hex().endswith(V["V2"]["expectActionsHash"]["suffix"])
    assert out.hash.hex().startswith(V["V2"]["expectOutMessageHash"]["prefix"])
    assert out.hash.hex().endswith(V["V2"]["expectOutMessageHash"]["suffix"])
    assert body.length == V["V2"]["expectTransferBodyBits"]
    assert body.hash.hex() == V["V2"]["expectTransferBodyHash"]
    assert signed["payload"]["asset"] == F["O"]["asset"]
    assert BINDING.bound(signed) == V["V3"]["expectBound"]
    for row in V["V3"]["refusals"]:
        assert BINDING.bound(presented(row["settlementBoc"], row["accepted"])) == Refusal(row["expect"]), row["case"]


def test_x402_exact_tvm_v2_the_request_carries_its_w5_request_and_tvm_request_reads_it() -> None:
    """V2's settlement BoC is pytoniq-core's settlement tree (V2's case); its body less the signature is the request
    whose representation hash is expectRequestHash. tvm_request reads the request's signedBoc to V2's members, as the
    protocol package's tvmRequest does."""
    from integraledger_terms.bindings.x402_exact_tvm import tvm_request

    unsigned = BINDING.build(tvm_choice(), F["H"])
    assert not isinstance(unsigned, Refusal)
    signed_body = parse_boc(base64.b64decode(V["V2"]["expectSettlementBoc"])).refs[-1]
    oracle = Cell(signed_body.value >> 512, signed_body.length - 512, signed_body.refs)
    request = root_of(unsigned.request["signedBoc"])
    assert isinstance(request, Cell) and request.equals(oracle)
    r = tvm_request(unsigned.request["signedBoc"], F["placed"]["network"])
    assert not isinstance(r, Refusal), r
    assert r.hash.hex() == V["V2"]["expectRequestHash"]
    ref = V["V3"]["expectReference"]
    assert (r.wallet_id, r.valid_until, r.seqno, r.jetton_wallet, r.attach_nanotons) == (
        F["walletId"], ref["validUntil"], F["seqno"], ref["jettonWallet"], int(F["attachNanotons"])
    )  # fmt: skip
    assert (r.extra, r.state_init, r.custom_payload, r.response_destination) == (None, None, None, None)
    assert r.forward_ton_amount == "0"
    assert (r.amount, r.pay_to, r.h) == (F["placed"]["amount"], F["placed"]["payTo"], V["V3"]["expectBound"])


STOCK_VALID_UNTIL = json.loads((Path(__file__).parent / "tvm_stock_valid_until.json").read_text())


@pytest.mark.parametrize("row", STOCK_VALID_UNTIL["rows"], ids=lambda r: f"maxTimeoutSeconds={r['maxTimeoutSeconds']}")
def test_x402_exact_tvm_build_signs_valid_until_as_the_stock_client_does(row: dict[str, Any]) -> None:
    """build signs the valid_until the stock client signs for the same option at the same clock: now plus
    maxTimeoutSeconds less 5 above 10 seconds, else plus half of it rounded up. The stock facilitator refuses one past
    its own clock plus maxTimeoutSeconds, so a buyer whose clock runs ahead of it is still taken. The expected value is
    the stock client's output (tvm_stock_valid_until.json)."""
    from integraledger_terms.bindings.x402_exact_tvm import tvm_request

    now = STOCK_VALID_UNTIL["now"]
    option = {**STOCK_VALID_UNTIL["option"], "maxTimeoutSeconds": row["maxTimeoutSeconds"]}
    unsigned = BINDING.build(tvm_choice(option, now=now), F["H"])
    assert not isinstance(unsigned, Refusal), unsigned
    r = tvm_request(unsigned.request["signedBoc"], option["network"])
    assert not isinstance(r, Refusal), r
    assert r.valid_until == row["validUntil"]
    assert now < r.valid_until <= now + row["maxTimeoutSeconds"]


def test_x402_exact_tvm_build_refuses_a_valid_until_past_uint32_after_the_margin() -> None:
    """valid_until is a uint32: build refuses an option whose now plus the signed span reaches 2^32
    (x402/option-malformed), and takes one that ends at 2^32 - 1. With the margin, a now and maxTimeoutSeconds whose
    plain sum reaches 2^32 can still be signed."""
    from integraledger_terms.bindings.x402_exact_tvm import tvm_request

    option = {**F["placed"], "maxTimeoutSeconds": 60}
    last = 2**32 - 1
    at_last = BINDING.build(tvm_choice(option, now=last - 55), F["H"])
    assert not isinstance(at_last, Refusal), at_last
    r = tvm_request(at_last.request["signedBoc"], option["network"])
    assert not isinstance(r, Refusal) and r.valid_until == last
    assert BINDING.build(tvm_choice(option, now=last - 54), F["H"]) == Refusal("x402/option-malformed")


def test_x402_exact_tvm_v3_a_comment_that_begins_with_a_byte_order_mark_holds_no_lcp_string() -> None:
    # The V3 refusals whose comment, which the option's forwardPayload holds too, is the 32-bit zero op and then a
    # byte-order mark (EF BB BF). lcp reads a comment as strict UTF-8 with the mark kept as a character, so it holds no
    # LCP string. Expected values are the rows'.
    def led_by_the_mark(option: Any) -> bool:
        extra = option.get("extra") if isinstance(option, dict) else None
        cell = root_of(extra.get("forwardPayload")) if isinstance(extra, dict) else None
        return isinstance(cell, Cell) and cell.length >= 56 and cell.value >> (cell.length - 56) == 0xEFBBBF

    rows = [r for r in V["V3"]["refusals"] if led_by_the_mark(r.get("accepted"))]
    assert len(rows) >= 1
    for row in rows:
        assert BINDING.bound(presented(row["settlementBoc"], row["accepted"])) == Refusal(row["expect"]), row["case"]


def test_x402_exact_tvm_bound_holds_the_echoed_option_to_the_read_filter() -> None:
    # As lcp's exactTvm does: bound holds the echoed option to the filter read and build apply, so an option whose
    # amount or maxTimeoutSeconds no build could use is refused with the code build gives, tvm/option-malformed, as
    # x402-exact-tvm.json's boundAccepted rows expect. Under the placed option itself, bound gives V3's expectBound.
    unsigned = BINDING.build(tvm_choice(), F["H"])
    assert not isinstance(unsigned, Refusal)
    signed = unsigned.complete(ed25519.sign(SEED, unsigned.request["hash"]))
    assert not isinstance(signed, Refusal)
    placed = F["placed"]
    untimed = {k: v for k, v in placed.items() if k != "maxTimeoutSeconds"}
    unpriced = {k: v for k, v in placed.items() if k != "amount"}
    echoed = [{**placed, "amount": "abc"}, {**placed, "amount": "1e3"}, unpriced, {**placed, "maxTimeoutSeconds": 0}, untimed]
    assert BINDING.bound({**signed, "accepted": placed}) == V["V3"]["expectBound"]
    for accepted in echoed:
        assert BINDING.bound({**signed, "accepted": accepted}) == Refusal("tvm/option-malformed"), accepted
        assert BINDING.read({**TVM.doc, "accepts": [accepted]}) == Refusal("x402/no-payable-option"), accepted
        choice = tvm_choice(accepted, required={"x402Version": 2, "resource": F["resource"], "accepts": [accepted]})
        assert BINDING.build(choice, F["H"]) == Refusal("tvm/option-malformed"), accepted
    unsponsored = {**placed, "extra": {**placed["extra"], "areFeesSponsored": False}}
    assert BINDING.bound({**signed, "accepted": unsponsored}) == Refusal("tvm/option-malformed")


def test_x402_exact_tvm_v2b_undeployed_wallet() -> None:
    choice = tvm_choice(wallet=W["wallet"], seqno=W["seqno"], stateInit=W["stateInit"])
    unsigned = BINDING.build(choice, F["H"])
    assert not isinstance(unsigned, Refusal)
    assert unsigned.request["hash"].hex() == W["expectRequestHash"]
    signed = unsigned.complete(bytes.fromhex(W["expectSignature"]))
    assert not isinstance(signed, Refusal)
    root = settlement_root(signed)
    assert root.hash.hex() == W["expectSettlementRootHash"]
    assert root.refs[0].hash.hex() == W["expectStateInitHash"]
    assert root.refs[1].refs[0].refs[1].refs[0].hash.hex() == W["expectTransferBodyHash"]
    assert BINDING.bound(signed) == F["H"]
    for row in W["refusals"]:
        assert BINDING.build(_deploying(row["stateInit"]), F["H"]) == Refusal(row["expect"]), row["case"]


def test_x402_exact_tvm_v2b_build_refuses_a_state_init_that_holds_libraries_and_bound_reads_one() -> None:
    # V2b.nonCanonicalLibraries's state init holds a libraries dictionary: from global version 15 TON deploys no wallet
    # from it, so build answers the row's expect, while a settlement message carrying it binds, since whether the
    # wallet deploys is chain state. The settlement is V2b's, rewritten with the row's state init and wallet; written
    # with V2b's own, it is V2b's settlement (expectSettlementRootHash).
    r = W["nonCanonicalLibraries"]
    assert BINDING.build(tvm_choice(wallet=r["wallet"], seqno=W["seqno"], stateInit=r["stateInit"]), F["H"]) == Refusal(r["expect"])
    unsigned = BINDING.build(tvm_choice(wallet=W["wallet"], seqno=W["seqno"], stateInit=W["stateInit"]), F["H"])
    assert not isinstance(unsigned, Refusal)
    signed = unsigned.complete(bytes.fromhex(W["expectSignature"]))
    assert not isinstance(signed, Refusal)
    request = settlement_root(signed).refs[1]
    v2b, given = root_of(W["stateInit"]), root_of(r["stateInit"])
    assert isinstance(v2b, Cell) and isinstance(given, Cell)
    assert _message(W["wallet"], request, init=_init_by_ref(v2b)).hash.hex() == W["expectSettlementRootHash"]
    assert BINDING.bound(presented(boc_of(_message(r["wallet"], request, init=_init_by_ref(given))))) == F["H"]


def _width(n: int) -> int:
    return math.ceil(math.log2(n + 1))


def _v2b_code_and_data() -> tuple[Cell, Cell]:
    s = parse_boc(base64.b64decode(W["stateInit"])).slice()
    s.bit()
    s.bit()
    code, data = s.maybe_ref(), s.maybe_ref()
    assert code is not None and data is not None
    return code, data


def _state_init(libraries: Cell | None, edit: Callable[[Builder], Builder] = lambda b: b) -> Cell:
    """V2b's code and data with the libraries dictionary given: StateInitWithLibs, fixed_prefix_length and special
    absent."""
    code, data = _v2b_code_and_data()
    return edit(Builder().bit(0).bit(0).maybe_ref(code).maybe_ref(data).maybe_ref(libraries)).end()


def _simple_lib(b: Builder) -> Builder:
    """simple_lib public:Bool root:^Cell, private, whose root is V2b's code."""
    return b.bit(0).ref(_v2b_code_and_data()[0])


def _shared_libraries(forks: int) -> Cell:
    """V2b's code and data with a libraries dictionary of forks that each reference one child twice: 2^forks entries
    in forks + 1 cells, which TON's validation reads 2^(forks + 1) - 1 times."""
    code, _ = _v2b_code_and_data()
    node = Builder().uint(0b10, 2).bit(0).ref(code).end()
    for n in range(1, forks):
        node = Builder().uint(0b10, 2).uint(0, _width(n)).ref(node).ref(node).end()
    return _state_init(Builder().uint(0b11, 2).bit(0).uint(256 - forks, _width(256)).ref(node).ref(node).end())


def _deploying(state_init: Cell | str, **changes: Any) -> dict[str, Any]:
    """A choice for a wallet not yet deployed: the state init, and the wallet its hash on workchain 0, the address TON
    deploys from it (ton-blockchain/ton crypto/block/transaction.cpp, check_in_msg_state_hash)."""
    boc = boc_of(state_init) if isinstance(state_init, Cell) else state_init
    init = root_of(boc)
    wallet = f"0:{init.hash.hex()}" if isinstance(init, Cell) else F["wallet"]
    return tvm_choice(**{"wallet": wallet, "stateInit": boc, **changes})


def _carried(given: Cell) -> bool:
    unsigned = BINDING.build(_deploying(given), F["H"])
    assert not isinstance(unsigned, Refusal), unsigned
    signed = unsigned.complete(ed25519.sign(SEED, unsigned.request["hash"]))
    assert not isinstance(signed, Refusal)
    return settlement_root(signed).refs[0].equals(given)


# TON reads a message's ^StateInit as StateInitWithLibs (ton-blockchain/ton crypto/block/block.tlb; transaction.cpp,
# unpack_input_msg), and TLB::validate_ref_internal (crypto/tl/tlblib.cpp) takes a cell only when it is ordinary and
# read to its end, for the state init and for each cell of its library:(HashmapE 256 SimpleLib); from global version
# 15 it deploys no account from a state init that holds libraries (transaction.cpp, unpack_msg_state). lcp's build
# answers each case below so: V2b's state init rides as given, and each other one is x402/option-malformed.
def test_x402_exact_tvm_build_takes_only_a_state_init_ton_deploys_a_wallet_from() -> None:
    code, _ = _v2b_code_and_data()
    key = code.hash

    def leaf(n: int, edit: Callable[[Builder], Builder] = lambda b: b) -> Cell:
        return edit(_simple_lib(Builder().uint(0b10, 2).uint(n, 9).buf(key))).end()

    def fork(edit: Callable[[Builder], Builder] = lambda b: b) -> Cell:
        # A zero-length label at the root, then two edges whose 255-bit labels end the key past its first bit.
        half = _simple_lib(Builder().uint(0b10, 2).uint(255, 8).uint(key[0] & 0x7F, 7).buf(key[1:])).end()
        return edit(Builder().uint(0b10, 2).uint(0, 9).ref(half).ref(half)).end()

    library = Cell((2 << 256) | int.from_bytes(b"\x01" * 32, "big"), 8 + 256, (), True)
    v2b = root_of(W["stateInit"])
    assert isinstance(v2b, Cell)
    assert _carried(v2b)
    bad = {
        "a libraries dictionary of one leaf": _state_init(leaf(256)),
        "a libraries dictionary of one fork": _state_init(fork()),
        "a bit after the fields": _state_init(None, lambda b: b.bit(1)),
        "a reference after the fields": _state_init(None, lambda b: b.ref(Builder().end())),
        "fixed_prefix_length cut short": Builder().bit(1).uint(0, 3).end(),
        "a libraries leaf with a bit after its SimpleLib": _state_init(leaf(256, lambda b: b.bit(1))),
        "a libraries leaf with a reference after its SimpleLib": _state_init(leaf(256, lambda b: b.ref(Builder().end()))),
        "a libraries fork with a bit after its two edges": _state_init(fork(lambda b: b.bit(1))),
        "a libraries label longer than its key": _state_init(leaf(257)),
        "a libraries cell that is exotic": _state_init(library),
        "a state init cell that is exotic": library,
    }
    for name, given in bad.items():
        assert BINDING.build(_deploying(given), F["H"]) == Refusal("x402/option-malformed"), name


# TON validates a message's state init reading at most 1,024 cells, the state init's first and each dictionary cell
# each time a path reaches it (ton-blockchain/ton crypto/tl/tlblib.hpp, default_validate_max_cells; tlblib.cpp,
# validate_ref_internal). A dictionary whose forks each reference one child twice holds 2^f entries in f + 1 cells,
# and TON reads 2^(f+1) - 1 of them: 9 levels are 1,024 reads with the state init's, 10 and 30 are past the bound. A
# dictionary of n entries has 2n - 1 cells on its paths: 512 entries are 1,024 reads, 513 are 1,026. Each holds
# libraries, from which TON deploys no account from global version 15, so lcp's build refuses each, within the bound
# and past it; the read side's bound is the message dictionaries test's.
def test_x402_exact_tvm_build_refuses_a_state_init_that_holds_libraries_within_ton_s_reads_and_past_them() -> None:
    shared = _shared_libraries

    def edge(keys: list[int], n: int) -> Cell:
        """keys (each n bits) as a Hashmap edge, every label written hml_long."""
        if len(keys) == 1:
            return _simple_lib(Builder().uint(0b10, 2).uint(n, _width(n)).uint(keys[0], n)).end()
        length = 0
        while len({k >> (n - 1 - length) for k in keys}) == 1:
            length += 1
        rest = n - length - 1
        sides = [[k & ((1 << rest) - 1) for k in keys if (k >> rest) & 1 == bit] for bit in (0, 1)]
        label = Builder().uint(0b10, 2).uint(length, _width(n)).uint(keys[0] >> (n - length), length)
        return label.ref(edge(sides[0], rest)).ref(edge(sides[1], rest)).end()

    def plain(entries: int) -> Cell:
        return _state_init(edge(list(range(entries)), 256))

    cases = {"9 levels": shared(9), "10 levels": shared(10), "30 levels": shared(30), "512 entries": plain(512), "513 entries": plain(513)}
    for name, given in cases.items():
        assert BINDING.build(_deploying(given), F["H"]) == Refusal("x402/option-malformed"), name


# addr_std's workchain_id is an int8 (ton-blockchain/ton crypto/block/block.tlb): a raw address outside [-128, 127] is
# no address. The option filter answers tvm/option-malformed, build x402/option-malformed for its own inputs, and
# the piece pays no account there. build writes wallet and jettonWallet only on the workchains the configuration holds,
# -1 and 0, the masterchain and ConfigParam 12's one workchain: an account at -128 or 127 is chosen and its link
# fetched, then its build declines. lcp's filter and build answer the same.
def test_x402_exact_tvm_a_raw_address_whose_workchain_is_outside_int8_is_not_an_address() -> None:
    hex_hash = F["wallet"].split(":")[1]
    for workchain in (128, -129, 9999999999):
        address = f"{workchain}:{hex_hash}"
        placed = F["placed"]
        for option in (
            {**placed, "payTo": address},
            {**placed, "asset": address},
            {**placed, "extra": {**placed["extra"], "responseDestination": address}},
        ):
            required = {"x402Version": 2, "resource": F["resource"], "accepts": [option]}
            built = BINDING.build(tvm_choice(option, required=required), F["H"])
            assert built == Refusal("tvm/option-malformed"), option
        assert BINDING.build(tvm_choice(wallet=address), F["H"]) == Refusal("x402/option-malformed")
        assert BINDING.build(tvm_choice(jettonWallet=address), F["H"]) == Refusal("x402/option-malformed")
    for workchain in (-128, 127):
        address = f"{workchain}:{hex_hash}"
        assert BINDING.build(tvm_choice(wallet=address), F["H"]) == Refusal("x402/option-malformed")
        assert BINDING.build(tvm_choice(jettonWallet=address), F["H"]) == Refusal("x402/option-malformed")
        out = piece_confirm(TVM.doc, TVM.binding, f"{F['O']['network']}:{caip10(address)}", TVM.inputs)
        assert isinstance(out, Declined) and (out.code, out.detail) == ("offer-unreadable", "x402/option-malformed")
    for workchain in (-1, 0):
        address = f"{workchain}:{hex_hash}"
        assert not isinstance(BINDING.build(tvm_choice(wallet=address), F["H"]), Refusal)
        assert not isinstance(BINDING.build(tvm_choice(jettonWallet=address), F["H"]), Refusal)
        out = piece_confirm(TVM.doc, TVM.binding, f"{F['O']['network']}:{caip10(address)}", TVM.inputs)
        assert not isinstance(out, Declined), (address, out)
    b16(TVM, [f"{F['O']['network']}:{caip10(f'{w}:{hex_hash}')}" for w in (128, -129)])


def test_x402_exact_tvm_agreed_refusals_with_a_state_init() -> None:
    # The agreedRefusals rows that give build a stateInit TON deploys no wallet from, each for the wallet the row
    # names, else for the wallet its hash names.
    rows = [r for r in V["agreedRefusals"]["rows"] if "stateInit" in r]
    assert len(rows) >= 1
    for row in rows:
        choice = _deploying(row["stateInit"], **({"wallet": row["stateInitWallet"]} if "stateInitWallet" in row else {}))
        assert BINDING.build(choice, F["H"]) == Refusal(row["expect"]), row["case"]


def test_x402_exact_tvm_agreed_refusals() -> None:
    seen = 0
    for row in V["agreedRefusals"]["rows"]:
        expect = Refusal(row["expect"])
        if "option" in row:
            assert BINDING.build(tvm_choice(row["option"]), F["H"]) == expect, row["case"]
        elif "attachNanotons" in row:
            assert BINDING.build(tvm_choice(attachNanotons=int(row["attachNanotons"])), F["H"]) == expect
        elif "wallet" in row:
            assert BINDING.build(tvm_choice(wallet=row["wallet"]), F["H"]) == expect
            assert BINDING.build(tvm_choice(jettonWallet=row["wallet"]), F["H"]) == expect
            assert BINDING.build(tvm_choice(walletId=-1), F["H"]) == expect
            assert BINDING.build(tvm_choice(seqno=2**32), F["H"]) == expect
            assert BINDING.build(tvm_choice(now=-1), F["H"]) == expect
        elif "signatureBytes" in row:
            unsigned = BINDING.build(tvm_choice(), F["H"])
            assert not isinstance(unsigned, Refusal)
            assert unsigned.complete(bytes(row["signatureBytes"])) == expect
        elif "settlementBoc" in row:
            assert BINDING.bound(presented(row["settlementBoc"])) == expect, row["case"]
        else:
            continue
        seen += 1
    assert seen >= 12


# The TON BoC bounds: at most 512 distinct cells and a depth of at most 32, so a settlement carrying an undeployed W5
# wallet's state init is read (x402's TON scheme supports payers in the uninit and nonexist states).
def _tree_of(n: int, counter: list[int]) -> Cell:
    """n distinct cells as a tree of at most four references per cell; each cell's 16 data bits are its own number."""
    b = Builder().uint(counter[0], 16)
    counter[0] += 1
    rest = n - 1
    for k in range(min(4, rest), 0, -1):
        share = -(-rest // k)
        b.ref(_tree_of(share, counter))
        rest -= share
    return b.end()


def _chain_of(d: int) -> Cell:
    """A chain of cells whose root has depth d."""
    c = Builder().uint(0, 8).end()
    for i in range(1, d + 1):
        c = Builder().uint(i, 8).ref(c).end()
    return c


def _count(root: Cell) -> int:
    seen: set[bytes] = set()
    stack = [root]
    while stack:
        c = stack.pop()
        if c.hash not in seen:
            seen.add(c.hash)
            stack.extend(c.refs)
    return len(seen)


def test_x402_exact_tvm_513_cells_is_too_large_and_512_is_within_the_bound() -> None:
    at, over = _tree_of(512, [0]), _tree_of(513, [0])
    assert (_count(at), _count(over)) == (512, 513)
    assert root_of(boc_of(over)) == Refusal("tvm/boc-too-large")
    assert isinstance(root_of(boc_of(at)), Cell)


def test_x402_exact_tvm_depth_33_is_too_large_and_depth_32_is_within_the_bound() -> None:
    assert (_chain_of(32).depth, _chain_of(33).depth) == (32, 33)
    assert root_of(boc_of(_chain_of(33))) == Refusal("tvm/boc-too-large")
    assert isinstance(root_of(boc_of(_chain_of(32))), Cell)


def test_x402_exact_tvm_a_bag_not_in_canonical_base64_is_malformed_before_its_size_is_read() -> None:
    # 8,194 bytes, over the 8 KiB bound. The respelled text sets a bit past the last byte in the last character before
    # the padding (RFC 4648 §3.5). lcp's exactTvm.bound answers tvm/boc-too-large for the canonical text and
    # tvm/boc-malformed for the respelled one.
    canonical = base64.b64encode(bytes(8193) + b"\x01").decode()
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    respelled = canonical[:-3] + alphabet[alphabet.index(canonical[-3]) | 1] + canonical[-2:]
    assert respelled != canonical and base64.b64decode(respelled) == base64.b64decode(canonical)
    assert root_of(canonical) == Refusal("tvm/boc-too-large")
    assert root_of(respelled) == Refusal("tvm/boc-malformed")
    assert BINDING.bound(presented(canonical)) == Refusal("tvm/boc-too-large")
    assert BINDING.bound(presented(respelled)) == Refusal("tvm/boc-malformed")
    assert root_of("") == Refusal("tvm/boc-malformed")


# An exotic cell is refused only where the read parses it, with the code of the check that reads it; one that no read
# parses, such as a state init's code, is carried as given. Expected values are tvm_exotic.json's, from lcp's
# exactTvm.bound over BoCs @ton/core 0.63.1 built.
def test_x402_exact_tvm_an_exotic_cell_is_refused_by_the_check_that_parses_it() -> None:
    rows = json.loads((Path(__file__).parent / "tvm_exotic.json").read_text())["rows"]
    read = [r for r in rows if "settlementBoc" in r]
    codes = {"tvm/boc-malformed", "tvm/actions", "tvm/not-jetton-transfer", "tvm/payload-not-lcp"}
    assert {r["expect"] for r in read} == codes | {F["H"]}
    for row in read:
        out = BINDING.bound(presented(row["settlementBoc"]))
        assert (out if isinstance(out, str) else out.code) == row["expect"], row["case"]
    carried = [r for r in read if "stateInit" in r and not r["expect"].startswith("tvm/")]
    assert len(carried) >= 2
    for row in carried:
        init = root_of(row["stateInit"])
        assert isinstance(init, Cell) and init.hash.hex() == row["stateInitHash"], row["case"]
        unsigned = BINDING.build(_deploying(row["stateInit"]), F["H"])
        assert not isinstance(unsigned, Refusal), row["case"]
        signed = unsigned.complete(ed25519.sign(SEED, unsigned.request["hash"]))
        assert not isinstance(signed, Refusal)
        assert settlement_root(signed).refs[0].hash.hex() == row["stateInitHash"], row["case"]
        assert BINDING.bound(signed) == F["H"], row["case"]
    refused = [r for r in rows if "stateInit" in r and r not in carried]
    assert len(refused) >= 1
    for row in refused:
        assert BINDING.build(_deploying(row["stateInit"]), F["H"]) == Refusal(row["expect"]), row["case"]


# A pruned branch reads its level byte after its type byte (@ton/core 0.63.1 exoticPruned), so a cell marked exotic
# whose first byte is that type and which holds fewer than 16 bits is not read. Each bag is one such cell (d1 8: exotic,
# no references), with no index and a CRC-32C. lcp's exactTvm answers tvm/boc-malformed for the bag as a settlement and
# as a state init, and tvm/carrier-mismatch for an option whose forwardPayload is the bag, in build and in bound.
@pytest.mark.parametrize(
    "bag",
    [
        "b5ee9c724101010100030008020115dae68b",  # 8 bits: the type byte alone
        "b5ee9c724101010100040008030108e45088de",  # 12 bits
        "b5ee9c724101010100040008030101288b3aa6",  # 15 bits
    ],
)
def test_x402_exact_tvm_a_pruned_branch_cell_without_its_level_byte_is_malformed(bag: str) -> None:
    boc = base64.b64encode(bytes.fromhex(bag)).decode()
    with pytest.raises(Malformed):
        parse_boc(bytes.fromhex(bag))
    assert root_of(boc) == Refusal("tvm/boc-malformed")
    assert BINDING.bound(presented(boc)) == Refusal("tvm/boc-malformed")
    assert BINDING.build(tvm_choice(stateInit=boc), F["H"]) == Refusal("tvm/boc-malformed")
    option = {**F["placed"], "extra": {**F["placed"]["extra"], "forwardPayload": boc}}
    choice = tvm_choice(option, required={"x402Version": 2, "resource": F["resource"], "accepts": [option]})
    assert BINDING.build(choice, F["H"]) == Refusal("tvm/carrier-mismatch")
    unsigned = BINDING.build(tvm_choice(), F["H"])
    assert not isinstance(unsigned, Refusal)
    signed = unsigned.complete(ed25519.sign(SEED, unsigned.request["hash"]))
    assert not isinstance(signed, Refusal)
    assert BINDING.bound({**signed, "accepted": option}) == Refusal("tvm/carrier-mismatch")


# A pruned branch holds a level mask from 1 to 7 and a stored hash and depth for each bit the mask sets, and the
# hashes of the cells over it at each level are TON's (ton-blockchain/ton crypto/vm/cells/DataCell.cpp, CellChecker).
# The settlement carries a pruned branch of level mask 2 under two Merkle proofs; the expected hashes are TON's HASHCU
# (tvm_pruned_branch.json).
def test_x402_exact_tvm_a_pruned_branch_of_level_mask_2_is_hashed_as_ton_hashes_it() -> None:
    f = json.loads((Path(__file__).parent / "tvm_pruned_branch.json").read_text())
    assert BINDING.bound(presented(f["settlementBoc"])) == F["H"]
    request = settlement_root({"payload": {"settlementBoc": f["settlementBoc"]}}).refs[1]
    transfer = request.refs[0].refs[1].refs[0]
    assert "0x" + request.hash.hex() == f["expectRequestBodyHash"]
    assert "0x" + transfer.hash.hex() == f["expectTransferBodyHash"]


def _pruned(mask: int, count: int, depth: int = 1, refs: tuple[Cell, ...] = ()) -> Cell:
    """An exotic cell of type 1 and the mask, then count stored hashes (the k-th 32 bytes of k + 1) and count stored
    depths."""
    data = bytes([1, mask]) + b"".join(bytes([k + 1]) * 32 for k in range(count)) + depth.to_bytes(2, "big") * count
    return Cell(int.from_bytes(data, "big"), 8 * len(data), refs, True)


# TON creates a cell as ton-blockchain/ton crypto/vm/cells/DataCell.cpp's CellChecker does: a pruned branch has no
# reference, a level mask from 1 to 7 and (2 + 34 for each bit the mask sets) bytes; its hash and depth at level i are
# the stored ones of the lowest bit of the mask at or above i, and above every bit its own; a library cell is 264 bits
# with no reference; no cell is deeper than 1,024 at any level (CellTraits.h, max_depth).
def test_x402_exact_tvm_a_cell_is_created_as_ton_creates_it() -> None:
    for mask in range(1, 8):
        count = bin(mask).count("1")
        c = _pruned(mask, count)
        assert c.level_mask == mask and c.depth == 0
        for level in range(4):
            above = [bit for bit in range(level, 3) if mask >> bit & 1]
            k = bin(mask & ((1 << above[0]) - 1)).count("1") if above else count
            assert c.hashes[level] == (bytes([k + 1]) * 32 if above else c.hash), (mask, level)
    library = Cell((2 << 256) | int.from_bytes(b"\x01" * 32, "big"), 8 + 256, (), True)
    assert library.level_mask == 0
    assert _pruned(1, 1, 1024).depths[0] == 1024
    refused: dict[str, Callable[[], Cell]] = {
        "a pruned branch of level mask 0": lambda: _pruned(0, 0),
        "a pruned branch of level mask 8": lambda: _pruned(8, 1),
        "a pruned branch of level mask 2 with a hash for each level up to its own": lambda: _pruned(2, 2),
        "a pruned branch of level mask 5 with one hash": lambda: _pruned(5, 1),
        "a pruned branch of 280 bits: its type, one hash and no depth": lambda: Cell((1 << 272) | 1, 280, (), True),
        "a pruned branch with a reference": lambda: _pruned(1, 1, refs=(Builder().end(),)),
        "a pruned branch storing depth 1,025": lambda: _pruned(1, 1, 1025),
        "a library cell with a reference": lambda: Cell(library.value, 264, (Builder().end(),), True),
        "an exotic cell of type 5": lambda: Cell(5 << 256, 264, (), True),
    }
    for name, make in refused.items():
        try:
            make()
        except Malformed:
            continue
        raise AssertionError(name)


# tvm_boc.json holds bags of cells with TON's own verdict on each, from TON's deserializer run as its transaction
# emulator: parse_boc reads exactly the bags TON reads, and root_of refuses the others as tvm/boc-malformed.
def test_x402_exact_tvm_a_bag_of_cells_is_read_as_ton_deserializes_it() -> None:
    rows = json.loads((Path(__file__).parent / "tvm_boc.json").read_text())["rows"]
    assert {r["ton"] for r in rows} == {True, False}
    for row in rows:
        try:
            root: Cell | None = parse_boc(base64.b64decode(row["boc"]))
        except Malformed:
            root = None
        assert (root is not None) == row["ton"], row["case"]
        within = root is not None and root.depth <= 32
        assert isinstance(root_of(row["boc"]), Cell) if within else root_of(row["boc"]) in (
            Refusal("tvm/boc-malformed") if root is None else Refusal("tvm/boc-too-large"),
        ), row["case"]


Write = Callable[[Builder], Builder]


def _v2_request() -> Cell:
    """V2's signed W5 request, from build and complete with the vector seed."""
    unsigned = BINDING.build(tvm_choice(), F["H"])
    assert not isinstance(unsigned, Refusal)
    signed = unsigned.complete(ed25519.sign(SEED, unsigned.request["hash"]))
    assert not isinstance(signed, Refusal)
    return settlement_root(signed).refs[0]


def _message(to: str, body: Cell, /, **fields: Write) -> Cell:
    """An int_msg_info message to the raw address to, written field by field: IHR disabled, no source, a value of 0, no extra
    currency, zero fees and times, no init and the body by reference. Each keyword writes the field it names instead:
    flags (ihr_disabled, bounce, bounced), src, dest, value, extra, extra_flags, fwd_fee, times, init, body or tail,
    which writes nothing after the body."""
    address = raw_address(to)
    assert address is not None
    write: dict[str, Write] = {
        "flags": lambda b: b.bit(1).bit(0).bit(0),
        "src": lambda b: b.uint(0, 2),
        "dest": lambda b: b.uint(0b100, 3).sint(address.workchain, 8).buf(address.hash),
        "value": lambda b: b.coins(0),
        "extra": lambda b: b.bit(0),
        "extra_flags": lambda b: b.coins(0),
        "fwd_fee": lambda b: b.coins(0),
        "times": lambda b: b.uint(0, 64 + 32),
        "init": lambda b: b.bit(0),
        "body": lambda b: b.bit(1).ref(body),
        "tail": lambda b: b,
        **fields,
    }
    b = Builder().bit(0)
    for name in ("flags", "src", "dest", "value", "extra", "extra_flags", "fwd_fee", "times", "init", "body", "tail"):
        write[name](b)
    return b.end()


def _outgoing(**fields: Write) -> Cell:
    """V2's outgoing message to fixed.jettonWallet, bounceable, with V2's Jetton transfer body, written by _message."""
    transfer = _v2_request().refs[0].refs[1].refs[0]
    flags: Write = lambda b: b.bit(1).bit(1).bit(0)
    return _message(F["jettonWallet"], transfer, **{"flags": flags, **fields})


def _settlement(out: Cell | None = None, mode: int = 3, **fields: Write) -> str:
    """V2's settlement as a bag of cells: the W5 request with V2's fields and signature, whose one action sends out
    (V2's outgoing message when None) with the mode, in a message to fixed.wallet that _message writes with fields."""
    request = _v2_request()
    out = request.refs[0].refs[1] if out is None else out
    actions = Builder().ref(Builder().end()).uint(OP_SEND_MSG, 32).uint(mode, 8).ref(out).end()
    head, signature = request.value >> (request.length - 128), request.value & ((1 << 512) - 1)
    signed = Builder().uint(head, 128).bit(1).ref(actions).bit(0).uint(signature, 512).end()
    return boc_of(_message(F["wallet"], signed, **fields))


def _init_by_ref(init: Cell) -> Write:
    return lambda b: b.bit(1).bit(1).ref(init)


def _init_inline(init: Cell) -> Write:
    return lambda b: b.bit(1).bit(0).slice(init.slice())


def _extra(dictionary: Cell) -> Write:
    return lambda b: b.bit(1).ref(dictionary)


# TON validates the action that sends a message (ton-blockchain/ton crypto/block/transaction.cpp: the action list's
# t_OutListNode.validate_ref, and validate_message_relaxed_libs for its state init) as crypto/tl/tlblib.cpp's
# validate_ref_internal does: each cell ordinary and read to its end, each dictionary label at most as long as its key,
# and at most 1,024 cells read, each dictionary cell each time a path reaches it. A libraries dictionary of 9 shared
# forks is 1,023 reads with its state init, and 10 are 2,047: TON's emulator relays and sends the message with 9 and
# refuses 10, by reference or inline. lcp's exactTvm.bound answers each case below the same: H, tvm/boc-malformed for
# the settlement message and tvm/not-jetton-transfer for the outgoing one.
def test_x402_exact_tvm_a_message_s_dictionaries_are_validated_as_ton_validates_them() -> None:
    def bound(boc: str) -> Any:
        return BINDING.bound(presented(boc))

    for init in (_init_by_ref, _init_inline):
        assert bound(_settlement(init=init(_shared_libraries(9)))) == F["H"]
        assert bound(_settlement(init=init(_shared_libraries(10)))) == Refusal("tvm/boc-malformed")
    assert bound(_settlement(_outgoing(init=_init_by_ref(_shared_libraries(9))))) == F["H"]
    assert bound(_settlement(_outgoing(init=_init_by_ref(_shared_libraries(10))))) == Refusal("tvm/not-jetton-transfer")
    code, _ = _v2b_code_and_data()
    key = code.hash
    leaf = Builder().uint(0b10, 2).uint(256, 9).buf(key).bit(0).ref(code)
    library = Cell((2 << 256) | int.from_bytes(b"\x01" * 32, "big"), 8 + 256, (), True)
    refused = {
        "a libraries label of 257 bits": _state_init(Builder().uint(0b10, 2).uint(257, 9).buf(key).bit(0).bit(0).ref(code).end()),
        "a libraries label of hml_same 300": _state_init(Builder().uint(0b11, 2).bit(0).uint(300, 9).bit(0).ref(code).end()),
        "a libraries leaf with a bit after its SimpleLib": _state_init(Builder().slice(leaf.end().slice()).bit(1).end()),
        "a libraries cell that is exotic": _state_init(library),
    }
    for name, init_cell in refused.items():
        assert bound(_settlement(init=_init_by_ref(init_cell))) == Refusal("tvm/boc-malformed"), name
        assert bound(_settlement(_outgoing(init=_init_by_ref(init_cell)))) == Refusal("tvm/not-jetton-transfer"), name
    currencies = {
        "a label of 40 bits on 32-bit keys": Builder().uint(0b10, 2).uint(40, 6).uint(0, 40).uint(1, 5).uint(1, 8).end(),
        "a leaf with a bit after its amount": Builder().uint(0b10, 2).uint(32, 6).uint(7, 32).uint(1, 5).uint(1, 8).bit(1).end(),
        "an exotic dictionary cell": library,
    }
    for name, dictionary in currencies.items():
        assert bound(_settlement(extra=_extra(dictionary))) == Refusal("tvm/boc-malformed"), name
        assert bound(_settlement(_outgoing(extra=_extra(dictionary)))) == Refusal("tvm/not-jetton-transfer"), name


def _address(raw: str) -> tuple[int, int]:
    """A raw workchain:hex address's workchain, of any width, and its 256 bits."""
    workchain, hex_hash = raw.split(":")
    return int(workchain), int(hex_hash, 16)


def _anycast(b: Builder, anycast: bool) -> Builder:
    """Maybe Anycast: absent, or a rewrite prefix of depth 1."""
    return b.bit(1).uint(1, 5).bit(0) if anycast else b.bit(0)


def _std(raw: str, anycast: bool = False) -> Write:
    workchain, value = _address(raw)
    return lambda b: _anycast(b.uint(0b10, 2), anycast).sint(workchain, 8).uint(value, 256)


def _var(raw: str, length: int = 256, anycast: bool = False) -> Write:
    """addr_var of length bits: the address's bits, cut or followed by zeros."""
    workchain, value = _address(raw)
    bits = value >> (256 - length) if length <= 256 else value << (length - 256)
    return lambda b: _anycast(b.uint(0b11, 2), anycast).uint(length, 9).sint(workchain, 32).uint(bits, length)


def _on(workchain: int, raw: str) -> str:
    return f"{workchain}:{raw.split(':')[1]}"


# A library cell (exotic type 2 and a 256-bit hash), and a HashmapE 32 (VarUInteger 32) of one entry: key 1, value 5.
_LIBRARY = Cell((2 << 256) | int.from_bytes(b"\x01" * 32, "big"), 8 + 256, (), True)
_ONE_CURRENCY = Builder().uint(0b10, 2).uint(32, 6).uint(1, 32).uint(1, 5).uint(5, 8).end()


# A message is read as TON's action phase sends it (ton-blockchain/ton crypto/block/transaction.cpp,
# try_action_send_msg, at mainnet's configuration as @ton/sandbox 0.45.0 ships it): the relayer's sends the settlement
# message, and the W5 wallet's the outgoing one. Each case is V2's settlement with one field of one message written
# bit by bit. A form TON refuses to send is tvm/boc-malformed on the settlement message and tvm/not-jetton-transfer on
# the outgoing one, and a form TON sends binds H. TON's transaction emulator and lcp's exactTvm.bound give each case
# the same answer; the number after a case is the action phase's result code.
def test_x402_exact_tvm_a_message_is_read_as_ton_s_action_phase_sends_it() -> None:
    wallet, jetton, other = F["wallet"], F["jettonWallet"], f"0:{'12' * 32}"
    tail: Write = lambda b: b.bit(1)
    tail_ref: Write = lambda b: b.ref(Builder().end())
    library: Write = lambda b: b.bit(1).ref(_LIBRARY)
    extra = _extra(_ONE_CURRENCY)
    flags_4: Write = lambda b: b.coins(4)
    flags_3: Write = lambda b: b.coins(3)
    sends = {
        "the settlement written field by field": _settlement(),
        "the settlement's src, another account's addr_std (TON sends it when that account relays it)": _settlement(src=_std(other)),
        "the settlement's dest, an addr_var of 256 bits on workchain 0": _settlement(dest=_var(wallet)),
        "the settlement's dest on the masterchain": _settlement(dest=_std(_on(-1, wallet))),
        "the settlement's extra_flags of 3": _settlement(extra_flags=flags_3),
        "the outgoing src, the W5 wallet's own addr_std": _settlement(_outgoing(src=_std(wallet))),
        "the outgoing dest, an addr_var of 256 bits on workchain 0": _settlement(_outgoing(dest=_var(jetton))),
    }
    for name, boc in sends.items():
        assert BINDING.bound(presented(boc)) == F["H"], name
    malformed, not_transfer = Refusal("tvm/boc-malformed"), Refusal("tvm/not-jetton-transfer")
    refused = {
        "the settlement's src, an addr_extern (35)": (_settlement(src=lambda b: b.uint(1, 2).uint(8, 9).uint(0xFF, 8)), malformed),
        "the settlement's src, an addr_var (35)": (_settlement(src=_var(other)), malformed),
        "the settlement's src, an addr_std with anycast (35)": (_settlement(src=_std(other, True)), malformed),
        "the settlement's src, an addr_std on workchain 1 (35)": (_settlement(src=_std(_on(1, other))), malformed),
        "the settlement's dest, an addr_var of 256 bits with anycast (36)": (_settlement(dest=_var(wallet, 256, True)), malformed),
        "the settlement's dest, an addr_var of 255 bits (36)": (_settlement(dest=_var(wallet, 255)), malformed),
        "the settlement's dest, an addr_var on workchain 128 (36)": (_settlement(dest=_var(_on(128, wallet))), malformed),
        "the settlement's dest, an addr_std on workchain 1 (36)": (_settlement(dest=_std(_on(1, wallet))), malformed),
        "the settlement's dest, an addr_std with anycast (36)": (_settlement(dest=_std(wallet, True)), malformed),
        "the settlement's extra currencies, one entry (44)": (_settlement(extra=extra), malformed),
        "the settlement's extra_flags of 4 (45)": (_settlement(extra_flags=flags_4), malformed),
        "the settlement's body reference, then one bit": (_settlement(tail=tail), malformed),
        "the settlement's body reference, then a reference": (_settlement(tail=tail_ref), malformed),
        "the settlement's body reference, a library cell (34)": (_settlement(body=library), malformed),
        "the outgoing src, another account's addr_std (35)": (_settlement(_outgoing(src=_std(other))), not_transfer),
        "the outgoing src, the W5 wallet's address as an addr_var (35)": (_settlement(_outgoing(src=_var(wallet))), not_transfer),
        "the outgoing dest, an addr_std with anycast (36)": (_settlement(_outgoing(dest=_std(jetton, True))), not_transfer),
        "the outgoing dest, an addr_std on workchain 1 (36)": (_settlement(_outgoing(dest=_std(_on(1, jetton)))), not_transfer),
        "the outgoing dest, an addr_var of 264 bits (36)": (_settlement(_outgoing(dest=_var(jetton, 264))), not_transfer),
        "the outgoing extra currencies, one entry (44)": (_settlement(_outgoing(extra=extra)), not_transfer),
        "the outgoing extra_flags of 4 (45)": (_settlement(_outgoing(extra_flags=flags_4)), not_transfer),
        "the outgoing body reference, then one bit": (_settlement(_outgoing(tail=tail)), not_transfer),
        "the outgoing body reference, then a reference": (_settlement(_outgoing(tail=tail_ref)), not_transfer),
        "the outgoing body reference, a library cell (34)": (_settlement(_outgoing(body=library)), not_transfer),
    }
    for name, (boc, expect) in refused.items():
        assert BINDING.bound(presented(boc)) == expect, name


def _wide(value: int, length: int) -> Write:
    """A VarUInteger 16 whose value is written in length bytes, the leading ones zero."""
    return lambda b: b.uint(length, 4).uint(value, 8 * length)


# TON's action phase validates a sent message's value, and from global version 12 its extra_flags, each as a
# VarUInteger 16 in its shortest form: a length whose first byte is zero is refused (ton-blockchain/ton
# crypto/block/block-parse.cpp, VarUInteger::validate_skip; crypto/block/transaction.cpp, try_action_send_msg), while
# fwd_fee is not read from global version 8. TON's transaction emulator and lcp's exactTvm.bound give each case the
# same answer; the number after a case is the action phase's result code, and under the W5 action's mode 3 an outgoing
# message TON refuses is skipped.
def test_x402_exact_tvm_a_message_s_value_and_extra_flags_are_read_in_their_shortest_form() -> None:
    attach = int(F["attachNanotons"])
    assert BINDING.bound(presented(_settlement(fwd_fee=_wide(0, 1)))) == F["H"]
    assert BINDING.bound(presented(_settlement(_outgoing(fwd_fee=_wide(0, 1))))) == F["H"]
    assert BINDING.bound(presented(_settlement(_outgoing(value=_wide(attach, 4))))) == F["H"]
    malformed, not_transfer = Refusal("tvm/boc-malformed"), Refusal("tvm/not-jetton-transfer")
    refused = {
        "the settlement's value of 0 in one byte (34)": (_settlement(value=_wide(0, 1)), malformed),
        "the settlement's extra_flags of 0 in one byte (45)": (_settlement(extra_flags=_wide(0, 1)), malformed),
        "the settlement's extra_flags of 3 in two bytes (45)": (_settlement(extra_flags=_wide(3, 2)), malformed),
        "the outgoing value with a leading zero byte (34)": (_settlement(_outgoing(value=_wide(attach, 8))), not_transfer),
        "the outgoing extra_flags of 0 in one byte (45)": (_settlement(_outgoing(extra_flags=_wide(0, 1))), not_transfer),
    }
    for name, (boc, expect) in refused.items():
        assert BINDING.bound(presented(boc)) == expect, name


@pytest.mark.parametrize("row", V["V5"]["sendModes"], ids=lambda r: f"mode {r['mode']}")
def test_x402_exact_tvm_v5_send_modes(row: dict[str, Any]) -> None:
    """V2's settlement with its one action's send mode changed, the request left as signed: the mode the row names is
    the one the action holds, and bound gives H for 1 and 3 and tvm/actions for every other."""
    actions = parse_boc(base64.b64decode(row["settlementBoc"])).refs[0].refs[0]
    s = actions.slice()
    assert s.uint(32) == OP_SEND_MSG and s.uint(8) == row["mode"]
    want = V["V3"]["expectBound"] if row["expect"] == "bound" else Refusal(row["expect"])
    assert BINDING.bound(presented(row["settlementBoc"])) == want


@pytest.mark.parametrize("row", V["V5"]["cap"], ids=lambda r: f"{r['attachNanotons']} over {r.get('forwardTonAmount', '0')}")
def test_x402_exact_tvm_v5_the_attached_value_is_capped_as_the_stock_settler_caps_it(row: dict[str, Any]) -> None:
    option = F["placed"]
    if "forwardTonAmount" in row:
        option = {**option, "extra": {**option["extra"], "forwardTonAmount": row["forwardTonAmount"]}}
    unsigned = BINDING.build(tvm_choice(option, attachNanotons=int(row["attachNanotons"])), F["H"])
    if row["expect"] != "built":
        assert unsigned == Refusal(row["expect"])
        return
    assert not isinstance(unsigned, Refusal), unsigned
    if "expectRequestHash" in row:
        assert unsigned.request["hash"].hex() == row["expectRequestHash"]


def test_x402_exact_tvm_v6_the_stock_clients_payment_is_bound_and_laid_out_as_the_scheme_writes_it() -> None:
    v6 = V["V6"]
    assert BINDING.bound(v6["presented"]) == v6["expectBound"]
    layout = v6["expectLayout"]
    root = parse_boc(base64.b64decode(v6["presented"]["payload"]["settlementBoc"]))
    settlement = message_of(root, None, MAINNET)
    assert settlement is not None and settlement.bounce is layout["settlementBounce"]
    request = root.refs[-1] if layout["requestByReference"] else root
    actions = request.refs[0]
    s = actions.slice()
    assert s.uint(32) == OP_SEND_MSG and s.uint(8) == layout["sendMode"]
    out = message_of(actions.refs[1], settlement.dest, MAINNET)
    assert out is not None and out.bounce is layout["outBounce"]


def _signed() -> dict[str, Any]:
    """V2's payment, from build and complete with the vector seed."""
    unsigned = BINDING.build(tvm_choice(), F["H"])
    assert not isinstance(unsigned, Refusal)
    signed = unsigned.complete(ed25519.sign(SEED, unsigned.request["hash"]))
    assert isinstance(signed, dict)
    return signed


def _offered(option: dict[str, Any]) -> dict[str, Any]:
    return tvm_choice(option, required={"x402Version": 2, "resource": F["resource"], "accepts": [option]})


# The pairing serves the two networks x402's TON scheme names, tvm:-239 (mainnet) and tvm:-3 (testnet), and reads
# each message at the configuration held for the network. lcp's exactTvm answers each case the same: any other tvm:
# network is tvm/network-malformed, so read finds no payable option, and a tvm:-3 option builds V2's request and binds
# H, with the carrier tvm:-239 gives.
def test_x402_exact_tvm_the_option_s_network_is_one_of_the_two_the_pairing_serves() -> None:
    signed = _signed()
    boc = signed["payload"]["settlementBoc"]
    for network in ("tvm:-1", "tvm:0", "tvm:698", "tvm:-2390"):
        option = {**F["placed"], "network": network}
        assert BINDING.build(_offered(option), F["H"]) == Refusal("tvm/network-malformed"), network
        assert BINDING.bound({**signed, "accepted": option}) == Refusal("tvm/network-malformed"), network
        assert BINDING.read({**TVM.doc, "accepts": [option]}) == Refusal("x402/no-payable-option"), network
    for given in ("tvm:-1", "tvm:0", "tvm:698", "tvm:-2390", "eip155:1", None):
        assert tvm_carrier(boc, given) == Refusal("tvm/network-malformed"), given
    testnet = {**F["placed"], "network": "tvm:-3"}
    unsigned = BINDING.build(_offered(testnet), F["H"])
    assert not isinstance(unsigned, Refusal) and unsigned.request["hash"].hex() == V["V2"]["expectRequestHash"]
    assert BINDING.bound({**signed, "accepted": testnet}) == F["H"]
    comment = lcp_comment(F["H"])
    assert isinstance(comment, Cell)
    for network in ("tvm:-239", "tvm:-3"):
        carried = tvm_carrier(boc, network)
        assert isinstance(carried, tuple) and carried[0] == F["H"] and carried[1].equals(comment), network


# The agreedRefusals option rows whose network is tvm: and a global id other than the two the pairing serves.
def test_x402_exact_tvm_agreed_refusals_of_networks_the_pairing_does_not_serve() -> None:
    def other(option: Any) -> bool:
        network = option.get("network") if isinstance(option, dict) else None
        return isinstance(network, str) and re.fullmatch(r"tvm:-?[0-9]+", network) is not None and network not in ("tvm:-239", "tvm:-3")

    rows = [r for r in V["agreedRefusals"]["rows"] if other(r.get("option"))]
    assert len(rows) >= 1
    signed = _signed()
    for row in rows:
        assert BINDING.build(_offered(row["option"]), F["H"]) == Refusal(row["expect"]), row["case"]
        assert BINDING.bound({**signed, "accepted": row["option"]}) == Refusal(row["expect"]), row["case"]


def _proofs(c: Cell, levels: int) -> Cell:
    """The cell under levels Merkle proofs (exotic type 3: the child's level-0 hash and depth)."""
    for _ in range(levels):
        c = Cell((3 << 272) | (int.from_bytes(c.hashes[0], "big") << 16) | c.depths[0], 280, (c,), True)
    return c


# TON refuses to send a message whose init and body nest Merkle proofs or updates three deep
# (ton-blockchain/ton crypto/block/transaction.h, max_allowed_merkle_depth; result 40), counted along every path from
# the settlement message, the outgoing message under its body included. TON's emulator and lcp's exactTvm.bound send
# and bind two levels, in the settlement's init and in the outgoing message's, and refuse three in either.
def test_x402_exact_tvm_a_message_nests_at_most_two_merkle_levels() -> None:
    code, data = _v2b_code_and_data()

    def init(levels: int) -> Cell:
        return Builder().bit(0).bit(0).maybe_ref(_proofs(code, levels)).maybe_ref(data).bit(0).end()

    def settlement(c: Cell) -> str:
        return _settlement(init=_init_by_ref(c))

    def outgoing(c: Cell) -> str:
        return _settlement(_outgoing(init=_init_by_ref(c)))

    for placed in (settlement, outgoing):
        assert BINDING.bound(presented(placed(init(2)))) == F["H"]
        assert BINDING.bound(presented(placed(init(3)))) == Refusal("tvm/boc-malformed")


def _with_code(code: Cell, prefix: int | None = None) -> Cell:
    """V2b's data under the given code, with no libraries, and a fixed_prefix_length when prefix is given."""
    _, data = _v2b_code_and_data()
    fixed = Builder().bit(0) if prefix is None else Builder().bit(1).uint(prefix, 5)
    return fixed.bit(0).maybe_ref(code).maybe_ref(data).bit(0).end()


# From global version 10, TON deploys no account whose state init's fixed_prefix_length is above ConfigParam 43's
# max_acc_fixed_prefix_length, 8 in the mainnet configuration @ton/sandbox 0.45.0 ships (ton-blockchain/ton
# crypto/block/transaction.cpp, prepare_compute_phase), and its action phase sends no message nesting three Merkle
# levels. TON's emulator deploys W5 from a fixed prefix of 8 and skips the compute phase at 9. lcp's build answers each
# case so, and its bound binds a settlement carrying the prefix of 9, since whether the wallet deploys is chain state.
def test_x402_exact_tvm_build_takes_a_fixed_prefix_of_at_most_8_and_two_merkle_levels() -> None:
    code, _ = _v2b_code_and_data()
    for prefix in (None, 1, 8):
        assert _carried(_with_code(code, prefix)), prefix
    for prefix in (9, 30, 31):
        built = BINDING.build(_deploying(_with_code(code, prefix)), F["H"])
        assert built == Refusal("x402/option-malformed"), prefix
    assert BINDING.bound(presented(_settlement(init=_init_by_ref(_with_code(code, 9))))) == F["H"]
    assert _carried(_with_code(_proofs(code, 2)))
    assert BINDING.build(_deploying(_with_code(_proofs(code, 3))), F["H"]) == Refusal("x402/option-malformed")


def _canonical(boc: object) -> bool:
    try:
        return isinstance(boc, str) and base64.b64encode(base64.b64decode(boc, validate=True)).decode() == boc
    except ValueError:
        return False


# The agreedRefusals rows whose settlement bag TON reads and whose settlement message TON's action phase refuses to
# send, or whose bag TON's deserialization refuses: each row's bytes are TON's own emulator's verdict.
def test_x402_exact_tvm_agreed_refusals_of_settlements_ton_refuses() -> None:
    rows = [r for r in V["agreedRefusals"]["rows"] if _canonical(r.get("settlementBoc")) and r["expect"] == "tvm/boc-malformed"]
    assert len(rows) >= 1
    for row in rows:
        assert BINDING.bound(presented(row["settlementBoc"])) == Refusal(row["expect"]), row["case"]


# The agreedRefusals rows whose outgoing message, the W5 request's one action, TON's action phase does not send.
def test_x402_exact_tvm_agreed_refusals_of_outgoing_messages_ton_does_not_send() -> None:
    rows = [r for r in V["agreedRefusals"]["rows"] if "settlementBoc" in r and r["expect"] == "tvm/not-jetton-transfer"]
    assert len(rows) >= 1
    for row in rows:
        assert BINDING.bound(presented(row["settlementBoc"])) == Refusal(row["expect"]), row["case"]


def _w5(signed_part: Callable[[Builder, Cell], Builder], head_bits: int = 128) -> str:
    """V2's settlement whose W5 request is the first head_bits bits of V2's op, wallet id, valid_until and seqno,
    then what signed_part writes, given V2's action list, then V2's 512-bit signature."""
    request = _v2_request()
    head, signature = request.value >> (request.length - 128), request.value & ((1 << 512) - 1)
    b = signed_part(Builder().uint(head >> (128 - head_bits), head_bits), request.refs[0])
    return boc_of(_message(F["wallet"], b.uint(signature, 512).end()))


# W5 runs a request from an internal message as its internal_signed path reads it (ton-blockchain/wallet-contract-v5
# contracts/wallet_v5.fc, recv_internal, process_signed_request and process_actions): a body of at least 640 bits, the
# signature its last 512 bits, and the signed part the rest with all its references, from which it reads the wallet
# id, valid_until, seqno, the action list's Maybe ^Cell and has_other_actions, and nothing after has_other_actions 0.
# TON's emulator sends the Jetton transfer for each request that binds below and nothing for the others, and lcp's
# exactTvm.bound answers each case the same.
def test_x402_exact_tvm_the_w5_request_is_read_as_w5_reads_it() -> None:
    sends: dict[str, Callable[[Builder, Cell], Builder]] = {
        "V2's request": lambda b, a: b.bit(1).ref(a).bit(0),
        "one bit after has_other_actions 0": lambda b, a: b.bit(1).ref(a).bit(0).bit(1),
        "64 bits after has_other_actions 0": lambda b, a: b.bit(1).ref(a).bit(0).uint(0, 64),
        "an empty cell's reference after the action list": lambda b, a: b.bit(1).ref(a).bit(0).ref(Builder().end()),
        "a library cell's reference after the action list": lambda b, a: b.bit(1).ref(a).bit(0).ref(_LIBRARY),
    }
    for name, write in sends.items():
        assert BINDING.bound(presented(_w5(write))) == F["H"], name
    refused = {
        "a body of 639 bits": (_w5(lambda b, a: b, 127), "tvm/not-w5-signed"),
        "a signed part that ends after the seqno": (_w5(lambda b, a: b), "tvm/not-w5-signed"),
        "the action list's Maybe bit set with no reference": (_w5(lambda b, a: b.bit(1).bit(0)), "tvm/not-w5-signed"),
        "no has_other_actions bit": (_w5(lambda b, a: b.bit(1).ref(a)), "tvm/not-w5-signed"),
        "no action list and no has_other_actions bit": (_w5(lambda b, a: b.bit(0)), "tvm/not-w5-signed"),
        "no action list": (_w5(lambda b, a: b.bit(0).bit(0)), "tvm/actions"),
        "has_other_actions 1": (_w5(lambda b, a: b.bit(1).ref(a).bit(1)), "tvm/actions"),
    }
    for name, (boc, code) in refused.items():
        assert BINDING.bound(presented(boc)) == Refusal(code), name


# TON deploys an account from a message's state init only when the init's representation hash is the account's
# address, its first fixed_prefix_length bits aside, whatever the workchain (ton-blockchain/ton
# crypto/block/transaction.cpp, check_in_msg_state_hash). lcp's build answers each case so, and its bound reads a
# settlement whose state init does not hash to its destination, since whether the wallet deploys is chain state.
def test_x402_exact_tvm_build_takes_a_state_init_that_hashes_to_the_wallet() -> None:
    code, _ = _v2b_code_and_data()

    def flipped(init: Cell, bit: int, workchain: int = 0) -> str:
        return f"{workchain}:{(int.from_bytes(init.hash, 'big') ^ (1 << (255 - bit))).to_bytes(32, 'big').hex()}"

    v2b = root_of(W["stateInit"])
    assert isinstance(v2b, Cell) and W["wallet"] == f"0:{v2b.hash.hex()}" and F["wallet"] != W["wallet"]
    assert BINDING.build(tvm_choice(stateInit=W["stateInit"]), F["H"]) == Refusal("x402/option-malformed")
    assert not isinstance(BINDING.build(tvm_choice(wallet=f"-1:{v2b.hash.hex()}", stateInit=W["stateInit"]), F["H"]), Refusal)
    assert BINDING.build(tvm_choice(wallet=flipped(v2b, 0), stateInit=W["stateInit"]), F["H"]) == Refusal("x402/option-malformed")
    prefixed = _with_code(code, 8)
    for bit in range(8):
        assert not isinstance(BINDING.build(tvm_choice(wallet=flipped(prefixed, bit), stateInit=boc_of(prefixed)), F["H"]), Refusal)
    for bit in (8, 255):
        built = BINDING.build(tvm_choice(wallet=flipped(prefixed, bit), stateInit=boc_of(prefixed)), F["H"])
        assert built == Refusal("x402/option-malformed"), bit
    assert BINDING.bound(presented(_settlement(init=_init_by_ref(v2b)))) == F["H"]


# The agreedRefusals rows whose settlement message, carrying the wallet's state init by reference, holds a W5 request
# W5 does not run as a signed request, or whose action list W5 does not take.
def test_x402_exact_tvm_agreed_refusals_of_w5_requests() -> None:
    def with_init(boc: str) -> bool:
        return len(parse_boc(base64.b64decode(boc)).refs) == 2

    rows = [
        r
        for r in V["agreedRefusals"]["rows"]
        if r["expect"] in ("tvm/not-w5-signed", "tvm/actions") and "settlementBoc" in r and with_init(r["settlementBoc"])
    ]
    assert len(rows) >= 1
    for row in rows:
        assert BINDING.bound(presented(row["settlementBoc"])) == Refusal(row["expect"]), row["case"]


# V3b: W5 requests carrying bits or references after has_other_actions 0, which W5 does not read and sends from.
def test_x402_exact_tvm_v3b_a_w5_request_binds_with_what_w5_does_not_read() -> None:
    rows = V.get("V3b", {}).get("rows", [])
    assert len(rows) >= 1
    for row in rows:
        assert BINDING.bound(presented(row["settlementBoc"])) == row["expectBound"], row["case"]


# ── the order of the checks: one fault, one code ─────────────────────────────────────────────────────────────────

# A bag whose bytes TON's layout reads and whose one cell names itself as its reference, which TON's deserialization
# refuses (crypto/vm/boc.cpp: a reference must name a later cell): the generic magic, one-byte references and offsets,
# one cell, one root, none absent, 3 data bytes, root 0, then the cell: one reference, no data, reference 0.
SELF_REFERENCE = base64.b64encode(bytes.fromhex("b5ee9c72" "01" "01" "01" "01" "00" "03" "00" "010000")).decode("ascii")


def with_forward_payload(value: Any) -> dict[str, Any]:
    """The placed option with its extra.forwardPayload set to value, or left out when value is Ellipsis."""
    extra = {k: v for k, v in F["placed"]["extra"].items() if k != "forwardPayload"}
    return {**F["placed"], "extra": extra if value is ... else {**extra, "forwardPayload": value}}


def test_x402_exact_tvm_build_reads_bytes_before_cells() -> None:
    """build checks every input's own form before a bag's cells (@integraledger/lcp 0.4.1's x402/exact/tvm build):
    the choice's members and a state init's bytes before the document, then the forward payload's bytes, the wallets'
    workchains, valid_until and the attached value, then the forward payload's cells and the state init's cells. Each
    choice holds two faults and is refused with the code of the one checked first."""
    assert parse_boc_refused(SELF_REFERENCE)
    other = boc_of(lcp_comment("0x" + "11" * 32))  # type: ignore[arg-type]
    workchain_1 = "1" + F["wallet"][F["wallet"].index(":") :]
    rows: list[tuple[dict[str, Any], str]] = [
        (tvm_choice(with_forward_payload(other)), "tvm/carrier-mismatch"),
        (tvm_choice(with_forward_payload(other), wallet=workchain_1), "x402/option-malformed"),
        (tvm_choice(with_forward_payload(""), stateInit="AA=A"), "tvm/boc-malformed"),
        (tvm_choice(wallet=workchain_1, stateInit="AA=A"), "tvm/boc-malformed"),
        (tvm_choice(stateInit=SELF_REFERENCE), "tvm/boc-malformed"),
        (tvm_choice(stateInit=SELF_REFERENCE, attachNanotons=0), "tvm/value-too-low"),
        (tvm_choice(with_forward_payload(other), stateInit=SELF_REFERENCE), "tvm/carrier-mismatch"),
    ]
    for choice, code in rows:
        assert BINDING.build(choice, F["H"]) == Refusal(code), (code, choice)


def parse_boc_refused(boc: str) -> bool:
    try:
        parse_boc(base64.b64decode(boc))
    except Malformed:
        return True
    return False


def test_x402_exact_tvm_bound_reads_bytes_before_cells() -> None:
    """bound checks the settlement's bytes, then the forward payload's bytes, before either bag's cells
    (@integraledger/lcp 0.4.1's x402/exact/tvm bound): under an option with no forward payload, V1's comment bag,
    whose bytes TON reads but which is no message, is tvm/carrier-mismatch, and a settlement that is not base64
    tvm/boc-malformed."""
    comment_bag = V["V1"]["expectBoc"]
    no_payload = with_forward_payload(...)
    assert BINDING.bound(presented(comment_bag)) == Refusal("tvm/boc-malformed")
    assert BINDING.bound(presented(comment_bag, no_payload)) == Refusal("tvm/carrier-mismatch")
    assert BINDING.bound(presented("AA=A", no_payload)) == Refusal("tvm/boc-malformed")
