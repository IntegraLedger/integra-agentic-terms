"""The buyer pieces of mpp/charge/tempo/split-memo and mpp/charge/tempo/split-memo/push, over the protocol package's
mpp-charge-tempo-split-memo.json, as tempo.test.ts runs them. The buyer's stock MPP client builds and signs the Tempo
transaction from the placed challenge, so nothing is handed to the signer: confirmed over each form's placed challenge,
the build gives no request and the payment nothing signed. The payments are the file's: the Authorization header the
stock mppx 0.17.6 client returned for each placed challenge (pull with the fee paid for the payer, in a 0x78 envelope;
pull with the payer paying it, in a 0x76 envelope; push, which the client broadcast and names by its hash), and, for
push, the read of the named transaction (fetched) its server holds. check gives the file's expect.bound for each; the
push payment is read with that read as the landed receipt the caller's own reader read, and without it the push
payment is not yet bound. The account is each file's B2 row's.

mpp/session/tempo's opening, a tempo-call request, is shown from mpp-session-tempo.json's L1, a live open on Tempo
Moderato recorded with its receipt: the request is the call its signed bytes make, and every member the summary shows
is the receipt's own: the token's Transfer of the deposit from the payer to the escrow, and the escrow's ChannelOpened
(topics: event, channel id, payer, payee; data: operator, token, authorizedSigner, salt, expiring nonce hash,
deposit)."""

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest
from breadth import ABC, Pairing, confirms_only, never
from eth_account import Account
from eth_utils.crypto import keccak
from support import load

from integraledger_terms import MPP_CHARGE_TEMPO_SPLIT_MEMO, MPP_CHARGE_TEMPO_SPLIT_MEMO_PUSH, Checked, Declined, check
from integraledger_terms._summary import Opened, summary_of
from integraledger_terms._types import Payee, Refusal, Summary, Validity
from integraledger_terms.bindings._mpp import Held
from integraledger_terms.bindings._rlp import rlp_bytes, rlp_decode, rlp_list, rlp_uint_bytes
from integraledger_terms.bindings._tempo import TempoTx, decode_tempo_tx

A = b'{"atr":"A"}'

V = load("mpp-charge-tempo-split-memo.json")
FORMS = [("pullSponsored", MPP_CHARGE_TEMPO_SPLIT_MEMO), ("pullPayerPays", MPP_CHARGE_TEMPO_SPLIT_MEMO), ("push", MPP_CHARGE_TEMPO_SPLIT_MEMO_PUSH)]


def credential_of(authorization: str) -> Any:
    """The credential an Authorization header value carries: the base64url JSON after "Payment "."""
    scheme, value = authorization.split(" ")
    assert scheme == "Payment"
    return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))


def account_of(pairing: str) -> str:
    rows = [r for r in V["buyer"]["rows"] if r["pairing"] == pairing and r["name"] == "B2"]
    assert len(rows) == 1, pairing
    account: str = rows[0]["input"]["account"]
    return account


@pytest.mark.parametrize(("name", "binding"), FORMS, ids=[n for n, _ in FORMS])
def test_confirm_only_nothing_is_handed_to_the_signer(name: str, binding: Any) -> None:
    v = V[name]
    assert binding.id == v["pairing"]
    confirmed = confirms_only(Pairing(binding=binding, doc=[copy.deepcopy(v["placed"])], account=account_of(v["pairing"]), answer=never))
    assert confirmed.chosen.pairing == v["pairing"]


@pytest.mark.parametrize(("name", "binding"), FORMS, ids=[n for n, _ in FORMS])
def test_check_reads_the_bound_hash_from_the_stock_clients_payment(name: str, binding: Any) -> None:
    v = V[name]
    credential = credential_of(v["authorization"])
    assert credential["challenge"] == v["placed"]
    assert check(ABC, copy.deepcopy(credential), binding, v.get("fetched")) == Checked(h=v["expect"]["bound"])
    if "fetched" in v:
        # The push payment moved before it was presented: until the caller's reader has read the named transaction,
        # nothing it holds carries H.
        out = check(ABC, copy.deepcopy(credential), binding)
        assert isinstance(out, Declined) and out.code == "signed-not-bound", out


def test_the_tempo_call_summary_of_l1_is_its_receipts() -> None:
    l1 = load("mpp-session-tempo.json")["L1"]
    tx = decode_tempo_tx(bytes.fromhex(l1["raw"][2:]))
    assert isinstance(tx, TempoTx) and len(tx.calls) == 1, tx
    call = tx.calls[0]
    request = {
        "kind": "tempo-call",
        "chainId": tx.chain_id,
        "call": {"to": call.to, "data": "0x" + call.input.hex()},
        "validBefore": tx.valid_before,
        "broadcast": False,
    }
    transfer, opened = l1["receipt"]["logs"][:2]

    def address(w: str) -> str:
        return "0x" + w[-40:]

    def word(i: int) -> str:
        data: str = opened["data"][2:]
        return data[64 * i : 64 * i + 64]

    assert [address(t) for t in transfer["topics"][1:]] == [l1["sender"], opened["address"]]
    deposit = str(int(transfer["data"], 16))
    assert (int(word(0), 16), address(word(1))) == (0, transfer["address"])
    assert summary_of("mpp/session/tempo", request, A) == Summary(
        payees=(Payee(account=address(opened["topics"][3]), amount=deposit),),
        asset=transfer["address"],
        network="eip155:42431",
        validity=Validity(not_before=None, not_after=str(tx.valid_before), unit="seconds"),
        deposit=str(int(word(5), 16)),
        grant={"escrow": opened["address"], "authorizedSigner": address(word(2))},
        atr=A,
    )


def test_the_tempo_call_summary_of_l2_shows_the_approve_before_the_v1_open() -> None:
    """L2, a live v1 open on the escrow fixed.escrowV1: the sender signed the token's approve(escrow, deposit), then the
    escrow's open. The summary's allowance is the receipt's Approval (owner, spender; value), its payee, deposit, token
    and signer the escrow's ChannelOpened (topics: event, channel id, payer, payee; data: token, authorizedSigner, salt,
    deposit). An approve to another spender, or for one more than the deposit, has no summary. As tempo.test.ts."""
    l2 = load("mpp-session-tempo.json")["L2"]
    tx = decode_tempo_tx(bytes.fromhex(l2["raw"][2:]))
    assert isinstance(tx, TempoTx) and len(tx.calls) == 2, tx
    approve, open_ = tx.calls
    request = {
        "kind": "tempo-call",
        "chainId": tx.chain_id,
        "approve": {"to": approve.to, "data": "0x" + approve.input.hex()},
        "call": {"to": open_.to, "data": "0x" + open_.input.hex()},
        "validBefore": tx.valid_before,
        "broadcast": False,
    }
    approval, _, opened = l2["receipt"]["logs"][:3]

    def address(w: str) -> str:
        return "0x" + w[-40:]

    def word(i: int) -> str:
        data: str = opened["data"][2:]
        return data[64 * i : 64 * i + 64]

    deposit = str(int(word(3), 16))
    allowance = {"token": approval["address"], "spender": address(approval["topics"][2]), "amount": str(int(approval["data"], 16))}
    assert summary_of("mpp/session/tempo", request, A) == Summary(
        payees=(Payee(account=address(opened["topics"][3]), amount=deposit),),
        asset=address(word(0)),
        network="eip155:42431",
        validity=Validity(not_before=None, not_after=str(tx.valid_before), unit="seconds"),
        deposit=deposit,
        grant={"escrow": opened["address"], "authorizedSigner": address(word(1)), "approve": allowance},
        atr=A,
    )
    data = "0x" + approve.input.hex()
    other = {**request, "approve": {"to": approve.to, "data": data[:34] + "11" * 20 + data[74:]}}
    more = {**request, "approve": {"to": approve.to, "data": data[:74] + format(int(deposit) + 1, "064x")}}
    assert summary_of("mpp/session/tempo", other, A) is None
    assert summary_of("mpp/session/tempo", more, A) is None


# mpp/session/tempo's voucher, shown from the opening the gate hands its summary with the signer's account: L1's live v2
# open, whose receipt's ChannelOpened names the channel id (topic 1) the protocol package's tempoChannelId gives over the
# opening's call, L1's recorded sender and the expiring nonce hash of L1's signed bytes; and TS5's v1 opening on the
# earlier escrow, with TS2's validBefore, whose channel id TS5 holds for fixed.payer. The voucher is the one the build
# hands after an opening, cumulativeAmount 0, under the escrow's voucher domain as TS4 and TS5 name each. A voucher
# naming another channel, TS3's, has no summary.
T = load("mpp-session-tempo.json")


def _voucher(name: str, width: str, escrow: str, channel: str) -> dict[str, Any]:
    return {
        "kind": "eip712",
        "typedData": {
            "domain": {"name": name, "version": "1", "chainId": 42431, "verifyingContract": escrow},
            "primaryType": "Voucher",
            "types": {"Voucher": [{"name": "channelId", "type": "bytes32"}, {"name": "cumulativeAmount", "type": width}]},
            "message": {"channelId": channel, "cumulativeAmount": 0},
        },
    }


def _opened_by(request: dict[str, Any], signature: str) -> Opened:
    shown = summary_of("mpp/session/tempo", request, A)
    assert shown is not None
    return Opened(request=request, summary=shown, signature=signature)


def _shown_for(o: Opened) -> Summary:
    """What the voucher's summary shows: the opening's payee, asset, network and validity, with amount 0."""
    s = o.summary
    return Summary(amount="0", payees=(Payee(account=s.payees[0].account, amount="0"),), asset=s.asset, network=s.network, validity=s.validity, atr=A)  # fmt: skip


def test_the_voucher_on_l1s_channel_shows_l1s_payee_token_and_network() -> None:
    l1 = T["L1"]
    tx = decode_tempo_tx(bytes.fromhex(l1["raw"][2:]))
    assert isinstance(tx, TempoTx)
    call = tx.calls[0]
    assert call.to is not None
    request = {"kind": "tempo-call", "chainId": tx.chain_id, "call": {"to": call.to, "data": "0x" + call.input.hex()}, "validBefore": tx.valid_before, "broadcast": False}  # fmt: skip
    opened = _opened_by(request, l1["raw"])
    channel = l1["receipt"]["logs"][1]["topics"][1]
    assert (channel[:10], channel[-8:]) == (l1["expectChannelId"]["prefix"], l1["expectChannelId"]["suffix"])
    account = f"eip155:42431:{l1['sender']}"
    voucher = _voucher("TIP20 Channel Reserve", "uint96", call.to, channel)
    assert summary_of("mpp/session/tempo", voucher, A, None, opened, account) == _shown_for(opened)
    other = _voucher("TIP20 Channel Reserve", "uint96", call.to, T["TS3"]["expectChannelId"])
    assert summary_of("mpp/session/tempo", other, A, None, opened, account) is None


def test_the_voucher_on_ts5s_channel_shows_the_v1_openings_payee_token_and_network() -> None:
    f = T["fixed"]
    request = {"kind": "tempo-call", "chainId": f["chainId"], "call": {"to": f["escrowV1"], "data": T["TS5"]["expectOpenCalldata"]}, "validBefore": 1790000060, "broadcast": False}  # fmt: skip
    opened = _opened_by(request, "0x00")
    voucher = _voucher("Tempo Stream Channel", "uint128", f["escrowV1"], T["TS5"]["expectChannelId"])
    assert summary_of("mpp/session/tempo", voucher, A, None, opened, f"eip155:42431:{f['payer']}") == _shown_for(opened)
    assert opened.summary.payees[0].account == f["recipient"].lower()


# Tempo's node validates each aa_authorization_list entry's signature as it validates the sender's: it refuses a keychain
# signature of type 0x03 there once T1C is active (tempoxyz/tempo 7d4fd03, crates/revm/src/handler.rs, validate_version),
# and Tempo's T14 upgrade notes state that the configurable account signature, 0x05 ‖ rlp([account, config, approvals]),
# "isn't valid as a fee payer signature, in subblock transactions, or in authorization lists". Each form's stock client
# transaction is re-signed by its own payer's key with one entry in its list: a 65-byte secp256k1 signature (read), the
# 0x05 sender signature a T14 node included (tempo_t14_configurable.json, k1/transaction), byte for byte, a 0x03 keychain
# signature, and an entry of three items, which holds no signature.
T14: dict[str, Any] = json.loads((Path(__file__).parent / "tempo_t14_configurable.json").read_text())
PAYER_KEY = load("mpp-session-tempo.json")["fixed"]["payerKey"]


def _sig65(digest: bytes) -> bytes:
    s = Account.unsafe_sign_hash(digest, PAYER_KEY)
    return int(s.r).to_bytes(32, "big") + int(s.s).to_bytes(32, "big") + bytes([int(s.v)])


def _items(raw: bytes) -> list[Any]:
    top = rlp_decode(raw[1:], 8)
    assert top is not None and top.items is not None
    return top.items


def _carrying(wire: bytes, listed: list[bytes]) -> bytes:
    """wire, a stock client's 0x76 or 0x78 transaction, with listed as its aa_authorization_list (item 12), re-signed by
    the payer over what the sender signs: 0x76 ‖ rlp(the fields), with fee_token empty and item 11 0x00 in a 0x78
    envelope (ox 0.14.54 tempo/TxEnvelopeTempo.js, encodeForSigning)."""
    fields = [i.raw for i in _items(wire)[:12]] + [rlp_list(listed)]
    signing = fields if wire[0] == 0x76 else [*fields[:10], b"\x80", b"\x00", fields[12]]
    signature = _sig65(keccak(b"\x76" + rlp_list(signing)))
    return bytes(wire[:1]) + rlp_list([*fields, rlp_bytes(signature)])


@pytest.mark.parametrize(("name", "binding"), FORMS, ids=[n for n, _ in FORMS])
def test_an_authorization_list_entry_signed_0x05_or_0x03_is_malformed(name: str, binding: Any) -> None:
    v = V[name]
    credential = credential_of(v["authorization"])
    fetched = v.get("fetched")
    wire = bytes.fromhex((fetched["raw"] if fetched is not None else credential["payload"]["signature"])[2:])
    assert len(_items(wire)) == 14 and not _items(wire)[12].items
    k1 = next(e for e in T14["entries"] if e["id"] == "k1/transaction")
    five = _items(bytes.fromhex(k1["hex"][2:]))[-1].data
    assert k1["node"] == "included" and five[:1] == b"\x05" and len(five) != 65
    entry = [rlp_uint_bytes(42431), rlp_bytes(bytes(20)), rlp_uint_bytes(0)]
    entry_signature = _sig65(keccak(b"\x05" + rlp_list(entry)))
    keychain_v1 = b"\x03" + bytes(19) + b"\x01" + entry_signature

    def presented(listed: list[bytes]) -> tuple[Any, Any]:
        carried = "0x" + _carrying(wire, listed).hex()
        c = copy.deepcopy(credential)
        if fetched is None:
            c["payload"]["signature"] = carried
            return c, None
        return c, {**fetched, "raw": carried}

    control, landed = presented([rlp_list([*entry, rlp_bytes(entry_signature)])])
    assert binding.bound(control if landed is None else Held(control, landed)) == v["expect"]["bound"]
    assert check(ABC, control, binding, landed) == Checked(h=v["expect"]["bound"])
    answers: list[Any] = []
    expected: list[Any] = []
    for form, listed in (
        ("the node's 0x05 signature", rlp_list([*entry, rlp_bytes(five)])),
        ("a keychain signature of type 0x03", rlp_list([*entry, rlp_bytes(keychain_v1)])),
        ("three items", rlp_list(entry)),
    ):
        c, landed = presented([listed])
        out = check(ABC, c, binding, landed)
        answers.append((form, binding.bound(c if landed is None else Held(c, landed)), out.code if isinstance(out, Declined) else out))
        expected.append((form, Refusal("tempo/tx-malformed"), "signed-not-bound"))
    assert answers == expected
