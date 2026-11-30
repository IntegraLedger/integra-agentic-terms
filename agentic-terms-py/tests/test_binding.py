"""The buyer-side vectors for x402/exact/eip155/eip3009: V1 (build), V2 (complete and bound), V5 (read), and the
refusal codes of the file's agreedRefusals rows."""

import copy
from typing import Any

from integraledger_terms import X402_EXACT_EIP155_EIP3009 as BINDING
from integraledger_terms import Advertised, Refusal
from integraledger_terms.bindings.x402_exact_eip155_eip3009 import X402ExactEip155Eip3009

from support import PAIRING, digest, recover, sign_typed

FIXED = PAIRING["fixed"]
H: str = FIXED["H"]
O: dict[str, Any] = FIXED["O"]
V1 = PAIRING["V1"]
V2 = PAIRING["V2"]
V5 = PAIRING["V5"]


def agreed(case: str) -> Refusal:
    """The agreedRefusals code for the row whose case begins with these words."""
    matches = [row["expect"] for row in PAIRING["agreedRefusals"]["rows"] if row["case"].startswith(case)]
    assert len(matches) == 1, case
    return Refusal(matches[0])


def choice(option: dict[str, Any] | None = None, /, **changes: Any) -> dict[str, Any]:
    offered = copy.deepcopy(option if option is not None else O)
    value = {"required": {"x402Version": 2, "resource": FIXED["resource"], "accepts": [offered]}, "accepted": offered,
             "from": FIXED["payer"], "now": FIXED["now"]}
    value.update(changes)
    return value


def refused(code: str) -> Refusal:
    return Refusal(code)


def as_strings(message: dict[str, Any]) -> dict[str, str]:
    return {key: str(value) for key, value in message.items()}


def test_v1_build_gives_the_published_digest() -> None:
    unsigned = BINDING.build(choice(), H)
    assert not isinstance(unsigned, Refusal)
    assert unsigned.typed_data["domain"] == V1["expectDomain"]
    assert as_strings(unsigned.typed_data["message"]) == V1["expectMessage"]
    assert digest(unsigned.typed_data) == V1["expectDigest"]
    assert sign_typed(unsigned.typed_data) == V1["expectSignature"]
    assert recover(unsigned.typed_data, V1["expectSignature"]) == V1["expectRecovers"]


def test_v2_complete_and_bound() -> None:
    unsigned = BINDING.build(choice(), H)
    assert not isinstance(unsigned, Refusal)
    presented = unsigned.complete(V1["expectSignature"])
    assert presented == V2["expectPayload"]
    assert not isinstance(presented, Refusal)
    assert BINDING.bound(presented) == V2["expectBound"]
    upper = copy.deepcopy(presented)
    upper["payload"]["authorization"]["nonce"] = "0x" + H[2:].upper()
    assert BINDING.bound(upper) == V2["boundOfUpperCaseNonce"]
    permit2 = copy.deepcopy(presented)
    permit2["accepted"]["extra"]["assetTransferMethod"] = "permit2"
    assert BINDING.bound(permit2) == refused(V2["permit2"]["expect"]["code"])


def test_v5_read() -> None:
    advertised = BINDING.read(V5["expectDocument"])
    assert isinstance(advertised, Advertised)
    assert advertised.h == V5["expectRead"]["h"]
    assert advertised.link == V5["expectRead"]["link"]
    assert advertised.offer["options"] == V5["expectRead"]["options"]
    http = V5["readHttpLink"]
    assert BINDING.read(http["doc"]) == Refusal(http["expect"]["code"])


def test_agreed_refusals() -> None:
    doc = V5["expectDocument"]
    info = doc["extensions"]["legalContext"]["info"]

    def with_info(**changes: Any) -> dict[str, Any]:
        changed: dict[str, Any] = copy.deepcopy(doc)
        changed["extensions"]["legalContext"]["info"].update(changes)
        return changed

    assert BINDING.read(dict(doc, accepts=O)) == agreed("read or build with accepts")
    assert BINDING.read(dict(doc, accepts=[O] * 33)) == agreed("read or build with accepts")
    assert BINDING.build(choice(required={"x402Version": 2, "accepts": [O] * 33}), H) == agreed("read or build with accepts")
    assert BINDING.read(with_info(legalContextUrl="https://atr.seller.example/" + "a" * 2048)) == agreed("read with a legalContext link over")
    assert BINDING.read(with_info(legal_context_url=info["legalContextUrl"] + "x")) == agreed("read with legalContextUrl and legal_context_url")
    assert BINDING.read(with_info(legal_context_url=info["legalContextUrl"])) != agreed("read with legalContextUrl and legal_context_url")
    for malformed in (choice(**{"from": "0x1234"}), choice(now=-1), choice(now=1.5),
                      choice(dict(O, asset="0xnothex")), choice(dict(O, payTo="0x" + "1" * 39)),
                      choice(dict(O, maxTimeoutSeconds=0)), choice(dict(O, amount=str(2**256))),
                      choice(dict(O, amount="9" * 5000))):
        assert BINDING.build(malformed, H) == agreed("build with a malformed")
    top = BINDING.build(choice(dict(O, amount=str(2**256 - 1))), H)
    assert not isinstance(top, Refusal) and top.typed_data["message"]["value"] == 2**256 - 1
    assert BINDING.build(choice(), "0X" + H[2:]) == agreed("build with a nonce")
    assert BINDING.build(choice(), H[:-1]) == agreed("build with a nonce")
    unsigned = BINDING.build(choice(), H)
    assert not isinstance(unsigned, Refusal)
    for signature in ("0x" + "11" * 64, "0x" + "11" * 8193):
        assert unsigned.complete(signature) == agreed("complete with a signature")
    presented = unsigned.complete(V1["expectSignature"])
    assert not isinstance(presented, Refusal)
    for signature in ("0x", "0x" + "11" * 8193, "0x123", "11" * 65):
        bad = copy.deepcopy(presented)
        bad["payload"]["signature"] = signature
        assert BINDING.bound(bad) == agreed("bound with a signature")


INPUTS = ("choice", "info", "legalContext", "accepts", "accepted")


def test_agreed_refusals_with_their_input() -> None:
    """The file holds agreedRefusals rows that carry each input. A row's choice is build's choice, with H; its info
    replaces V5's document's extensions.legalContext.info, its legalContext that document's extensions.legalContext
    and its accepts that document's accepts, for read; its accepted replaces V1's option in build's choice, as the one
    entry of required.accepts and as accepted."""
    rows = [r for r in PAIRING["agreedRefusals"]["rows"] if r.keys() & set(INPUTS)]
    for key in INPUTS:
        assert any(key in r for r in rows), f"no agreedRefusals row carries {key}"
    for row in rows:
        doc = copy.deepcopy(V5["expectDocument"])
        if "choice" in row:
            got = BINDING.build(copy.deepcopy(row["choice"]), H)
        elif "accepted" in row:
            got = BINDING.build(choice(row["accepted"]), H)
        elif "info" in row:
            doc["extensions"]["legalContext"]["info"] = copy.deepcopy(row["info"])
            got = BINDING.read(doc)
        elif "legalContext" in row:
            doc["extensions"]["legalContext"] = copy.deepcopy(row["legalContext"])
            got = BINDING.read(doc)
        else:
            doc["accepts"] = copy.deepcopy(row["accepts"])
            got = BINDING.read(doc)
        assert got == Refusal(row["expect"]), row["case"]


def test_ag_the_agreement_signs_the_agreements_own_value_and_bound_reads_it_given_the_act() -> None:
    """AG: build(V1's choice, H, "agreement") signs nonce expectValue with digest expectDigest; bound answers expectValue
    with no act, H given the act agreement and H, and x402/nonce-not-agreement for V2's payment given the same."""
    ag, binding = PAIRING["AG"], X402ExactEip155Eip3009()
    unsigned = binding.build(choice(), H, act="agreement")
    assert not isinstance(unsigned, Refusal)
    assert unsigned.typed_data["message"]["nonce"] == ag["expectValue"]
    assert digest(unsigned.typed_data) == ag["expectDigest"]
    presented = unsigned.complete(sign_typed(unsigned.typed_data))
    assert not isinstance(presented, Refusal)
    given = {"act": "agreement", "h": H}
    assert binding.bound(presented) == ag["expectBound"]
    assert binding.bound(presented, given=given) == ag["expectBoundAsAgreement"]
    assert binding.bound(V2["expectPayload"], given=given) == Refusal(ag["paymentAsAgreement"]["code"])


def test_an_all_capitals_pay_to_or_asset_is_written_checksummed_as_the_stock_client_writes_it() -> None:
    """viem, which the stock facilitator hashes the authorization with, refuses an address neither lower case
    nor EIP-55; the stock client writes getAddress(payTo). Build writes it checksummed, and the digest is the
    checksummed option's. The twins: a lower-case or checksummed address is written as given. The vector's fixed
    addresses are the EIP-55 forms (checked by its own tests), so they are the expected spellings."""

    def caps(a: str) -> str:
        return "0x" + a[2:].upper()

    def to_checksum_address(a: str) -> str:
        expected: dict[str, str] = {str(x).lower(): str(x) for x in (FIXED["payer"], O["payTo"], O["asset"])}
        return expected[a.lower()]

    option = {**copy.deepcopy(O), "payTo": caps(O["payTo"]), "asset": caps(O["asset"])}
    upper = BINDING.build(choice(option, **{"from": caps(FIXED["payer"])}), H)
    plain = BINDING.build(choice(), H)
    assert not isinstance(upper, Refusal) and not isinstance(plain, Refusal)
    assert upper.typed_data["domain"]["verifyingContract"] == to_checksum_address(O["asset"])
    assert (upper.typed_data["message"]["from"], upper.typed_data["message"]["to"]) == (
        to_checksum_address(FIXED["payer"]), to_checksum_address(O["payTo"]))
    presented = upper.complete(V1["expectSignature"])
    assert not isinstance(presented, Refusal)
    authorization = presented["payload"]["authorization"]
    assert (authorization["from"], authorization["to"]) == (to_checksum_address(FIXED["payer"]), to_checksum_address(O["payTo"]))
    assert digest(upper.typed_data) == digest(plain.typed_data)
    lower = {**copy.deepcopy(O), "payTo": O["payTo"].lower(), "asset": O["asset"].lower()}
    low = BINDING.build(choice(lower, **{"from": FIXED["payer"].lower()}), H)
    assert not isinstance(low, Refusal)
    assert (low.typed_data["message"]["from"], low.typed_data["message"]["to"], low.typed_data["domain"]["verifyingContract"]) == (
        FIXED["payer"].lower(), O["payTo"].lower(), O["asset"].lower())


def test_the_shared_eip3009_and_permit2_builders_write_every_address_as_signable_address_gives_it() -> None:
    """The shared EIP-3009 builders (x402's and MPP's) and the shared Permit2 builder, which every EVM pairing builds
    through, write an all-capitals token, from, to, spender and witness address in its EIP-55 form, as the protocol
    package's shared builders do. The vector's fixed addresses are the EIP-55 forms (checked by its own tests), so they
    are the expected spellings."""
    from integraledger_terms.bindings import _evm, _mpp_evm

    def caps(a: str) -> str:
        return "0x" + a[2:].upper()

    payer, pay_to, asset = str(FIXED["payer"]), str(O["payTo"]), str(O["asset"])
    given: dict[str, Any] = {"network": O["network"], "asset": caps(asset), "name": "USDC", "version": "2",
                             "from_": caps(payer), "to": caps(pay_to), "value": "1", "valid_after": 0, "valid_before": 1,
                             "nonce": H}
    for t in (_evm.eip3009_typed_data(primary_type="TransferWithAuthorization", **given),
              _evm.eip3009_typed_data(primary_type="ReceiveWithAuthorization", **given),
              _mpp_evm.eip3009_typed_data(**given)):
        assert not isinstance(t, Refusal)
        assert (t["domain"]["verifyingContract"], t["message"]["from"], t["message"]["to"]) == (asset, payer, pay_to)
    witness = _evm.Witness("Witness", [{"name": "to", "type": "address"}, {"name": "validAfter", "type": "uint256"}],
                           {"to": caps(pay_to), "validAfter": "0"})
    p = _evm.permit2_typed_data(84532, {"token": caps(asset), "amount": 1}, caps(payer), 1, 1,
                                verifying_contract=caps(_evm.PERMIT2), witness=witness)
    assert not isinstance(p, Refusal)
    m = p["message"]
    assert (m["permitted"]["token"], m["spender"], m["witness"]["to"]) == (asset, payer, pay_to)
    assert p["domain"]["verifyingContract"] == _evm.PERMIT2
