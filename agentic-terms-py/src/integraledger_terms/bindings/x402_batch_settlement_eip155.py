"""The buyer half of x402/batch-settlement/eip155: read, build with complete, bound, and the channel members.

The ATR hash is the channel configuration's salt, or, under an option in the scheme's refund-authorizer mode, the
opening's deposit authorization's salt (ERC-3009) or its permit's nonce (Permit2). The channel id is the EIP-712 digest
of that configuration, the opening's token authorization commits to the channel id, and every voucher signs it. Nothing
here fetches, hashes an ATR or signs.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .._core import AtrHash
from .._types import Act, Advertised, AgreementData, Broadcaster, Coverage, Json, Refusal
from ._batch import SCHEME, U128_LIMIT, batch_broadcaster, is_delay, is_hex_signature, payable, payload_of
from ._batch_evm import (
    ERC3009_DEPOSIT_COLLECTOR,
    PERMIT2_DEPOSIT_COLLECTOR,
    batch_channel_id,
    config_checksum,
    erc3009_deposit_nonce,
    is_deposit_config,
    is_hash32,
    voucher_request,
)
from ._channel import BatchUnsigned, ChannelKind, ChannelRef
from ._evm import ZERO_ADDRESS, Witness, bytes_of, eip3009_typed_data, non_zero_address, permit2_typed_data
from ._lcp import UINT256_LIMIT, chain_id_of, checksum_refusal, is_address, is_object, normal_hash, safe_int
from ._rail_bytes import decimal_below
from ._x402 import chosen, filter_of, payment_with, read_for

ID = "x402/batch-settlement/eip155"


def _non_empty(value: object) -> bool:
    return isinstance(value, str) and value != ""


def is_pairing(option: Mapping[str, Any]) -> bool:
    """The option names x402/batch-settlement/eip155: scheme batch-settlement on an eip155 network; a non-zero
    receiverAuthorizer, whatever its spelling; a withdrawDelay in range; the token's name and version; a known transfer
    method and flow. Its addresses are _payable's to hold."""
    if not is_object(option) or option.get("scheme") != SCHEME or not is_object(option.get("extra")):
        return False
    extra = option["extra"]
    if chain_id_of(option.get("network")) is None:
        return False
    if extra.get("receiverAuthorizer", ZERO_ADDRESS) == ZERO_ADDRESS:
        return False
    if not is_delay(extra.get("withdrawDelay")):
        return False
    if not _non_empty(extra.get("name")) or not _non_empty(extra.get("version")):
        return False
    if "assetTransferMethod" in extra and extra["assetTransferMethod"] not in ("eip3009", "permit2"):
        return False
    if "paymentFlow" in extra and extra["paymentFlow"] != "authorization":
        return False
    return True


def _payable(option: Mapping[str, Any]) -> bool | Refusal:
    """What build can pay: payable; a payTo, an asset and an extra.receiverAuthorizer that are addresses and not the
    zero address, since the channel contract's deposit refuses a configuration whose receiver, token or receiver
    authorizer is; and an extra.refundAuthorizer that is absent or an address, which the stock client reads as one
    (refund_authorizer_of). Where the first of them that fails fails only its checksum, eip155/address-checksum."""
    if not payable(option):
        return False
    extra = option["extra"]
    for address in (option.get("payTo"), option.get("asset"), extra["receiverAuthorizer"]):
        if not non_zero_address(address):
            return checksum_refusal(address) or False
    ra = extra.get("refundAuthorizer", ZERO_ADDRESS)
    return is_address(ra) or checksum_refusal(ra) or False


def refund_authorizer_of(option: object) -> str | None:
    """The refund authorizer of an option in the scheme's refund-authorizer mode, lower-case, or None: the mode is an
    option whose extra.voucherManager is "facilitator" and whose extra.refundAuthorizer is an address that is not the
    zero address, as the stock client marks it (@x402/evm 2.31.0 buildChannelConfig,
    dist/esm/chunk-AEYKXGQA.mjs:238-239) and the stock server announces it
    (batch-settlement/server/index.mjs:2420-2421). In that mode the channel salt is packed from entropy and the refund
    authorizer, and H is the deposit authorization's salt (ERC-3009) or the deposit permit's nonce (Permit2)."""
    extra = option.get("extra") if is_object(option) else None
    if not is_object(extra):
        return None
    ra = extra.get("refundAuthorizer")
    return ra.lower() if extra.get("voucherManager") == "facilitator" and non_zero_address(ra) else None


def packed_salt(entropy: str, refund_authorizer: str) -> str:
    """The channel salt of the refund-authorizer mode, as the stock client packs it (packRefundAuthorizerSalt,
    @x402/evm 2.31.0 dist/esm/chunk-7DJ4WEQ5.mjs:218-223): the entropy's first 12 bytes, or, where those are all zero,
    its last 12, then the refund authorizer's 20 bytes, lower-case."""
    e = bytes.fromhex(entropy[2:])
    high = e[:12]
    return "0x" + ((e[20:32] if not any(high) else high) + bytes.fromhex(refund_authorizer[2:])).hex()


def _packs(salt: object, refund_authorizer: str) -> bool:
    """Whether a channel salt ends in the refund authorizer's 20 bytes, as the mode packs it."""
    return is_hash32(salt) and salt[26:].lower() == refund_authorizer[2:].lower()


# The pairing's one option filter, which read, build, build_within, bound and the channel reads apply.
_FILTER = filter_of(is_pairing, _payable)


def _same_bytes(a: object, b: object) -> bool:
    x, y = bytes_of(a), bytes_of(b)
    return x is not None and y is not None and x == y


def channel_ref(presented: object) -> ChannelRef | Refusal:
    """The channel id of a payment's config, which must equal its voucher's channel id, lower-case. A config the
    channel contract's deposit refuses is x402/payload-malformed."""
    got = payload_of(presented, _FILTER)
    if isinstance(got, Refusal):
        return got
    accepted, payload = got
    config = payload.get("channelConfig")
    if not is_deposit_config(config):
        return config_checksum(config) or Refusal("x402/payload-malformed")
    voucher = payload.get("voucher")
    if not is_object(voucher) or not isinstance(voucher.get("channelId"), str):
        return Refusal("x402/payload-malformed")
    chain_id = chain_id_of(accepted.get("network"))
    assert chain_id is not None
    channel_id = batch_channel_id(chain_id, config)
    if isinstance(channel_id, Refusal):
        return channel_id
    if not _same_bytes(channel_id, voucher["channelId"]):
        return Refusal("x402/channel-id-mismatch")
    return ChannelRef(network=accepted["network"], channel=channel_id.lower())


def channel_kind(presented: object) -> ChannelKind | Refusal:
    """deposit is the opening and voucher is within. A refund with no amount is the close; one with an amount is
    within, where that amount is a positive decimal below 2^128, as the channel contract's refund and
    refundWithSignature take a uint128 and refuse 0. Any other amount is x402/payload-malformed. The payment is held to
    the pairing's filter first (payload_of), and its payload read by _payload_kind."""
    got = payload_of(presented, _FILTER)
    if isinstance(got, Refusal):
        return got
    return _payload_kind(got[1])


def _payload_kind(payload: Mapping[str, Any]) -> ChannelKind | Refusal:
    """channel_kind's read of the payload, which reads no option; broadcaster makes it too."""
    kind = payload.get("type")
    if kind == "deposit":
        return "open"
    if kind == "voucher":
        return "within"
    if kind == "refund":
        if "amount" not in payload:
            return "close"
        amount = decimal_below(payload["amount"], U128_LIMIT)
        return Refusal("x402/payload-malformed") if amount is None or amount == 0 else "within"
    return Refusal("x402/channel-kind-unknown")


def _deposit_of(payload: Mapping[str, Any]) -> str | Refusal:
    """The opening's deposit: its amount, a positive decimal below 2^128, as the channel contract's deposit takes a
    uint128 and refuses 0, and its authorization, exactly one of the ERC-3009 and Permit2 forms. The authorization's
    time bound, the ERC-3009 validBefore or the Permit2 deadline, is a decimal below 2^256, the uint256 the deposit
    collectors decode it as, and so is the Permit2 nonce. Each decimal is read by its value, in at most 78 digits. Gives
    the authorization's salt: the ERC-3009 salt, or the Permit2 nonce as a 32-byte word, lower-case."""
    deposit = payload.get("deposit")
    if not is_object(deposit):
        return Refusal("x402/payload-malformed")
    amount = decimal_below(deposit.get("amount"), U128_LIMIT)
    if amount is None or amount == 0:
        return Refusal("x402/payload-malformed")
    authorization = deposit.get("authorization")
    if not is_object(authorization):
        return Refusal("x402/deposit-authorization")
    if ("erc3009Authorization" in authorization) == ("permit2Authorization" in authorization):
        return Refusal("x402/deposit-authorization")
    if "erc3009Authorization" in authorization:
        e = authorization["erc3009Authorization"]
        valid_before = decimal_below(e.get("validBefore"), UINT256_LIMIT) if is_object(e) else None
        if valid_before is None or not is_hash32(e.get("salt")):
            return Refusal("x402/payload-malformed")
        salt: str = e["salt"]
        return salt.lower()
    p = authorization["permit2Authorization"]
    deadline = decimal_below(p.get("deadline"), UINT256_LIMIT) if is_object(p) else None
    nonce = decimal_below(p.get("nonce"), UINT256_LIMIT) if is_object(p) else None
    if deadline is None or nonce is None:
        return Refusal("x402/payload-malformed")
    return "0x" + nonce.to_bytes(32, "big").hex()


def _salt(payload: Mapping[str, Any]) -> AtrHash:
    salt = normal_hash(payload["channelConfig"]["salt"])
    assert salt is not None
    return salt


def bound(presented: object) -> AtrHash | Refusal:
    """The opening's salt, once its config hashes to the voucher's channel id. No signature is verified here. A config
    the channel contract's deposit refuses, or a deposit amount that is not a positive decimal below 2^128, as that
    deposit takes a uint128 and refuses 0, is x402/payload-malformed. Under an accepted option in the refund-authorizer
    mode (refund_authorizer_of) H is the deposit authorization's salt, or the deposit permit's nonce as a 32-byte word,
    and a channel salt that does not end in the option's refund authorizer is x402/channel-id-mismatch: that channel is
    not the mode's."""
    got = payload_of(presented, _FILTER)
    if isinstance(got, Refusal):
        return got
    payload = got[1]
    if payload.get("type") != "deposit":
        return Refusal("x402/not-an-opening")
    if not is_deposit_config(payload.get("channelConfig")):
        return config_checksum(payload.get("channelConfig")) or Refusal("x402/payload-malformed")
    deposit = _deposit_of(payload)
    if isinstance(deposit, Refusal):
        return deposit
    ref = channel_ref(presented)
    if isinstance(ref, Refusal):
        return ref
    ra = refund_authorizer_of(got[0])
    if ra is None:
        return _salt(payload)
    if not _packs(payload["channelConfig"]["salt"], ra):
        return Refusal("x402/channel-id-mismatch")
    h = normal_hash(deposit)
    assert h is not None
    return h


def bound_within(presented: object) -> AtrHash | Refusal:
    """A later payment's salt, once its config hashes to its voucher's channel id. Under an accepted option in the
    refund-authorizer mode a later payment carries no H, which only the opening's deposit authorization carries:
    x402/not-bound-within."""
    ref = channel_ref(presented)
    if isinstance(ref, Refusal):
        return ref
    got = payload_of(presented, _FILTER)
    assert not isinstance(got, Refusal)
    if refund_authorizer_of(got[0]) is not None:
        return Refusal("x402/not-bound-within")
    return _salt(got[1])


def _uint(value: object, low: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value < U128_LIMIT


def build(c: Json, h: AtrHash) -> BatchUnsigned | Refusal:
    """The opening's two requests, in order: the deposit's token authorization, then the first voucher. A from that is
    the zero address is x402/option-malformed: the channel contract's deposit refuses a configuration whose payer is.
    The option filter refuses an option whose payTo or asset is.

    An option whose amount is "0" is x402/option-malformed here, though the filter takes it. On the channel a deposit
    opens, totalClaimed and the server's chargedCumulativeAmount are 0: the scheme's server requires the opening
    voucher's maxClaimableAmount to equal chargedCumulativeAmount + amount, which is 0, and its facilitator ("Not below
    claimed") requires it to be strictly greater than totalClaimed. So a zero price is paid by a later voucher
    (build_within), never by an opening. H is checked first, then the choice's members, then its document and option,
    then the price and the channel configuration.

    The channel salt is H, and authSalt the deposit authorization's salt (ERC-3009) or the permit's nonce (Permit2).
    Under an option in the refund-authorizer mode (refund_authorizer_of) H is the deposit authorization's salt, or the
    permit's nonce, and the channel salt is packed from authSalt as the entropy and the option's refund authorizer
    (packed_salt), as the stock client packs it; so authSalt, drawn at random by the caller, makes each opening a new
    channel in either mode."""
    hash_ = normal_hash(h)
    if hash_ is None:
        return Refusal("x402/option-malformed")
    if not is_object(c):
        return Refusal("x402/not-v2")
    payer, payer_authorizer, auth_salt = c.get("from"), c.get("payerAuthorizer"), c.get("authSalt")
    if not is_address(payer) or not is_address(payer_authorizer) or not is_hash32(auth_salt):
        return checksum_refusal(payer, payer_authorizer) or Refusal("x402/option-malformed")
    deposit = c.get("deposit")
    if not _uint(deposit, 1):
        return Refusal("x402/option-malformed")
    assert isinstance(deposit, int)
    now = safe_int(c.get("now"))
    if now is None or now < 0:
        return Refusal("x402/option-malformed")
    required, accepted = c.get("required"), c.get("accepted")
    ok = chosen(required, accepted, _FILTER)
    if ok is not True:
        return ok
    assert is_object(required) and is_object(accepted)
    if accepted["amount"] == "0":
        return Refusal("x402/option-malformed")
    extra = accepted["extra"]
    chain_id = chain_id_of(accepted["network"])
    assert chain_id is not None
    ra = refund_authorizer_of(accepted)
    salt = hash_ if ra is None else packed_salt(auth_salt, ra)
    auth_salt = auth_salt if ra is None else hash_
    config: dict[str, Any] = {
        "payer": payer,
        "payerAuthorizer": payer_authorizer,
        "receiver": accepted["payTo"],
        "receiverAuthorizer": extra["receiverAuthorizer"],
        "token": accepted["asset"],
        "withdrawDelay": int(extra["withdrawDelay"]),
        "salt": salt,
    }
    if not is_deposit_config(config):
        return Refusal("x402/option-malformed")
    channel_id = batch_channel_id(chain_id, config)
    if isinstance(channel_id, Refusal):
        return channel_id
    timeout = safe_int(accepted["maxTimeoutSeconds"])
    assert timeout is not None
    deadline = now + timeout
    permit2 = extra.get("assetTransferMethod") == "permit2"
    if permit2:
        token_auth = permit2_typed_data(
            chain_id=chain_id,
            permitted={"token": config["token"], "amount": deposit},
            spender=PERMIT2_DEPOSIT_COLLECTOR,
            nonce=int(auth_salt[2:], 16),
            deadline=deadline,
            witness=Witness("DepositWitness", ({"name": "channelId", "type": "bytes32"},), {"channelId": channel_id}),
        )
    else:
        nonce = erc3009_deposit_nonce(channel_id, auth_salt)
        if isinstance(nonce, Refusal):
            return nonce
        token_auth = eip3009_typed_data(
            "ReceiveWithAuthorization",
            network=accepted["network"],
            asset=config["token"],
            name=extra["name"],
            version=extra["version"],
            from_=payer,
            to=ERC3009_DEPOSIT_COLLECTOR,
            value=str(deposit),
            valid_after=0,
            valid_before=deadline,
            nonce=nonce,
        )
    if isinstance(token_auth, Refusal):
        return token_auth
    amount = int(accepted["amount"])
    requests = [
        {"kind": "eip712", "typedData": token_auth},
        {"kind": "eip712", "typedData": voucher_request(chain_id, channel_id, amount)},
    ]

    def complete(signatures: Any) -> dict[str, Any] | Refusal:
        if not isinstance(signatures, list) or len(signatures) != 2:
            return Refusal("x402/signature-malformed")
        s1, s2 = signatures
        if not is_hex_signature(s1) or not is_hex_signature(s2):
            return Refusal("x402/signature-malformed")
        authorization: dict[str, Any] = (
            {
                "permit2Authorization": {
                    "from": payer,
                    "permitted": {"token": config["token"], "amount": str(deposit)},
                    "spender": PERMIT2_DEPOSIT_COLLECTOR,
                    "nonce": str(int(auth_salt[2:], 16)),
                    "deadline": str(deadline),
                    "witness": {"channelId": channel_id},
                    "signature": s1,
                }
            }
            if permit2
            else {
                "erc3009Authorization": {
                    "validAfter": "0",
                    "validBefore": str(deadline),
                    "salt": auth_salt,
                    "signature": s1,
                }
            }
        )
        return payment_with(
            required,
            accepted,
            {
                "type": "deposit",
                "channelConfig": dict(config),
                "voucher": {"channelId": channel_id, "maxClaimableAmount": str(amount), "signature": s2},
                "deposit": {"amount": str(deposit), "authorization": authorization},
            },
        )

    return BatchUnsigned(requests=requests, complete=complete, config=dict(config), auth_salt=auth_salt)


def build_within(w: Mapping[str, Any], h: AtrHash) -> BatchUnsigned | Refusal:
    """A later voucher, or a refund, for a channel opened under h: one request, the voucher. A refund member, whatever
    its value, makes the payment a refund; refund.amount, when the refund is an object holding one, is its amount, a
    positive integer below 2^128. A channelConfig the channel contract's deposit refuses is x402/payload-malformed. Its
    salt must be H, else x402/channel-id-mismatch; under an option in the refund-authorizer mode, where H is in the
    opening's deposit authorization and in no later payment, its salt must end in the option's refund authorizer
    instead, else the same code."""
    if not is_object(w):
        return Refusal("x402/not-v2")
    required, accepted = w.get("required"), w.get("accepted")
    ok = chosen(required, accepted, _FILTER)
    if ok is not True:
        return ok
    assert is_object(required) and is_object(accepted)
    config = w.get("channelConfig")
    if not is_deposit_config(config):
        return config_checksum(config) or Refusal("x402/payload-malformed")
    ra = refund_authorizer_of(accepted)
    if (normal_hash(config["salt"]) != normal_hash(h)) if ra is None else not _packs(config["salt"], ra):
        return Refusal("x402/channel-id-mismatch")
    max_claimable = w.get("maxClaimableAmount")
    if not _uint(max_claimable, 0):
        return Refusal("x402/option-malformed")
    assert isinstance(max_claimable, int)
    is_refund = "refund" in w
    refund = w.get("refund")
    has_amount = is_object(refund) and "amount" in refund
    refund_amount = refund.get("amount") if is_object(refund) else None
    if has_amount and not _uint(refund_amount, 1):
        return Refusal("x402/option-malformed")
    chain_id = chain_id_of(accepted["network"])
    assert chain_id is not None
    channel_id = batch_channel_id(chain_id, config)
    if isinstance(channel_id, Refusal):
        return channel_id

    def complete(signatures: Any) -> dict[str, Any] | Refusal:
        if not isinstance(signatures, list) or len(signatures) != 1 or not is_hex_signature(signatures[0]):
            return Refusal("x402/signature-malformed")
        voucher = {"channelId": channel_id, "maxClaimableAmount": str(max_claimable), "signature": signatures[0]}
        payload: dict[str, Any]
        if not is_refund:
            payload = {"type": "voucher", "channelConfig": config, "voucher": voucher}
        else:
            payload = {"type": "refund", "channelConfig": config, "voucher": voucher}
            if has_amount:
                payload["amount"] = str(refund_amount)
        return payment_with(required, accepted, payload)

    return BatchUnsigned(requests=[{"kind": "eip712", "typedData": voucher_request(chain_id, channel_id, max_claimable)}],
                         complete=complete)  # fmt: skip


@dataclass(frozen=True, slots=True)
class X402BatchSettlementEip155:
    id: str = ID
    coverage: Coverage = "full"
    agreement: AgreementData | None = None

    def read(self, doc: Json) -> Advertised | Refusal:
        """H, the link, the agreement URL when the legal context names one, and the options this pairing can pay."""
        return read_for(_FILTER)(doc)

    def build(self, choice: Json, h: AtrHash, act: Act | None = None) -> BatchUnsigned | Refusal:
        return build(choice, h)

    def bound(self, presented: Json, given: Mapping[str, Any] | None = None) -> AtrHash | Refusal:
        return bound(presented)

    def build_within(self, w: Mapping[str, Any], h: AtrHash) -> BatchUnsigned | Refusal:
        return build_within(w, h)

    def broadcaster(self, presented: Json) -> Broadcaster | Refusal:
        """The payee broadcasts every payment type channel_kind takes: the seller's facilitator executes the deposit's
        token authorization, redeems vouchers when it claims, and executes a refund. A payment of any other type gets
        x402/not-an-opening, as bound refuses it; bound reads a deposit alone, so a refund whose amount is not a
        positive decimal below 2^128 gets x402/payload-malformed, as channel_kind refuses it (batch_broadcaster)."""
        return batch_broadcaster(presented, _payload_kind)

    def channel_kind(self, presented: Json) -> ChannelKind | Refusal:
        return channel_kind(presented)

    def channel_ref(self, presented: Json) -> ChannelRef | Refusal:
        """channel_kind first, whose refusal it gives, then the channel of the payment's config (channel_ref). bound,
        bound_within and reference read the config's channel without the kind."""
        kind = channel_kind(presented)
        return kind if isinstance(kind, Refusal) else channel_ref(presented)

    def bound_within(self, presented: Json) -> AtrHash | Refusal:
        return bound_within(presented)
