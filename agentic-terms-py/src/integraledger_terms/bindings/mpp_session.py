"""The buyer half of MPP's session on EVM and Tempo, and subscription on Tempo. On the sessions the payer-signed
channel salt is H; on the subscription the payer's account signs a key authorization whose witness is H, by its own
key or, for a configurable account (0x05), by its owners' approvals. A later
request is classified by the channel's kind, and on Tempo v2 bound_within reads its descriptor's salt."""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .._core import AtrHash, hash_equals
from .._keccak import keccak256
from .._types import Act, Advertised, AgreementData, Broadcaster, Coverage, Refusal
from ._channel import BatchUnsigned, ChannelRef
from ._codec import hex_bytes, to_hex
from ._evm import PERMIT2, ZERO_ADDRESS, Witness, address_of_word, permit2_typed_data, signable_address
from ._lcp import checksum_refusal, is_address, is_object, normal_hash, safe_int
from ._mpp import (
    Echoed,
    MppUnsigned,
    Params,
    by_type,
    credential_of,
    echoed_for,
    expires_of,
    is_hex_bytes,
    measured,
    measuring,
    offer_for,
    params_of,
    read,
    request_address,
    same_bytes,
    session_broadcaster,
    text,
)
from ._mpp_checks import (
    decode_object,
    hedera_session_network_of,
    positive_int,
    solana_network_of,
    subscription_period,
    unix_of,
    xrpl_network_of,
)
from ._mpp_evm import address_word, receive_typed_data, uint_word
from ._rlp import rlp_bytes, rlp_list
from ._session_within import within_checks, within_unsigned
from ._tempo import (
    OPEN_V1_SELECTOR,
    OPEN_V2_SELECTOR,
    TRANSFER_WITH_MEMO_SELECTOR,
    KeyAuthorization,
    as_tempo_writes,
    authorization_signatures,
    decode_key_authorization,
    decode_tempo_tx,
    encode_key_authorization,
    expiring_nonce_hash,
    expiring_without_bound,
    tempo_channel_id,
    tempo_sender,
)

SESSION_EVM = "mpp/session/evm"
SESSION_TEMPO = "mpp/session/tempo"
SUBSCRIPTION = "mpp/subscription/tempo"

MAX_SIGNATURE = 8192
MAX_WIRE = 65_536
# The shortest voucher signature, one byte: a voucher answers what complete gives with it.
SHORTEST_SIGNATURE = "0x00"
# How long after the buyer's clock (the choice's now) a Tempo opening's validBefore is set, at most, in seconds. Tempo's
# node refuses an expiring-nonce transaction whose validBefore is more than 300 seconds after the including block's
# timestamp, or less than about 3 seconds after it. now is read when the payment is chosen, before the funding and the
# voucher are approved and signed (a gate may sign much later, with an external signer), so the window is counted from
# the choice and kept well below the node's 300: 240 seconds leaves 60 for a buyer's clock ahead of the node's and a
# block that lags the second, and the whole rest for the signing and the broadcast.
TEMPO_VALIDITY_SECONDS = 240
# A request amount: a decimal integer without leading zeros, at most 78 digits.
_DECIMAL_AMOUNT = re.compile(r"0|[1-9][0-9]{0,77}")
U96 = 1 << 96
U128 = 1 << 128
KEY_TYPES: Mapping[str, int] = {"secp256k1": 0, "p256": 1, "webAuthn": 2}


@dataclass(frozen=True, slots=True)
class SessionUnsigned:
    """A session opening signed in two steps: the funding request, the voucher over the channel the funding opens,
    and the credential from both answers."""

    funding: dict[str, Any]
    voucher: Callable[[Any], dict[str, Any] | Refusal]
    complete: Callable[[Any, Any], dict[str, Any] | Refusal]


@dataclass(frozen=True, slots=True)
class Channel:
    """A channel pairing's reading of a later request: its kind (open, within or close), its network and channel,
    and the hash a request within the channel is bound to."""

    kind: Callable[[Any], str | Refusal]
    ref: Callable[[Any], dict[str, str] | Refusal]
    bound_within: Callable[[Any], AtrHash | Refusal]


def evm_channel_id(payer: object, payee: object, token: object, salt: object, authorized_signer: object, escrow: object, chain_id: object) -> str | Refusal:
    """keccak256(abi.encode(payer, payee, token, salt, authorizedSigner, escrow, chainId)); also Tempo v1's."""
    s = normal_hash(salt)
    for a in (payer, payee, token, authorized_signer, escrow):
        if not is_address(a):
            return checksum_refusal(a) or Refusal("mpp/input-malformed")
    if s is None or isinstance(chain_id, bool) or not isinstance(chain_id, int) or not 0 < chain_id <= 2**53 - 1:
        return Refusal("mpp/input-malformed")
    assert isinstance(payer, str) and isinstance(payee, str) and isinstance(token, str)
    assert isinstance(authorized_signer, str) and isinstance(escrow, str)
    return to_hex(
        keccak256(
            address_word(payer)
            + address_word(payee)
            + address_word(token)
            + bytes.fromhex(s[2:])
            + address_word(authorized_signer)
            + address_word(escrow)
            + uint_word(chain_id)
        )
    )


def evm_session_authorization_nonce(from_: object, payee: object, token: object, salt: object, authorized_signer: object) -> str | Refusal:
    """The nonce an mpp/session/evm opening funded by an EIP-3009 authorization signs: keccak256(abi.encode(address
    from, address payee, address token, bytes32 salt, address authorizedSigner)), which the escrow recomputes in
    openWithAuthorization before it receives the deposit. Any value that is not an address, or a salt that is not a
    32-byte hash, is mpp/input-malformed, and an address whose letters mix cases and are not its EIP-55 checksum
    eip155/address-checksum (the protocol package's evmSessionAuthorizationNonce)."""
    s = normal_hash(salt)
    for a in (from_, payee, token, authorized_signer):
        if not is_address(a):
            return checksum_refusal(a) or Refusal("mpp/input-malformed")
    if s is None:
        return Refusal("mpp/input-malformed")
    assert isinstance(from_, str) and isinstance(payee, str) and isinstance(token, str) and isinstance(authorized_signer, str)
    return to_hex(keccak256(address_word(from_) + address_word(payee) + address_word(token) + bytes.fromhex(s[2:]) + address_word(authorized_signer)))


def _payload_of(presented: object) -> Mapping[str, Any] | Refusal:
    if not is_object(presented) or not is_object(presented.get("payload")):
        return Refusal("mpp/credential-malformed")
    payload: Mapping[str, Any] = presented["payload"]
    return payload


def _voucher_data(name: str, width: str, chain_id: int, escrow: str, channel_id: str, cumulative: int = 0) -> dict[str, Any]:
    """A session voucher's typed data: the escrow, the domain's verifyingContract, written as signable_address gives
    it, so a viem wallet signs a voucher for a challenge that names its escrowContract in capitals."""
    return {
        "domain": {"name": name, "version": "1", "chainId": chain_id, "verifyingContract": signable_address(escrow)},
        "primaryType": "Voucher",
        "types": {"Voucher": [{"name": "channelId", "type": "bytes32"}, {"name": "cumulativeAmount", "type": width}]},
        "message": {"channelId": channel_id, "cumulativeAmount": cumulative},
    }


def session_resume(c: object) -> ChannelRef | None | Refusal:
    """The network and channel a session challenge names for the client to resume, spelled as the pairing's
    channel_ref spells it: EVM, Tempo and Hedera in methodDetails.channelId (a bytes32, lower-case), XRPL in the
    request's channelId (64 hex characters, upper case). @solana/mpp 0.7.0's session request names no channel
    (src/Methods.ts:258-301), so a Solana challenge whose request decodes and whose network reads gives None. None
    when the challenge names no channel; refused for a challenge of no session pairing, or a channel or network that
    cannot be read."""
    method = c.get("method") if is_object(c) else None
    if method in ("hedera", "solana", "xrpl"):
        return _rail_session_resume(c)
    p = params_of(c)
    if isinstance(p, Refusal):
        return p
    if p.intent != "session":
        return Refusal("mpp/not-this-pairing")
    if "channelId" not in p.details:
        return None
    channel = normal_hash(p.details["channelId"])
    return Refusal("mpp/request-malformed") if channel is None else ChannelRef(network=p.network, channel=channel)


_HASH256 = re.compile(r"[0-9A-Fa-f]{64}")


def _rail_session_resume(c: Any) -> ChannelRef | None | Refusal:
    """session_resume on the Hedera, Solana and XRPL sessions: XRPL's request channelId, empty when it names none;
    Hedera's methodDetails.channelId; and none on Solana, whose request names no channel, once its network reads."""
    if c.get("intent") != "session" or not isinstance(c.get("request"), str):
        return Refusal("mpp/not-this-pairing")
    request = decode_object(c["request"])
    if request is None:
        return Refusal("mpp/request-malformed")
    method = c["method"]
    if method == "solana":
        solana = solana_network_of(request, False)
        return solana if isinstance(solana, Refusal) else None
    md = request.get("methodDetails", {})
    if not is_object(md):
        return Refusal("mpp/request-malformed")
    if method == "xrpl":
        named = request.get("channelId", "")
        if named == "":
            return None
        if not isinstance(named, str) or _HASH256.fullmatch(named) is None:
            return Refusal("mpp/request-malformed")
        xrpl = xrpl_network_of(md)
        return xrpl if isinstance(xrpl, Refusal) else ChannelRef(xrpl, named.upper())
    if "channelId" not in md:
        return None
    channel = normal_hash(md["channelId"])
    if channel is None:
        return Refusal("mpp/request-malformed")
    hedera = hedera_session_network_of(md)
    return hedera if isinstance(hedera, Refusal) else ChannelRef(hedera, channel)


# approve(address,uint256), the TIP-20 allowance call a v1 opening makes before its open.
APPROVE_SELECTOR = "0x095ea7b3"


def _words(selector: str, parts: list[bytes]) -> str:
    return selector + b"".join(parts).hex()


def _deposit_of(choice: Mapping[str, Any], limit: int) -> int | None:
    deposit = choice.get("deposit")
    if isinstance(deposit, bool) or not isinstance(deposit, int) or not 0 < deposit < limit:
        return None
    return deposit


def _signer_of(choice: Mapping[str, Any]) -> str | Refusal:
    signer = choice.get("authorizedSigner")
    signer = ZERO_ADDRESS if signer is None else signer
    return signer if is_address(signer) else checksum_refusal(signer) or Refusal("mpp/input-malformed")


def _ref_from(pairing: str, kind: Callable[[Any], str | Refusal]) -> Callable[[Any], dict[str, str] | Refusal]:
    """The network and the payload's channelId, lower-case. A payment kind refuses is refused with its code, an action
    the pairing's draft does not define, such as use, among them, as the Hedera, Solana, XRP Ledger and Lightning
    sessions' channel_ref refuse it. An opening is held as bound holds it (echoed_for), whose refusal it gives: the
    credential's shape, H from the echoed challenge's id, the challenge's intent and method, which must be pairing's,
    and pairing's filter. A within or close payment's challenge, which the seller issues naming the channel, is read
    without them."""

    def ref(presented: Any) -> dict[str, str] | Refusal:
        k = kind(presented)
        if isinstance(k, Refusal):
            return k
        if k == "open":
            held = echoed_for(presented, pairing)
            if isinstance(held, Refusal):
                return held
        p = params_of(presented.get("challenge"))
        if isinstance(p, Refusal):
            return p
        channel = normal_hash(presented["payload"].get("channelId"))
        return Refusal("mpp/credential-malformed") if channel is None else {"network": p.network, "channel": channel}

    return ref


def _not_bound_within(presented: Any) -> AtrHash | Refusal:
    return Refusal("mpp/not-bound-within")


# ── mpp/session/evm.


@dataclass(frozen=True, slots=True)
class _Opening:
    kind: str
    o: Mapping[str, Any]


# The payload types an EVM session opening takes, which _evm_opened reads, each with who broadcasts the funding it
# carries: the seller's server an authorization or a permit2. A top-up takes the same types. An opening funded by a hash,
# a transaction the buyer's client broadcasts, is no part of the pairing.
_EVM_FUNDING: Mapping[str, Broadcaster] = {"authorization": "payee", "permit2": "payee"}


def _evm_opening(payload: Mapping[str, Any]) -> _Opening | Refusal:
    """The opening of an EVM session payload: the open payload, or a voucher's deposit whose action is open."""
    if payload.get("action") == "open":
        return _Opening(text(payload.get("type")), payload)
    deposit = payload.get("deposit")
    if payload.get("action") == "voucher" and is_object(deposit) and deposit.get("action") == "open":
        return _Opening(text(deposit.get("type")), deposit)
    return Refusal("mpp/not-an-opening")


def _evm_kind(presented: Any) -> str | Refusal:
    p = _payload_of(presented)
    if isinstance(p, Refusal):
        return p
    action = p.get("action")
    if action == "open":
        return "open"
    if action == "voucher":
        deposit = p.get("deposit")
        return "open" if is_object(deposit) and deposit.get("action") == "open" else "within"
    if action == "topUp":
        return "within"
    if action == "close":
        return "close"
    return Refusal("mpp/session-action")


def _evm_broadcasts(credential: Mapping[str, Any]) -> Broadcaster | Refusal:
    """Who broadcasts an EVM session payment, by its action, as draft-evm-session-00 has it: an opening by its type
    (_EVM_FUNDING), else mpp/credential-type; a top-up by its type likewise, else mpp/not-an-opening; a voucher, which
    the seller's server redeems when it settles or closes, "payee", or, carrying an opening deposit, by that deposit's
    type, else mpp/credential-type; a close, the escrow call the seller's server sends, "payee". Each refusal is the one
    bound gives the credential. Any other action is mpp/not-an-opening, as bound refuses it."""
    p = credential["payload"]
    action = p.get("action")
    if action == "open":
        return by_type(_EVM_FUNDING)(credential)
    if action == "topUp":
        return by_type(_EVM_FUNDING, "mpp/not-an-opening")(credential)
    if action == "voucher":
        deposit = p.get("deposit")
        if not is_object(deposit) or deposit.get("action") != "open":
            return "payee"
        return by_type(_EVM_FUNDING)({**credential, "payload": deposit})
    return "payee" if action == "close" else Refusal("mpp/not-an-opening")


@dataclass(frozen=True, slots=True)
class _EvmOpened:
    h: AtrHash
    params: Params


def _evm_opened(presented: Mapping[str, Any]) -> _EvmOpened | Refusal:
    """H and the session parameters, when the EVM opening's salt is H, its channel id agrees with the payer, salt and
    signer, and an authorization's nonce, or a Permit2 witness's salt, carries the channel. Of the request it reads the
    chain, the escrow, the recipient and the currency, which give the channel id."""
    e = echoed_for(presented, SESSION_EVM)
    if isinstance(e, Refusal):
        return e
    params = params_of(presented["challenge"])
    if isinstance(params, Refusal):
        return params
    recipient = request_address(e.checked, "recipient")
    if isinstance(recipient, Refusal):
        return recipient
    currency = request_address(e.checked, "currency")
    if isinstance(currency, Refusal):
        return currency
    opening = _evm_opening(e.payload)
    if isinstance(opening, Refusal):
        return opening
    kind, o = opening.kind, opening.o
    if kind not in _EVM_FUNDING:
        return Refusal("mpp/credential-type")
    salt = normal_hash(o.get("salt"))
    if salt is None:
        return Refusal("mpp/credential-malformed")
    if not hash_equals(salt, e.h):
        return Refusal("mpp/salt-not-this-hash")
    signer = o.get("authorizedSigner")
    signer = ZERO_ADDRESS if signer is None else signer
    if not is_address(signer):
        return checksum_refusal(signer) or Refusal("mpp/credential-malformed")
    auth: Mapping[str, Any] = o["authorization"] if is_object(o.get("authorization")) else {}
    if not is_address(auth.get("from")):
        return checksum_refusal(auth.get("from")) or Refusal("mpp/credential-malformed")
    payer: str = auth["from"]
    expect = evm_channel_id(payer, recipient, currency, e.h, signer, params.escrow, params.chain_id)
    channel = normal_hash(e.payload.get("channelId"))
    if isinstance(expect, Refusal) or channel is None or not same_bytes(channel, expect):
        return Refusal("mpp/channel-not-bound")
    if kind == "authorization":
        nonce = to_hex(
            keccak256(
                address_word(payer)
                + address_word(recipient)
                + address_word(currency)
                + bytes.fromhex(e.h[2:])
                + address_word(str(signer))
            )
        )
        if not same_bytes(auth.get("nonce"), nonce):
            return Refusal("mpp/nonce-not-channel")
    if kind == "permit2":
        w = auth.get("witness")
        w_salt = normal_hash(w.get("salt")) if is_object(w) else None
        if w_salt is None or not hash_equals(w_salt, e.h):
            return Refusal("mpp/salt-not-this-hash")
    return _EvmOpened(e.h, params)


def _evm_build_within(w: Any, h: AtrHash) -> BatchUnsigned | Refusal:
    """A voucher, or a close's final voucher, on the channel the held opening opened: Voucher(bytes32 channelId,uint128
    cumulativeAmount) under "EVM Payment Channel", with the channel id, the escrow and the chain from the opening."""
    held = within_checks(w, h, "session/evm", params_of, _evm_opened, U128, ("topUp",))
    if isinstance(held, Refusal):
        return held
    o = held.opening
    channel = normal_hash(w["opening"]["payload"].get("channelId"))
    if channel is None:
        return Refusal("mpp/credential-malformed")
    typed = _voucher_data("EVM Payment Channel", "uint128", o.params.chain_id, o.params.escrow, channel, w["cumulativeAmount"])
    return within_unsigned(held.challenge, w, typed, channel)


def _evm_bound(presented: Any) -> AtrHash | Refusal:
    c = credential_of(presented)
    if isinstance(c, Refusal):
        return c
    o = _evm_opened(c)
    return o if isinstance(o, Refusal) else o.h


def _evm_build(choice: Any, h: AtrHash) -> SessionUnsigned | Refusal:
    o = offer_for(choice, h, SESSION_EVM)
    if isinstance(o, Refusal):
        return o
    deposit = _deposit_of(choice, U128)
    if deposit is None:
        return Refusal("mpp/input-malformed")
    signer = _signer_of(choice)
    if isinstance(signer, Refusal):
        return signer
    listed = o.details["credentialTypes"]
    kind = choice.get("credentialType")
    kind = (listed[0] if listed else None) if kind is None else kind
    if kind is None or kind not in listed:
        return Refusal("mpp/credential-types")
    chain_id = positive_int(o.details.get("chainId"))
    assert chain_id is not None
    escrow = text(o.details.get("escrowContract"))
    currency, recipient = text(o.request.get("currency")), text(o.request.get("recipient"))
    from_ = choice["from"]
    salt = h.lower()
    channel_id = evm_channel_id(from_, recipient, currency, salt, signer, escrow, chain_id)
    if isinstance(channel_id, Refusal):
        return channel_id
    deadline = expires_of(o)
    if isinstance(deadline, Refusal):
        return deadline
    challenge = dict(o.challenge)
    source = f"did:pkh:eip155:{chain_id}:{from_}"

    def voucher_for(done: Callable[[Any, Any], dict[str, Any] | Refusal]) -> Callable[[Any], dict[str, Any] | Refusal]:
        """The voucher of a funding: what complete gives for it with the shortest voucher signature, one byte, where
        that is a refusal, else the typed data. So voucher measures as complete does, and refuses a funding not in
        complete's form with complete's code."""

        def voucher(funded: Any) -> dict[str, Any] | Refusal:
            shortest = done(funded, "0x00")
            if isinstance(shortest, Refusal):
                return shortest
            return _voucher_data("EVM Payment Channel", "uint128", chain_id, escrow, channel_id)

        return voucher

    base = {"action": "open", "channelId": channel_id, "cumulativeAmount": "0", "authorizedSigner": signer, "salt": salt}

    typed_data: dict[str, Any] | Refusal
    authorization: dict[str, Any]
    if kind == "authorization":
        td = choice.get("tokenDomain")
        if (
            not is_object(td)
            or not isinstance(td.get("name"), str)
            or td["name"] == ""
            or not isinstance(td.get("version"), str)
            or td["version"] == ""
        ):
            return Refusal("mpp/input-malformed")
        nonce = evm_session_authorization_nonce(from_, recipient, currency, salt, signer)
        if isinstance(nonce, Refusal):
            return nonce
        typed_data = receive_typed_data(
            network=f"eip155:{chain_id}",
            asset=currency,
            name=td["name"],
            version=td["version"],
            from_=from_,
            to=escrow,
            value=str(deposit),
            valid_after=0,
            valid_before=deadline,
            nonce=nonce,
        )
        authorization = {"from": from_, "to": escrow, "value": str(deposit), "validAfter": "0", "validBefore": str(deadline), "nonce": nonce}
    else:
        contract = o.details.get("permit2Contract")
        typed_data = permit2_typed_data(
            chain_id=chain_id,
            permitted={"token": currency, "amount": deposit},
            spender=escrow,
            nonce=int(salt, 16),
            deadline=deadline,
            verifying_contract=contract if isinstance(contract, str) else PERMIT2,
            witness=Witness(
                "ChannelOpenWitness",
                [
                    {"name": "payee", "type": "address"},
                    {"name": "salt", "type": "bytes32"},
                    {"name": "authorizedSigner", "type": "address"},
                ],
                {"payee": recipient, "salt": salt, "authorizedSigner": signer},
            ),
        )
        authorization = {
            "from": from_,
            "permitted": {"token": currency, "amount": str(deposit)},
            "nonce": str(int(salt, 16)),
            "deadline": str(deadline),
            "witness": {"payee": recipient, "salt": salt, "authorizedSigner": signer},
        }
    if isinstance(typed_data, Refusal):
        return typed_data

    def complete_signed(funded: Any, voucher_signature: Any) -> dict[str, Any] | Refusal:
        if not is_hex_bytes(funded, 1, MAX_SIGNATURE) or not is_hex_bytes(voucher_signature, 1, MAX_SIGNATURE):
            return Refusal("mpp/credential-malformed")
        return measured({
            "challenge": challenge,
            "source": source,
            "payload": {**base, "type": kind, "authorization": authorization, "signature": funded, "voucherSignature": voucher_signature},
        })

    # An authorization funding carries what its nonce commits to besides from and the token, as the protocol package's
    # does, so a client shows the payee and the authorized signer and holds the nonce to them.
    opening = {"opening": {"payee": recipient, "salt": salt, "authorizedSigner": signer}} if kind == "authorization" else {}
    return SessionUnsigned({"kind": "eip712", "typedData": typed_data, **opening}, voucher_for(complete_signed), complete_signed)


# ── mpp/session/tempo.


def _tempo_kind(presented: Any) -> str | Refusal:
    p = _payload_of(presented)
    if isinstance(p, Refusal):
        return p
    action = p.get("action")
    if action == "open":
        return "open"
    if action in ("voucher", "topUp"):
        return "within"
    if action == "close":
        return "close"
    return Refusal("mpp/session-action")


def _tempo_broadcasts(credential: Mapping[str, Any]) -> Broadcaster | Refusal:
    """Who broadcasts a Tempo session payment: the seller's server, every payment the session takes, as
    draft-tempo-session-00 has it. An opening of a type other than transaction, the one bound takes, is
    mpp/not-an-opening, as bound refuses it."""
    p = credential["payload"]
    return Refusal("mpp/not-an-opening") if p.get("action") == "open" and p.get("type") != "transaction" else "payee"


_DESCRIPTOR_KEYS = ("payer", "payee", "operator", "token", "salt", "authorizedSigner", "expiringNonceHash")


def _descriptor_salt(payload: Mapping[str, Any], p: Params) -> AtrHash | Refusal:
    """The v2 descriptor's salt, when the descriptor's channel id is the payload's channel and its operator is the
    challenge's methodDetails.operator, or the zero address where the challenge names none: draft-tempo-session-00
    requires both of a v2 credential's descriptor. Else tempo/descriptor-mismatch, or eip155/address-checksum for a
    descriptor address whose checksum fails."""
    v = payload.get("descriptor")
    if not is_object(v) or not all(isinstance(v.get(k), str) for k in _DESCRIPTOR_KEYS):
        return Refusal("tempo/descriptor-mismatch")
    d = {k: v[k] for k in _DESCRIPTOR_KEYS}
    channel_id = tempo_channel_id({**d, "escrow": p.escrow, "chainId": p.chain_id})
    channel = normal_hash(payload.get("channelId"))
    salt = normal_hash(d["salt"])
    if isinstance(channel_id, Refusal):
        return channel_id
    if channel is None or salt is None or not same_bytes(channel_id, channel):
        return Refusal("tempo/descriptor-mismatch")
    operator = p.details.get("operator")
    if not same_bytes(d["operator"], ZERO_ADDRESS if operator is None else operator):
        return Refusal("tempo/descriptor-mismatch")
    return salt


def _tempo_bound_within(presented: Any) -> AtrHash | Refusal:
    c = credential_of(presented)
    if isinstance(c, Refusal):
        return c
    payload = _payload_of(c)
    if isinstance(payload, Refusal):
        return payload
    p = params_of(c.get("challenge"))
    if isinstance(p, Refusal):
        return p
    if p.version != "v2":
        return Refusal("mpp/not-bound-within")
    return _descriptor_salt(payload, p)


def _tempo_opened(presented: Mapping[str, Any]) -> Echoed | Refusal:
    """The echoed challenge, when the opening's signed transaction passes the checks of draft-tempo-session-00's open
    verification, in its order: the transaction first ("Decode the signed transaction from `transaction`, verify it
    calls `open()` on the expected escrow contract with correct parameters. Recover the `payer` address from the
    transaction"), then the channel id, and on v2 the descriptor ("For v2, servers MUST also verify the payload
    `descriptor`"). So of a fault in the transaction and another in the payload's channel id or descriptor, the
    transaction's is named.

    The transaction is signed for the challenge's chain, methodDetails.chainId (4217 where a v1 challenge names none):
    the draft binds the channel to the escrow and the chain, and the server broadcasts this transaction there. A
    transaction whose chain id is another is tempo/tx-malformed, as is one under the expiring nonce with no valid_before
    (expiring_without_bound), which never lands. It holds one open call to the escrow, whose input has
    the version's length and whose salt word is H. The call's payee, token and authorizedSigner words, and on v2 its
    operator word, are addresses (words 0, 1 and 4 of open(payee, token, deposit, salt, authorizedSigner); on v2, words
    0, 1, 2 and 5 of open(payee, operator, token, deposit, salt, authorizedSigner)), the signature gives the sender
    (tempo_sender), the payer the draft recovers from the transaction, and each entry of its aa_authorization_list is a
    list of four items ending in a signature that is not a keychain signature of type 0x03, which Tempo's node refuses
    there as in the sender's signature, nor a configurable account signature of type 0x05, which Tempo's T14 upgrade
    notes state is not valid in authorization lists (authorization_signatures); else tempo/tx-malformed.

    Then the payload's channelId is read, where the draft compares the channel id: one that is not a 32-byte hash is
    mpp/credential-malformed. On v1, it is the channel this transaction opens: evm_channel_id over the sender, the
    call's payee, token and authorizedSigner, H, the escrow and the chain, as the draft computes it from the payer it
    recovers from the transaction; else mpp/channel-not-bound. On v2, the payload's descriptor matches that
    transaction, as the draft requires: it carries H as its salt and gives the payload's channel id (_descriptor_salt),
    and it names the call's payee, operator, token and authorizedSigner, the sender as its payer, and the expiring
    nonce hash of this transaction under that sender (expiring_nonce_hash). A descriptor naming another party or
    another hash gives a channel id this transaction does not open: tempo/descriptor-mismatch."""
    e = echoed_for(presented, SESSION_TEMPO)
    if isinstance(e, Refusal):
        return e
    if e.payload.get("action") != "open" or e.payload.get("type") != "transaction":
        return Refusal("mpp/not-an-opening")
    p = params_of(presented["challenge"])
    if isinstance(p, Refusal):
        return p
    wire = e.payload.get("transaction")
    if not isinstance(wire, str) or hex_bytes(wire) is None:
        return Refusal("mpp/credential-malformed")
    if (len(wire) - 2) // 2 > MAX_WIRE:
        return Refusal("tempo/tx-too-large")
    raw = bytes.fromhex(wire[2:])
    tx = decode_tempo_tx(raw)
    if isinstance(tx, Refusal):
        return tx
    if tx.chain_id != p.chain_id or expiring_without_bound(raw):
        return Refusal("tempo/tx-malformed")
    selector = OPEN_V2_SELECTOR if p.version == "v2" else OPEN_V1_SELECTOR
    opens = [
        c for c in tx.calls if c.to is not None and same_bytes(c.to, p.escrow) and len(c.input) >= 4 and to_hex(c.input[:4]) == selector
    ]
    if not opens:
        return Refusal("tempo/open-not-found")
    if len(opens) > 1:
        return Refusal("tempo/open-ambiguous")
    data = opens[0].input
    if len(data) != (196 if p.version == "v2" else 164):
        return Refusal("tempo/tx-malformed")
    salt_at = 4 + 32 * (4 if p.version == "v2" else 3)
    if not same_bytes(to_hex(data[salt_at : salt_at + 32]), e.h):
        return Refusal("tempo/salt-not-bound")
    args = data[4:]
    called = [address_of_word(args[32 * i : 32 * i + 32]) for i in ((0, 1, 2, 5) if p.version == "v2" else (0, 1, 4))]
    if None in called:
        return Refusal("tempo/tx-malformed")
    sender = tempo_sender(raw)
    if isinstance(sender, Refusal):
        return sender
    authorizations = authorization_signatures(raw)
    if isinstance(authorizations, Refusal):
        return authorizations
    channel = normal_hash(e.payload.get("channelId"))
    if channel is None:
        return Refusal("mpp/credential-malformed")
    if p.version == "v2":
        salt = _descriptor_salt(e.payload, p)
        if isinstance(salt, Refusal):
            return salt
        if not hash_equals(salt, e.h):
            return Refusal("tempo/descriptor-mismatch")
        d = e.payload["descriptor"]
        if not all(same_bytes(d[k], a) for k, a in zip(("payee", "operator", "token", "authorizedSigner"), called)):
            return Refusal("tempo/descriptor-mismatch")
        if not same_bytes(d["payer"], sender):
            return Refusal("tempo/descriptor-mismatch")
        nonce_hash = expiring_nonce_hash(raw, sender)
        if isinstance(nonce_hash, Refusal) or not same_bytes(nonce_hash, d["expiringNonceHash"]):
            return Refusal("tempo/descriptor-mismatch")
    else:
        payee, token, signer = called
        opened = evm_channel_id(sender, payee, token, e.h, signer, p.escrow, p.chain_id)
        if isinstance(opened, Refusal) or not same_bytes(opened, channel):
            return Refusal("mpp/channel-not-bound")
    return e


def _tempo_build_within(w: Any, h: AtrHash) -> BatchUnsigned | Refusal:
    """A voucher, or a close's final voucher, on the channel the held opening opened: under "Tempo Stream Channel"
    with uint128 on v1, and under "TIP20 Channel Reserve" with uint96 on v2, whose credential also carries the
    opening's descriptor. Every credential carries source, the DID of the payer, the opening transaction's sender. A v2
    close has a second request, the close authorization, whose signature the credential carries as closeSignature
    (_tempo_close_unsigned); a v1 close is its final voucher alone. The channel id, the escrow, the chain and the
    descriptor come from the opening. The within
    challenge is read as channel.bound_within reads it beside that payload: under v2, its escrow, chain and operator
    must give the opening's channel id with the opening's descriptor (_descriptor_salt), else tempo/descriptor-mismatch
    (so a v2 within challenge over a v1 opening, whose payment carries no descriptor, too); under v1 over a v2 opening,
    mpp/not-bound-within."""
    opening = w.get("opening") if is_object(w) else None
    version = params_of(opening.get("challenge")) if is_object(opening) else Refusal("mpp/input-malformed")
    limit = U96 if not isinstance(version, Refusal) and version.version == "v2" else U128
    held = within_checks(w, h, "session/tempo", params_of, _tempo_opened, limit, ("topUp",))
    if isinstance(held, Refusal):
        return held
    p = params_of(w["opening"]["challenge"])
    channel = normal_hash(w["opening"]["payload"].get("channelId"))
    if isinstance(p, Refusal):
        return p
    assert channel is not None
    descriptor = w["opening"]["payload"].get("descriptor") if p.version == "v2" else None
    if held.within.version == "v2":
        carried = {"channelId": channel} if descriptor is None else {"channelId": channel, "descriptor": descriptor}
        salt = _descriptor_salt(carried, held.within)
        if isinstance(salt, Refusal):
            return salt
    elif p.version == "v2":
        return Refusal("mpp/not-bound-within")
    # The payer, the opening transaction's sender, as the reference client writes it on every session credential
    # (mppx serializeCredential); mppx 0.21.1 refuses a voucher or close whose source is not the channel's payer.
    sender = tempo_sender(bytes.fromhex(w["opening"]["payload"]["transaction"][2:]))
    if isinstance(sender, Refusal):
        return sender
    source = f"did:pkh:eip155:{p.chain_id}:{sender.lower()}"
    if p.version == "v2":
        typed = _voucher_data("TIP20 Channel Reserve", "uint96", p.chain_id, p.escrow, channel, w["cumulativeAmount"])
        if w["action"] == "close":
            return _tempo_close_unsigned(held.challenge, w, typed, channel, descriptor, source)
        return within_unsigned(held.challenge, w, typed, channel, descriptor, source)
    typed = _voucher_data("Tempo Stream Channel", "uint128", p.chain_id, p.escrow, channel, w["cumulativeAmount"])
    return within_unsigned(held.challenge, w, typed, channel, None, source)


def _tempo_close_unsigned(
    challenge: dict[str, Any], w: Mapping[str, Any], typed: dict[str, Any], channel: str, descriptor: Any, source: str
) -> BatchUnsigned:
    """A Tempo v2 close: two eip712 requests, the final voucher and then CloseAuthorization(bytes32 channelId,uint96
    cumulativeAmount) under the voucher's domain with the voucher's message, and the credential of the voucher's
    members with the second signature as closeSignature, and source, the payer's DID. The reference server refuses a
    v2 close without closeSignature: mppx 0.17.6's and 0.21.1's credential schema requires it (tempo/Methods.js), and
    verifyCloseAuthorization holds it to the payer or the authorized signer over that type, so the voucher's
    signature in its place is refused too."""
    amount = w["cumulativeAmount"]
    authorization = {
        "domain": dict(typed["domain"]),
        "primaryType": "CloseAuthorization",
        "types": {"CloseAuthorization": [{"name": "channelId", "type": "bytes32"}, {"name": "cumulativeAmount", "type": "uint96"}]},
        "message": {"channelId": channel, "cumulativeAmount": amount},
    }

    def complete(signatures: Any) -> dict[str, Any] | Refusal:
        if not isinstance(signatures, (list, tuple)) or len(signatures) != 2:
            return Refusal("mpp/credential-malformed")
        signature, close_signature = signatures
        if not is_hex_bytes(signature, 1, MAX_SIGNATURE) or not is_hex_bytes(close_signature, 1, MAX_SIGNATURE):
            return Refusal("mpp/credential-malformed")
        payload: dict[str, Any] = {
            "action": "close",
            "channelId": channel,
            "cumulativeAmount": str(amount),
            "signature": signature,
            "closeSignature": close_signature,
        }
        if descriptor is not None:
            payload["descriptor"] = descriptor
        return measured({"challenge": challenge, "source": source, "payload": payload})

    return BatchUnsigned(
        requests=[{"kind": "eip712", "typedData": typed}, {"kind": "eip712", "typedData": authorization}], complete=complete
    )


def _tempo_bound(presented: Any) -> AtrHash | Refusal:
    c = credential_of(presented)
    if isinstance(c, Refusal):
        return c
    o = _tempo_opened(c)
    return o if isinstance(o, Refusal) else o.h


def _tempo_build(choice: Any, h: AtrHash) -> SessionUnsigned | Refusal:
    """The open call for the buyer's signer, after, on v1, the currency's approve(escrow, deposit), the wallet's first
    call, since the v1 escrow takes the deposit with transferFrom, and the voucher and credential of the signed
    transaction. That
    transaction is read as bound reads it: one that is not hex bytes, or is over 64 KiB, is mpp/credential-malformed;
    one that does not decode, an empty one among them, gives decode_tempo_tx's refusal, tempo/tx-malformed; and one
    signed for a chain other than the challenge's, methodDetails.chainId, one whose signature gives no sender
    (tempo_sender: a keychain signature of type 0x03 among them), and one whose aa_authorization_list holds an entry that
    is not a list of four items ending in a signature, or one signed with a keychain signature of type 0x03 or a
    configurable account signature of type 0x05 (authorization_signatures), are tempo/tx-malformed. The sender is not compared with the buyer's from, nor the
    transaction's calls with the open call: bound reads those.

    The opening's voucher is signed at the challenge's amount, the price of the request the opening pays, as the
    reference client signs it (mppx createOpenPayload, initialAmount): the stock server refuses an opening whose voucher
    is below it ("voucher amount is less than request amount"). A request whose amount is not a decimal is
    mpp/request-malformed, and a deposit below it, which could not pay the request it opens for, mpp/input-malformed.
    funding.validBefore is the challenge's expires, or 240 seconds after the choice's now where that is earlier
    (TEMPO_VALIDITY_SECONDS), and a now that is not a non-negative safe integer is mpp/input-malformed: Tempo's node
    refuses an expiring-nonce transaction whose validBefore is more than 300 seconds after the block's timestamp, so a
    300-second challenge's expires is refused whenever the block's timestamp is behind the second the challenge was
    issued."""
    o = offer_for(choice, h, SESSION_TEMPO)
    if isinstance(o, Refusal):
        return o
    expires = expires_of(o)
    if isinstance(expires, Refusal):
        return expires
    now = safe_int(choice.get("now"))
    if now is None or now < 0:
        return Refusal("mpp/input-malformed")
    valid_before = min(expires, now + TEMPO_VALIDITY_SECONDS)
    p = params_of(o.challenge)
    if isinstance(p, Refusal):
        return p
    price = o.request.get("amount")
    if not isinstance(price, str) or _DECIMAL_AMOUNT.fullmatch(price) is None:
        return Refusal("mpp/request-malformed")
    initial_amount = int(price)
    deposit = _deposit_of(choice, U96 if p.version == "v2" else U128)
    if deposit is None:
        return Refusal("mpp/input-malformed")
    if deposit < initial_amount:
        return Refusal("mpp/input-malformed")
    signer = _signer_of(choice)
    if isinstance(signer, Refusal):
        return signer
    operator = p.details.get("operator")
    operator = ZERO_ADDRESS if not isinstance(operator, str) else operator
    currency, recipient = text(o.request.get("currency")), text(o.request.get("recipient"))
    salt = h.lower()
    from_ = choice["from"]
    salt_word = bytes.fromhex(salt[2:])
    if p.version == "v2":
        data = _words(
            OPEN_V2_SELECTOR,
            [address_word(recipient), address_word(operator), address_word(currency), uint_word(deposit), salt_word, address_word(signer)],
        )
    else:
        data = _words(
            OPEN_V1_SELECTOR,
            [address_word(recipient), address_word(currency), uint_word(deposit), salt_word, address_word(signer)],
        )
    challenge = dict(o.challenge)
    source = f"did:pkh:eip155:{p.chain_id}:{from_}"

    def channel_for(signed_tx: Any) -> dict[str, Any] | Refusal:
        """The channel id, and on v2 the descriptor, that complete writes for signed_tx: on v1 the channel from opens
        with the open call's values; on v2 the descriptor of those values whose expiring nonce hash is the
        transaction's under from, and its channel id. On v2 a transaction that is not hex bytes of at most 64 KiB, or
        does not decode, gives neither: bound refuses it before it reads them."""
        if p.version == "v1":
            channel_id = evm_channel_id(from_, recipient, currency, salt, signer, p.escrow, p.chain_id)
            return channel_id if isinstance(channel_id, Refusal) else {"channelId": channel_id}
        if not is_hex_bytes(signed_tx, 0, MAX_WIRE):
            return Refusal("mpp/credential-malformed")
        nonce_hash = expiring_nonce_hash(bytes.fromhex(signed_tx[2:]), from_)
        if isinstance(nonce_hash, Refusal):
            return nonce_hash
        descriptor = {
            "payer": from_,
            "payee": recipient,
            "operator": operator,
            "token": currency,
            "salt": salt,
            "authorizedSigner": signer,
            "expiringNonceHash": nonce_hash,
        }
        channel_id = tempo_channel_id({**descriptor, "escrow": p.escrow, "chainId": p.chain_id})
        return channel_id if isinstance(channel_id, Refusal) else {"channelId": channel_id, "descriptor": descriptor}

    def held(signed_tx: Any, voucher_signature: Any) -> dict[str, Any] | Refusal:
        """The credential for signed_tx and voucher_signature, once bound's checks (_tempo_opened) take it; else their
        refusal, so complete returns no credential bound refuses."""
        c = channel_for(signed_tx)
        payload: dict[str, Any] = {"action": "open", "type": "transaction"}
        if not isinstance(c, Refusal):
            payload["channelId"] = c["channelId"]
        payload["transaction"] = signed_tx
        payload["authorizedSigner"] = signer
        if not isinstance(c, Refusal) and "descriptor" in c:
            payload["descriptor"] = c["descriptor"]
        payload["cumulativeAmount"] = str(initial_amount)
        payload["signature"] = voucher_signature
        credential = {"challenge": challenge, "source": source, "payload": payload}
        o = _tempo_opened(credential)
        if isinstance(o, Refusal):
            return o
        return c if isinstance(c, Refusal) else credential

    def voucher(signed_tx: Any) -> dict[str, Any] | Refusal:
        c = held(signed_tx, SHORTEST_SIGNATURE)
        if isinstance(c, Refusal):
            return c
        channel_id = c["payload"]["channelId"]
        if p.version == "v2":
            return _voucher_data("TIP20 Channel Reserve", "uint96", p.chain_id, p.escrow, channel_id, initial_amount)
        return _voucher_data("Tempo Stream Channel", "uint128", p.chain_id, p.escrow, channel_id, initial_amount)

    def complete(signed_tx: Any, voucher_signature: Any) -> dict[str, Any] | Refusal:
        c = held(signed_tx, voucher_signature)
        if isinstance(c, Refusal):
            return c
        if not is_hex_bytes(voucher_signature, 1, MAX_SIGNATURE):
            return Refusal("mpp/credential-malformed")
        return c

    funding: dict[str, Any] = {"kind": "tempo-call", "chainId": p.chain_id}
    if p.version == "v1":
        # The v1 escrow takes the deposit with the currency's transferFrom, so the wallet's first call allows it.
        funding["approve"] = {"to": currency, "data": _words(APPROVE_SELECTOR, [address_word(p.escrow), uint_word(deposit)])}
    funding["call"] = {"to": p.escrow, "data": data}
    funding["validBefore"] = valid_before
    funding["broadcast"] = False
    return SessionUnsigned(funding, voucher, complete)


# ── mpp/subscription/tempo.


def _subscription_kind(presented: Any) -> str | Refusal:
    p = _payload_of(presented)
    if isinstance(p, Refusal):
        return p
    return "open" if p.get("type") == "keyAuthorization" else Refusal("mpp/session-action")


def _issued_key(details: Mapping[str, Any]) -> tuple[str, int] | Refusal:
    """The access key the subscription challenge issued, methodDetails.accessKey: its address, lowercase, and its key
    type as Tempo numbers it (KEY_TYPES); else mpp/access-key-malformed, or eip155/address-checksum where the address's
    checksum fails, the codes the pairing's filter gives."""
    key = details.get("accessKey")
    address = key.get("accessKeyAddress") if is_object(key) else None
    key_type = key.get("keyType") if is_object(key) else None
    if not is_address(address) or not isinstance(key_type, str) or key_type not in KEY_TYPES:
        return checksum_refusal(address) or Refusal("mpp/access-key-malformed")
    return address.lower(), KEY_TYPES[key_type]


def _authorized_key(k: KeyAuthorization, details: Mapping[str, Any]) -> str | Refusal:
    """The key id of the challenge's issued key (_issued_key), when the payer's key authorization authorizes that key on
    the challenge's chain: its key id and its key type are the challenge's, and then its chain id is
    methodDetails.chainId. Tempo's subscription draft requires the authorization to name the exact access key
    methodDetails.accessKey describes, both its accessKeyAddress and its keyType, and its chain ID to equal
    methodDetails.chainId. A key authorization for another key id, key type or chain is tempo/key-not-authorized, so
    the activation and the payments under the key are read under the one key the challenge issued."""
    issued = _issued_key(details)
    if isinstance(issued, Refusal):
        return issued
    key_id, key_type = issued
    if not same_bytes(k.key_id, key_id) or k.key_type != key_type:
        return Refusal("tempo/key-not-authorized")
    chain = safe_int(details.get("chainId"))
    return key_id if chain is not None and chain == k.chain_id else Refusal("tempo/key-not-authorized")


def _subscription_witness(presented: Mapping[str, Any]) -> Echoed | Refusal:
    """The echoed challenge, when the payload's signature carries a key authorization whose witness is H and whose
    key is the challenge's issued key (_authorized_key)."""
    e = echoed_for(presented, SUBSCRIPTION)
    if isinstance(e, Refusal):
        return e
    if e.payload.get("type") != "keyAuthorization":
        return Refusal("mpp/not-an-opening")
    signed = e.payload.get("signature")
    if not isinstance(signed, str):
        return Refusal("tempo/key-authorization-malformed")
    k = decode_key_authorization(signed)
    if isinstance(k, Refusal):
        return k
    if k.witness is None:
        return Refusal("tempo/no-witness")
    if not hash_equals(k.witness, e.h):
        return Refusal("tempo/witness-not-bound")
    key = _authorized_key(k, e.checked.details)
    return key if isinstance(key, Refusal) else e


def _subscription_bound(presented: Any) -> AtrHash | Refusal:
    c = credential_of(presented)
    if isinstance(c, Refusal):
        return c
    w = _subscription_witness(c)
    return w if isinstance(w, Refusal) else w.h


def _subscription_ref(presented: Any) -> dict[str, str] | Refusal:
    """The network and the key authorization's digest, for a key authorization that authorizes the challenge's issued
    key (_authorized_key). A payment channel_kind refuses, one whose payload type is not keyAuthorization, is refused
    with its code, as every session pairing's channel_ref refuses one. The key authorization is the opening, and it is
    held as bound holds it (echoed_for), whose refusal it gives: the credential's shape, H from the echoed challenge's
    id, the challenge's intent and method, which must be the pairing's, and the pairing's filter."""
    kind = _subscription_kind(presented)
    if isinstance(kind, Refusal):
        return kind
    payload = presented["payload"]
    held = echoed_for(presented, SUBSCRIPTION)
    if isinstance(held, Refusal):
        return held
    p = params_of(presented.get("challenge"))
    if isinstance(p, Refusal):
        return p
    if not isinstance(payload.get("signature"), str):
        return Refusal("tempo/key-authorization-malformed")
    k = decode_key_authorization(payload["signature"])
    if isinstance(k, Refusal):
        return k
    key = _authorized_key(k, p.details)
    return key if isinstance(key, Refusal) else {"network": p.network, "channel": k.digest}


def _subscription_build(choice: Any, h: AtrHash) -> MppUnsigned | Refusal:
    o = offer_for(choice, h, SUBSCRIPTION)
    if isinstance(o, Refusal):
        return o
    r = o.request
    key = o.details["accessKey"]
    chain_id = positive_int(o.details.get("chainId"))
    currency = text(r.get("currency"))
    expiry = unix_of(text(r.get("subscriptionExpires")))
    assert chain_id is not None and expiry is not None
    authorization: dict[str, Any] = {
        "chainId": chain_id,
        "keyType": KEY_TYPES[key["keyType"]],
        "keyId": key["accessKeyAddress"],
        "expiry": expiry,
        "limits": [
            {
                "token": currency,
                "limit": int(text(r.get("amount"))),
                "period": subscription_period(r),
            }
        ],
        "allowedCalls": [
            {"target": currency, "selectorRules": [{"selector": TRANSFER_WITH_MEMO_SELECTOR, "recipients": [text(r.get("recipient"))]}]}
        ],
        "witness": h.lower(),
    }
    unsigned = encode_key_authorization(authorization)
    if isinstance(unsigned, Refusal):
        return unsigned
    challenge = dict(o.challenge)
    source = f"did:pkh:eip155:{chain_id}:{choice['from']}"

    def complete(account_signature: Any) -> dict[str, Any] | Refusal:
        """The credential carrying the signed key authorization, measured (measured) before the key authorization's
        bound, as bound reads them: the credential carries the same RLP list, rlp([authorization, signature]), that
        encode_key_authorization writes within its bound, so one over the credential size bound is
        mpp/credential-malformed whatever the key authorization's own size. The account's signature is written as
        Tempo's node writes it back (as_tempo_writes), so the credential's key authorization is the one a landed
        transaction carries."""
        if not is_hex_bytes(account_signature, 1, MAX_SIGNATURE):
            return Refusal("mpp/credential-malformed")
        signature = as_tempo_writes(hex_bytes(account_signature) or b"")
        signed = encode_key_authorization(authorization, to_hex(signature))
        carried = signed if isinstance(signed, bytes) else rlp_list([unsigned, rlp_bytes(signature)])
        payload = {"type": "keyAuthorization", "signature": to_hex(carried)}
        credential = measured({"challenge": challenge, "source": source, "payload": payload})
        if isinstance(credential, Refusal):
            return credential
        return signed if isinstance(signed, Refusal) else credential

    request = {"kind": "tempo-key-authorization", "authorization": authorization, "digest": to_hex(keccak256(unsigned))}
    return MppUnsigned(request, complete)


# ── The bindings.


class _Held:
    """The channel members the buyer's channel steps call, read through the binding's channel."""

    __slots__ = ()

    @property
    def channel(self) -> Channel:
        raise NotImplementedError

    def channel_kind(self, presented: Any) -> str | Refusal:
        return self.channel.kind(presented)

    def channel_ref(self, presented: Any) -> ChannelRef | Refusal:
        ref = self.channel.ref(presented)
        return ref if isinstance(ref, Refusal) else ChannelRef(network=ref["network"], channel=ref["channel"])

    def bound_within(self, presented: Any) -> AtrHash | Refusal:
        return self.channel.bound_within(presented)


@dataclass(frozen=True, slots=True)
class MppSessionEvm(_Held):
    id: str = SESSION_EVM
    coverage: Coverage = "full"
    agreement: AgreementData | None = None

    @property
    def channel(self) -> Channel:
        return Channel(
            kind=measuring(_evm_kind),
            ref=measuring(_ref_from(SESSION_EVM, _evm_kind)),
            bound_within=measuring(_not_bound_within),
        )

    def read(self, doc: Any) -> Advertised | Refusal:
        return read(doc)

    def build(self, choice: Any, h: AtrHash, act: Act | None = None) -> SessionUnsigned | Refusal:
        return _evm_build(choice, h)

    def build_within(self, w: Any, h: AtrHash) -> BatchUnsigned | Refusal:
        return _evm_build_within(w, h)

    def bound(self, presented: Any, given: Mapping[str, Any] | None = None) -> AtrHash | Refusal:
        return _evm_bound(presented)

    def broadcaster(self, presented: Any) -> Broadcaster | Refusal:
        """By the payment's action and type (_evm_broadcasts), for the actions channel_kind takes. "payer": an opening
        or a top-up of type hash, which the payer broadcast; no member reads a top-up, so the seller confirms it outside
        the package. "payee": an opening or a top-up of type authorization or permit2, which the seller's server submits
        to the escrow; a voucher, which it redeems when it settles or closes; and the close, the escrow call it sends.
        Any other credential gets the refusal bound gives it: mpp/credential-type for an opening of another type, and
        mpp/not-an-opening for a top-up of another type or any other action."""
        return session_broadcaster(presented, _evm_kind, _evm_broadcasts, "mpp/not-an-opening")


@dataclass(frozen=True, slots=True)
class MppSessionTempo(_Held):
    id: str = SESSION_TEMPO
    coverage: Coverage = "full"
    agreement: AgreementData | None = None

    @property
    def channel(self) -> Channel:
        return Channel(
            kind=measuring(_tempo_kind),
            ref=measuring(_ref_from(SESSION_TEMPO, _tempo_kind)),
            bound_within=measuring(_tempo_bound_within),
        )

    def read(self, doc: Any) -> Advertised | Refusal:
        return read(doc)

    def build(self, choice: Any, h: AtrHash, act: Act | None = None) -> SessionUnsigned | Refusal:
        return _tempo_build(choice, h)

    def build_within(self, w: Any, h: AtrHash) -> BatchUnsigned | Refusal:
        return _tempo_build_within(w, h)

    def bound(self, presented: Any, given: Mapping[str, Any] | None = None) -> AtrHash | Refusal:
        return _tempo_bound(presented)

    def broadcaster(self, presented: Any) -> Broadcaster | Refusal:
        """The payee broadcasts every payment the session takes, for the actions channel_kind takes and an opening of
        type transaction (_tempo_broadcasts), as draft-tempo-session-00 has it: the seller's server broadcasts the
        signed transaction of an opening or a top-up, redeems vouchers when it settles or closes, and sends the close.
        Any other credential gets mpp/not-an-opening, as bound refuses it."""
        return session_broadcaster(presented, _tempo_kind, _tempo_broadcasts, "mpp/not-an-opening")


@dataclass(frozen=True, slots=True)
class MppSubscriptionTempo(_Held):
    id: str = SUBSCRIPTION
    coverage: Coverage = "full"
    agreement: AgreementData | None = None

    @property
    def channel(self) -> Channel:
        return Channel(
            kind=measuring(_subscription_kind),
            ref=measuring(_subscription_ref),
            bound_within=measuring(_not_bound_within),
        )

    def read(self, doc: Any) -> Advertised | Refusal:
        return read(doc)

    def build(self, choice: Any, h: AtrHash, act: Act | None = None) -> MppUnsigned | Refusal:
        return _subscription_build(choice, h)

    def bound(self, presented: Any, given: Mapping[str, Any] | None = None) -> AtrHash | Refusal:
        return _subscription_bound(presented)

    def broadcaster(self, presented: Any) -> Broadcaster | Refusal:
        """The payee broadcasts a credential of type keyAuthorization, the one channel_kind takes: the payer's account
        signs a key authorization, and the seller's server sends the activation transaction that registers its access
        key, and each later transfer under that key. A credential of any other type gets mpp/not-an-opening, as bound
        refuses it."""
        return session_broadcaster(presented, _subscription_kind, lambda c: "payee", "mpp/not-an-opening")
