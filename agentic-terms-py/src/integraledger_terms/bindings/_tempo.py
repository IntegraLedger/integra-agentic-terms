"""Tempo's pieces the MPP pairings read and build: the 0x76 transaction's calls, its sender and the signatures of its
authorization list, each read as well from the 0x78 form a sender's client sends a fee payer, the TIP-20
transferWithMemo calldata, the TIP-20 channel reserve's descriptor and ids, and the account keychain's key
authorizations."""

from dataclasses import dataclass
from typing import Any

from .._keccak import keccak256
from .._types import Refusal
from ._codec import hex_bytes, to_hex
from ._lcp import is_address, normal_hash
from ._mpp_evm import address_word, uint_word
from ._rlp import RlpItem, rlp_bytes, rlp_decode, rlp_list, rlp_uint, rlp_uint_bytes
from ._secp256k1 import N, recover

TRANSFER_WITH_MEMO_SELECTOR = "0x95777d59"
TRANSFER_WITH_MEMO_TOPIC = "0x57bc7354aa85aed339e000bccffabbc529466af35f0772c8f8ee1145927de7f0"
OPEN_V2_SELECTOR = "0xedc53b00"
OPEN_V1_SELECTOR = "0xc79ea485"

TEMPO_TX_TYPE = 0x76
# The type byte of the form a sender's client sends a fee payer: the 0x76 list with the sender's 20-byte address in the
# fee payer's slot, item 11 (ox 0.14.54 tempo/TxEnvelopeTempo.js:15, feePayerMagic, and serialize with format
# "feePayer", :374-448), which a stock signer sends where the challenge has the fee paid for the sender.
TEMPO_FEE_PAYER_TX_TYPE = 0x78
MAX_WIRE_BYTES = 65_536
_MAX_WIRE_DEPTH = 8
_MAX_CALLS = 64
MAX_KEY_AUTHORIZATION_BYTES = 8192
_MAX_KEY_AUTHORIZATION_DEPTH = 6
_MAX_SCOPES = 16
_CALLS = 4
_VALID_BEFORE = 8
_FEE_TOKEN = 10
_FEE_PAYER_SIGNATURE = 11
_AUTHORIZATION_LIST = 12
_UINT_FIELDS = (0, 1, 2, 3, 6, 7, 8, 9)
# Tempo's signature lengths and type bytes (tempoxyz/tempo 9bb63953, tt_signature.rs).
_SECP256K1_LENGTH = 65
_P256_LENGTH = 129
_WEBAUTHN_MIN = 128
_WEBAUTHN_MAX = 2048
_P256 = 0x01
_WEBAUTHN = 0x02
_KEYCHAIN_V1 = 0x03
_KEYCHAIN_V2 = 0x04
# A configurable account's signature (Tempo T14): 0x05 ‖ rlp([account, config, approvals]).
_CONFIGURABLE = 0x05
# The most owner approvals a configurable account signature carries, as read here.
_MAX_OWNER_APPROVALS = 8


@dataclass(frozen=True, slots=True)
class TempoCall:
    to: str | None
    value: int
    input: bytes


@dataclass(frozen=True, slots=True)
class TempoTx:
    chain_id: int
    calls: list[TempoCall]
    valid_before: int | None


def _is_uint(v: object, bits: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1 << bits


def _envelope(wire: object) -> list[RlpItem] | Refusal:
    """0x76 or 0x78, then an RLP list of 14 items (13 fields and the sender's signature), or 15 when a key
    authorization precedes the signature. A 0x78 envelope's item 11 is a 20-byte address, the sender's. At most 64 KiB,
    RLP depth 8."""
    if not isinstance(wire, bytes):
        return Refusal("tempo/tx-malformed")
    if len(wire) > MAX_WIRE_BYTES:
        return Refusal("tempo/tx-too-large")
    if len(wire) < 2 or wire[0] not in (TEMPO_TX_TYPE, TEMPO_FEE_PAYER_TX_TYPE):
        return Refusal("tempo/tx-malformed")
    top = rlp_decode(wire[1:], _MAX_WIRE_DEPTH)
    if top is None or top.items is None:
        return Refusal("tempo/tx-malformed")
    items = top.items
    if len(items) not in (14, 15):
        return Refusal("tempo/tx-malformed")
    for i in _UINT_FIELDS:
        if rlp_uint(items[i]) is None:
            return Refusal("tempo/tx-malformed")
    for i in (_CALLS, 5, _AUTHORIZATION_LIST):
        if not items[i].is_list:
            return Refusal("tempo/tx-malformed")
    if items[_FEE_TOKEN].is_list:
        return Refusal("tempo/tx-malformed")
    if len(items) == 15 and not items[13].is_list:
        return Refusal("tempo/tx-malformed")
    if items[-1].is_list:
        return Refusal("tempo/tx-malformed")
    if wire[0] == TEMPO_FEE_PAYER_TX_TYPE:
        slot = items[_FEE_PAYER_SIGNATURE]
        if slot.is_list or len(slot.data) != 20:
            return Refusal("tempo/tx-malformed")
    return items


def decode_tempo_tx(wire: bytes) -> TempoTx | Refusal:
    """The chain id, the calls and valid_before of a signed 0x76 transaction. Each call is rlp([to, value, input]),
    an empty to read as None; valid_before written empty is None. At most 64 calls."""
    items = _envelope(wire)
    if isinstance(items, Refusal):
        return items
    call_list = items[_CALLS].items or []
    if len(call_list) > _MAX_CALLS:
        return Refusal("tempo/tx-malformed")
    calls: list[TempoCall] = []
    for c in call_list:
        if c.items is None or len(c.items) != 3:
            return Refusal("tempo/tx-malformed")
        to, value, data = c.items
        v = rlp_uint(value)
        if to.is_list or data.is_list or v is None:
            return Refusal("tempo/tx-malformed")
        if len(to.data) not in (0, 20):
            return Refusal("tempo/tx-malformed")
        calls.append(TempoCall(to=None if not to.data else to_hex(to.data), value=v, input=bytes(data.data)))
    valid_before = items[_VALID_BEFORE]
    chain_id = rlp_uint(items[0])
    assert chain_id is not None
    return TempoTx(chain_id, calls, None if not valid_before.data else rlp_uint(valid_before))


def memo_calldata(to: object, amount: object, memo: object) -> str | Refusal:
    """transferWithMemo(to, amount, memo) calldata: the selector, then the three 32-byte words."""
    m = normal_hash(memo)
    if not is_address(to) or not _is_uint(amount, 256) or m is None:
        return Refusal("tempo/tx-malformed")
    assert isinstance(to, str) and isinstance(amount, int)
    return TRANSFER_WITH_MEMO_SELECTOR + address_word(to).hex() + uint_word(amount).hex() + m[2:]


def tempo_channel_id(d: Any) -> str | Refusal:
    """The TIP-20 channel reserve's channel id: keccak256(abi.encode(payer, payee, operator, token, salt,
    authorizedSigner, expiringNonceHash, escrow, chainId))."""
    if not isinstance(d, dict):
        return Refusal("tempo/descriptor-mismatch")
    salt, nonce_hash = normal_hash(d.get("salt")), normal_hash(d.get("expiringNonceHash"))
    for k in ("payer", "payee", "operator", "token", "authorizedSigner", "escrow"):
        if not is_address(d.get(k)):
            return Refusal("tempo/descriptor-mismatch")
    chain_id = d.get("chainId")
    if salt is None or nonce_hash is None or isinstance(chain_id, bool) or not isinstance(chain_id, int) or chain_id <= 0:
        return Refusal("tempo/descriptor-mismatch")
    return to_hex(
        keccak256(
            address_word(d["payer"])
            + address_word(d["payee"])
            + address_word(d["operator"])
            + address_word(d["token"])
            + bytes.fromhex(salt[2:])
            + address_word(d["authorizedSigner"])
            + bytes.fromhex(nonce_hash[2:])
            + address_word(d["escrow"])
            + uint_word(chain_id)
        )
    )


def _sender_signed(items: list[RlpItem]) -> bytes:
    """What the sender signed: 0x76 ‖ rlp(every envelope field before the sender's signature). When a fee payer has
    signed, or a 0x78 envelope names the sender in the fee payer's slot, fee_token is written as 0x80 and that slot as
    0x00, as the sender signed them (ox 0.14.54 tempo/TxEnvelopeTempo.js:479-489, encodeForSigning)."""
    fields = [i.raw for i in items[:-1]]
    fee_payer = items[_FEE_PAYER_SIGNATURE]
    if not (not fee_payer.is_list and fee_payer.raw == b"\x80"):
        fields[_FEE_TOKEN] = b"\x80"
        fields[_FEE_PAYER_SIGNATURE] = b"\x00"
    return bytes([TEMPO_TX_TYPE]) + rlp_list(fields)


def expiring_nonce_hash(signed_tx: bytes, sender: object) -> str | Refusal:
    """keccak256 of what the sender signed (_sender_signed) ‖ sender."""
    items = _envelope(signed_tx)
    if isinstance(items, Refusal):
        return items
    if not is_address(sender):
        return Refusal("tempo/tx-malformed")
    assert isinstance(sender, str)
    return to_hex(keccak256(_sender_signed(items) + bytes.fromhex(sender[2:])))


def _address_of_key(xy: bytes) -> str:
    """The address of an uncompressed public key's 64 coordinate bytes."""
    return to_hex(keccak256(xy)[12:])


def _primitive_signer(signature: bytes, digest: bytes) -> str | Refusal:
    """The signer of a primitive Tempo signature over digest: secp256k1's 65 bytes (r, s, v with v 0, 1, 27, 28 or 35
    and above) by recovery, its s in the lower half of the order; P256's 0x01 and 129 bytes, and WebAuthn's 0x02 and
    128 to 2,048 bytes, by the public key they carry, whose address the chain takes as the signer once it verifies
    them. A P256 or WebAuthn signature is not verified offline."""
    bad = Refusal("tempo/tx-malformed")
    if len(signature) == _SECP256K1_LENGTH:
        v = signature[64]
        parity = v if v in (0, 1) else v - 27 if v in (27, 28) else (v - 35) % 2 if v >= 35 else -1
        r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big")
        if parity < 0 or s > N // 2:
            return bad
        key = recover(digest, r, s, parity == 1)
        return bad if key is None else _address_of_key(key)
    body = signature[1:]
    if signature[:1] == bytes([_P256]) and len(body) == _P256_LENGTH:
        return _address_of_key(body[64:128])
    if signature[:1] == bytes([_WEBAUTHN]) and _WEBAUTHN_MIN <= len(body) <= _WEBAUTHN_MAX:
        return _address_of_key(body[-64:])
    return bad


def _configurable_account(signature: bytes) -> str | Refusal:
    """The account a configurable account signature names: 0x05 ‖ rlp([account, config, approvals]), the account 20
    bytes not all zero, the config a list, the approvals one to eight byte strings, each a primitive signature by its
    form (65 bytes; 0x01 and 129 bytes; 0x02 and 128 to 2,048 bytes). Any other form is tempo/tx-malformed. Tempo's
    node returns that account as the signer once the owners' approvals reach the embedded config's threshold and the
    config matches the account's stored commitment (tempoxyz/tempo f80ab3c7,
    crates/primitives/src/transaction/configurable_account/mod.rs: ConfigurableAccountSignature, recover_account,
    validate_account_commitment). Neither the approvals nor the commitment is checked here, as a keychain signature's
    key is not checked against the account's keychain: the account is the one the signature names, and the node decides
    whether its owners approved."""
    bad = Refusal("tempo/tx-malformed")
    top = rlp_decode(signature[1:], _MAX_WIRE_DEPTH)
    if top is None or top.items is None or len(top.items) != 3:
        return bad
    account, config, approvals = top.items
    if account.is_list or len(account.data) != 20 or not any(account.data):
        return bad
    if not config.is_list or approvals.items is None:
        return bad
    if not 0 < len(approvals.items) <= _MAX_OWNER_APPROVALS:
        return bad
    for a in approvals.items:
        if a.is_list:
            return bad
        n = len(a.data)
        primitive = (
            n == _SECP256K1_LENGTH
            or (a.data[:1] == bytes([_P256]) and n == 1 + _P256_LENGTH)
            or (a.data[:1] == bytes([_WEBAUTHN]) and 1 + _WEBAUTHN_MIN <= n <= 1 + _WEBAUTHN_MAX)
        )
        if not primitive:
            return bad
    return to_hex(account.data)


def _account_signer(signature: bytes, digest: bytes) -> str | Refusal:
    """The signer of an account signature over digest: a primitive signature's signer, or the account a 0x05 names."""
    if len(signature) != _SECP256K1_LENGTH and signature[:1] == bytes([_CONFIGURABLE]):
        return _configurable_account(signature)
    return _primitive_signer(signature, digest)


def tempo_sender(signed_tx: bytes) -> str | Refusal:
    """The sender of a signed 0x76 transaction, or of the 0x78 form, as Tempo's node reads it from the sender's
    signature over what the sender signed (_sender_signed), a 0x78 envelope whose item 11 names another account being
    tempo/tx-malformed: a primitive signature's signer (_primitive_signer), or for a keychain signature (0x04, a 20-byte
    account and a primitive signature over keccak256(0x04 ‖ that hash ‖ the account)) that account, or for a
    configurable account signature (0x05, Tempo T14) the account it names (_configurable_account). Only a secp256k1
    signature's signer is recovered; a P256, WebAuthn, keychain or configurable account signature is not verified
    offline, a keychain's key not checked against the account's keychain. A keychain signature of type 0x03
    is tempo/tx-malformed: Tempo's transaction specification rejects that format from T1C onward ("Keychain";
    "Transaction Validation", step 1), and Tempo's node refuses it once T1C is active (tempoxyz/tempo 7d4fd03,
    crates/revm/src/handler.rs: validate_version(cfg.spec().is_t1c()), which answers LegacyKeychainSignature), from
    timestamp 1773327600 on chain 4217 and 1773068400 on chain 42431 (crates/hardfork/src/constants.rs,
    MAINNET_T1C_TIMESTAMP and MODERATO_T1C_TIMESTAMP). Any other signature is tempo/tx-malformed. The 0x05 type is
    read because Tempo's node includes it once T14 is active ("accounts with multiple signers sign with the 0x05
    multisig signature… If you parse or verify Tempo transaction signatures yourself, handle this type", Tempo's T14
    upgrade notes; scheduled on chain 42431 from 2026-11-24 15:00 UTC and on chain 4217 from 2026-12-08 15:00 UTC);
    before T14 the node answers it "Unknown signature type identifier", so no such transaction lands."""
    items = _envelope(signed_tx)
    if isinstance(items, Refusal):
        return items
    sender = _signer_of(items)
    if isinstance(sender, Refusal) or signed_tx[0] != TEMPO_FEE_PAYER_TX_TYPE:
        return sender
    named = to_hex(items[_FEE_PAYER_SIGNATURE].data)
    return sender if named.lower() == sender.lower() else Refusal("tempo/tx-malformed")


def _signer_of(items: list[RlpItem]) -> str | Refusal:
    """The sender, read from the envelope's last item over the bytes the sender signed: a secp256k1 signature's signer,
    recovered; the address of the key a P256 or WebAuthn signature carries; or the account a keychain (0x04) or
    configurable account (0x05) signature names. A P256, WebAuthn, keychain or configurable account signature is not
    verified offline."""
    signature = items[-1].data
    digest = keccak256(_sender_signed(items))
    if len(signature) != _SECP256K1_LENGTH and signature[:1] == bytes([_KEYCHAIN_V2]):
        account = signature[1:21]
        if len(account) != 20:
            return Refusal("tempo/tx-malformed")
        inner = _primitive_signer(signature[21:], keccak256(bytes([_KEYCHAIN_V2]) + digest + account))
        return inner if isinstance(inner, Refusal) else to_hex(account)
    return _account_signer(signature, digest)


def authorization_signatures(signed_tx: bytes) -> list[bytes] | Refusal:
    """The signatures of the envelope's aa_authorization_list (item 12), one per entry. Tempo writes each entry as
    rlp([chain_id, address, nonce, signature]), its signature a Tempo signature as the sender's is (tempoxyz/tempo
    7d4fd03, crates/primitives/src/transaction/tt_authorization.rs: TempoSignedAuthorization, whose decode_fields reads
    chain_id, address, nonce and signature in that order). An entry that is not a list of four items whose fourth is a
    byte string is tempo/tx-malformed, since it holds no signature to read. So is an entry whose signature is a
    keychain signature of type 0x03, a length other than 65 bytes and the first byte 0x03
    (crates/primitives/src/transaction/tt_signature.rs, TempoSignature::from_bytes): Tempo's node validates the keychain
    version of each entry's signature as it validates the sender's, and refuses 0x03 once T1C is active
    (crates/revm/src/handler.rs: "Validate keychain signature version (outer + authorization list)", then
    auth.signature().validate_version(cfg.spec().is_t1c()) for each entry, which answers LegacyKeychainSignature), as it
    is on chains 4217 and 42431 (tempo_sender). So is an entry whose signature is a configurable account signature, a
    length other than 65 bytes and the first byte 0x05: Tempo's T14 upgrade notes state that the 0x05 signature "isn't
    valid as a fee payer signature, in subblock transactions, or in authorization lists". No other part of an entry is
    read."""
    items = _envelope(signed_tx)
    if isinstance(items, Refusal):
        return items
    signatures: list[bytes] = []
    for entry in items[_AUTHORIZATION_LIST].items or []:
        signature = entry.items[3] if entry.items is not None and len(entry.items) == 4 else None
        if signature is None or signature.is_list:
            return Refusal("tempo/tx-malformed")
        if len(signature.data) != _SECP256K1_LENGTH and signature.data[:1] == bytes([_KEYCHAIN_V1]):
            return Refusal("tempo/tx-malformed")
        if len(signature.data) != _SECP256K1_LENGTH and signature.data[:1] == bytes([_CONFIGURABLE]):
            return Refusal("tempo/tx-malformed")
        signatures.append(signature.data)
    return signatures


def encode_key_authorization(a: Any, signature: str | None = None) -> bytes | Refusal:
    """rlp([chain_id, key_type, key_id, expiry, limits, allowed_calls, witness]); with a signature,
    rlp([that list, signature]). At most 16 limits and 16 scopes, 16 selector rules each and 16 recipients each."""
    bad = Refusal("tempo/key-authorization-malformed")
    if not isinstance(a, dict):
        return bad
    witness = normal_hash(a.get("witness"))
    if not _is_uint(a.get("chainId"), 64) or not _is_uint(a.get("expiry"), 64) or witness is None:
        return bad
    if not is_address(a.get("keyId")) or a.get("keyType") not in (0, 1, 2) or isinstance(a.get("keyType"), bool):
        return bad
    limits_in, calls_in = a.get("limits"), a.get("allowedCalls")
    if not isinstance(limits_in, list) or len(limits_in) > _MAX_SCOPES:
        return bad
    if not isinstance(calls_in, list) or len(calls_in) > _MAX_SCOPES:
        return bad
    limits: list[bytes] = []
    for lim in limits_in:
        if not is_address(lim.get("token")) or not _is_uint(lim.get("limit"), 256) or not _is_uint(lim.get("period"), 64):
            return bad
        limits.append(rlp_list([rlp_bytes(bytes.fromhex(lim["token"][2:])), rlp_uint_bytes(lim["limit"]), rlp_uint_bytes(lim["period"])]))
    scopes: list[bytes] = []
    for s in calls_in:
        rules_in = s.get("selectorRules")
        if not is_address(s.get("target")) or not isinstance(rules_in, list) or len(rules_in) > _MAX_SCOPES:
            return bad
        rules: list[bytes] = []
        for r in rules_in:
            selector = hex_bytes(r.get("selector"))
            recipients = r.get("recipients")
            if selector is None or len(selector) != 4:
                return bad
            if not isinstance(recipients, list) or len(recipients) > _MAX_SCOPES or not all(is_address(x) for x in recipients):
                return bad
            rules.append(rlp_list([rlp_bytes(selector), rlp_list([rlp_bytes(bytes.fromhex(x[2:])) for x in recipients])]))
        scopes.append(rlp_list([rlp_bytes(bytes.fromhex(s["target"][2:])), rlp_list(rules)]))
    authorization = rlp_list(
        [
            rlp_uint_bytes(a["chainId"]),
            rlp_uint_bytes(a["keyType"]),
            rlp_bytes(bytes.fromhex(a["keyId"][2:])),
            rlp_uint_bytes(a["expiry"]),
            rlp_list(limits),
            rlp_list(scopes),
            rlp_bytes(bytes.fromhex(witness[2:])),
        ]
    )
    if len(authorization) > MAX_KEY_AUTHORIZATION_BYTES:
        return bad
    if signature is None:
        return authorization
    sig = hex_bytes(signature)
    if sig is None or len(sig) == 0 or len(sig) > MAX_KEY_AUTHORIZATION_BYTES:
        return bad
    signed = rlp_list([authorization, rlp_bytes(sig)])
    return bad if len(signed) > MAX_KEY_AUTHORIZATION_BYTES else signed


def _within_scopes(item: RlpItem, calls: bool) -> bool:
    """A list of at most 16 entries; for allowed_calls, also at most 16 rules per scope and 16 recipients per rule."""
    if item.items is None:
        return len(item.data) == 0
    if len(item.items) > _MAX_SCOPES:
        return False
    if not calls:
        return True
    for scope in item.items:
        if scope.items is None or len(scope.items) != 2:
            return False
        rules = scope.items[1]
        if rules.items is None or len(rules.items) > _MAX_SCOPES:
            return False
        for rule in rules.items:
            if rule.items is None or len(rule.items) != 2:
                return False
            recipients = rule.items[1]
            if recipients.items is None or len(recipients.items) > _MAX_SCOPES:
                return False
    return True


def _item(items: list[RlpItem], i: int) -> RlpItem | None:
    """Item i of a list's items, or None past their end."""
    return items[i] if i < len(items) else None


def _items_of(item: RlpItem | None) -> list[RlpItem]:
    """The items of an RLP list; none for an absent item or a byte string."""
    return [] if item is None or item.items is None else item.items


def _fixed_bytes(item: RlpItem | None, n: int) -> bool:
    """Whether item is a byte string of n bytes."""
    return item is not None and item.items is None and len(item.data) == n


def _limits_read(item: RlpItem | None) -> bool:
    """Whether every limit reads as [token, limit, period], or as [token, limit] for a limit whose period is 0: a
    20-byte token, then canonical unsigned integers (rlp_uint)."""
    for limit in _items_of(item):
        if limit.items is None or len(limit.items) not in (2, 3):
            return False
        if not _fixed_bytes(limit.items[0], 20) or any(rlp_uint(i) is None for i in limit.items[1:]):
            return False
    return True


def _allowed_calls_read(item: RlpItem | None) -> bool:
    """Whether every allowed call reads as [target, [[selector, [recipient, ...]], ...]]: a 20-byte target, 4-byte
    selectors and 20-byte recipients."""
    for scope in _items_of(item):
        if scope.items is None or not _fixed_bytes(_item(scope.items, 0), 20):
            return False
        for rule in _items_of(_item(scope.items, 1)):
            if rule.items is None or not _fixed_bytes(_item(rule.items, 0), 4):
                return False
            if not all(_fixed_bytes(r, 20) for r in _items_of(_item(rule.items, 1))):
                return False
    return True


@dataclass(frozen=True, slots=True)
class KeyAuthorization:
    """A signed key authorization's digest, its key id, its key type (item 1, as Tempo numbers it: secp256k1 0, P256 1,
    WebAuthn 2; any other value as given), its chain id (item 0) and its witness."""

    digest: str
    key_id: str
    key_type: int
    chain_id: int
    witness: str | None


def decode_key_authorization(signed: object) -> KeyAuthorization | Refusal:
    """A signed key authorization: an RLP list of the authorization (3 to 9 items) and a byte-string signature, with a
    20-byte key id (item 2), a chain id and a key type that are canonical unsigned integers (items 0 and 1), and limits
    and allowed calls (items 4 and 5) within their bounds (_within_scopes) and in their forms (_limits_read,
    _allowed_calls_read); else tempo/key-authorization-malformed. The digest is keccak256 over the authorization's bytes
    as received; the witness is item 6, 32 bytes, when present."""
    bad = Refusal("tempo/key-authorization-malformed")
    if not isinstance(signed, str) or len(signed) > 2 + 2 * MAX_KEY_AUTHORIZATION_BYTES:
        return bad
    b = hex_bytes(signed)
    if b is None or len(b) > MAX_KEY_AUTHORIZATION_BYTES:
        return bad
    top = rlp_decode(b, _MAX_KEY_AUTHORIZATION_DEPTH)
    if top is None or top.items is None or len(top.items) != 2:
        return bad
    auth, sig = top.items
    if auth.items is None or sig.is_list or not 3 <= len(auth.items) <= 9:
        return bad
    key_id = auth.items[2]
    if key_id.is_list or len(key_id.data) != 20:
        return bad
    chain_id, key_type = rlp_uint(auth.items[0]), rlp_uint(auth.items[1])
    if chain_id is None or key_type is None:
        return bad
    for i in (4, 5):
        if i < len(auth.items) and not _within_scopes(auth.items[i], i == 5):
            return bad
    if not _limits_read(_item(auth.items, 4)) or not _allowed_calls_read(_item(auth.items, 5)):
        return bad
    witness: str | None = None
    if len(auth.items) > 6:
        w = auth.items[6]
        if w.is_list or len(w.data) not in (0, 32):
            return bad
        if len(w.data) == 32:
            witness = to_hex(w.data)
    return KeyAuthorization(
        digest=to_hex(keccak256(auth.raw)), key_id=to_hex(key_id.data), key_type=key_type, chain_id=chain_id, witness=witness
    )
