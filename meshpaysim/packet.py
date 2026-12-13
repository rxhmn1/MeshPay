"""Payment payloads and sealed envelopes.

Layout of a packet:

    RSA-OAEP(bank_pub, AES key)
    AES-256-GCM(AES key, {"schema": ..., "payload": {...}, "signature": ...})

The Ed25519 signature lives *inside* the ciphertext.  That means relays cannot
strip or replace it, and the bank verifies it immediately after decrypting and
before touching any balance.
"""

from __future__ import annotations

import json
import re
import secrets
import uuid
from dataclasses import dataclass, replace
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from . import crypto
from .config import (
    DEFAULT_MAX_HOPS,
    DEFAULT_TTL_SECONDS,
    ENVELOPE_AAD,
    ENVELOPE_VERSION,
    MAX_AMOUNT_PAISE,
    MAX_CLOCK_SKEW_MS,
    MAX_TTL_SECONDS,
    PAYMENT_SIGNING_PREFIX,
    SCHEMA_VERSION,
)
from .util import b64d, b64e, canonical_json, now_ms

_VPA_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}@[A-Za-z0-9][A-Za-z0-9.-]{1,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class PacketValidationError(ValueError):
    """Payload fields are missing, malformed, or outside allowed bounds."""


def is_valid_vpa(vpa: object) -> bool:
    return isinstance(vpa, str) and bool(_VPA_RE.fullmatch(vpa))


@dataclass(frozen=True)
class PaymentPayload:
    packet_id: str
    sender_vpa: str
    receiver_vpa: str
    amount_paise: int
    nonce: str
    created_at_ms: int
    expires_at_ms: int
    memo: str = ""

    @classmethod
    def create(
        cls,
        sender_vpa: str,
        receiver_vpa: str,
        amount_paise: int,
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        created_at_ms: int | None = None,
        memo: str = "",
    ) -> "PaymentPayload":
        if isinstance(amount_paise, bool) or not isinstance(amount_paise, int):
            raise PacketValidationError("amount_paise must be an integer")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise PacketValidationError("ttl_seconds must be an integer")
        created = now_ms() if created_at_ms is None else int(created_at_ms)
        payload = cls(
            packet_id=str(uuid.uuid4()),
            sender_vpa=sender_vpa,
            receiver_vpa=receiver_vpa,
            amount_paise=int(amount_paise),
            nonce=secrets.token_hex(32),
            created_at_ms=created,
            expires_at_ms=created + int(ttl_seconds) * 1000,
            memo=memo,
        )
        payload.validate()
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_id": self.packet_id,
            "sender_vpa": self.sender_vpa,
            "receiver_vpa": self.receiver_vpa,
            "amount_paise": self.amount_paise,
            "nonce": self.nonce,
            "created_at_ms": self.created_at_ms,
            "expires_at_ms": self.expires_at_ms,
            "memo": self.memo,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "PaymentPayload":
        if not isinstance(value, dict):
            raise PacketValidationError("payload must be an object")
        required = {
            "packet_id",
            "sender_vpa",
            "receiver_vpa",
            "amount_paise",
            "nonce",
            "created_at_ms",
            "expires_at_ms",
        }
        missing = required - set(value)
        if missing:
            raise PacketValidationError(f"missing payload fields: {sorted(missing)}")
        payload = cls(
            packet_id=value["packet_id"],
            sender_vpa=value["sender_vpa"],
            receiver_vpa=value["receiver_vpa"],
            amount_paise=value["amount_paise"],
            nonce=value["nonce"],
            created_at_ms=value["created_at_ms"],
            expires_at_ms=value["expires_at_ms"],
            memo=value.get("memo", ""),
        )
        payload.validate()
        return payload

    def validate(self) -> None:
        if not isinstance(self.packet_id, str):
            raise PacketValidationError("packet_id must be a string")
        try:
            uuid.UUID(self.packet_id)
        except (ValueError, TypeError) as exc:
            raise PacketValidationError("packet_id must be a UUID") from exc

        for label, vpa in (("sender_vpa", self.sender_vpa), ("receiver_vpa", self.receiver_vpa)):
            if not isinstance(vpa, str) or not _VPA_RE.fullmatch(vpa):
                raise PacketValidationError(f"{label} is not a valid VPA")
        if self.sender_vpa == self.receiver_vpa:
            raise PacketValidationError("sender and receiver must differ")

        if isinstance(self.amount_paise, bool) or not isinstance(self.amount_paise, int):
            raise PacketValidationError("amount_paise must be an integer")
        if not 0 < self.amount_paise <= MAX_AMOUNT_PAISE:
            raise PacketValidationError("amount_paise outside allowed range")

        if not isinstance(self.nonce, str) or not _HEX64_RE.fullmatch(self.nonce):
            raise PacketValidationError("nonce must be 64 lowercase hex characters")

        for label, ts in (
            ("created_at_ms", self.created_at_ms),
            ("expires_at_ms", self.expires_at_ms),
        ):
            if isinstance(ts, bool) or not isinstance(ts, int):
                raise PacketValidationError(f"{label} must be an integer")
        if self.expires_at_ms <= self.created_at_ms:
            raise PacketValidationError("expires_at_ms must be after created_at_ms")
        if self.expires_at_ms - self.created_at_ms > MAX_TTL_SECONDS * 1000:
            raise PacketValidationError("TTL exceeds the maximum allowed window")

        if not isinstance(self.memo, str) or len(self.memo) > 128:
            raise PacketValidationError("memo must be a string of at most 128 characters")
        if "\x00" in self.memo:
            raise PacketValidationError("memo contains a null byte")

    def canonical(self) -> bytes:
        return canonical_json(self.to_dict())


@dataclass(frozen=True)
class OpenedPayment:
    payload: PaymentPayload
    sender_signature: bytes
    signed_bytes: bytes
    envelope_id: str


@dataclass(frozen=True)
class SealedEnvelope:
    """The opaque object a relay carries.

    ``hops_left`` and ``route`` are routing metadata, not financial fields.
    They are intentionally outside the ciphertext.  The bank never trusts them
    for security decisions; the fraud engine treats hop count as a weak signal.
    """

    version: int
    wrapped_key: str
    iv: str
    ciphertext: str
    created_at_ms: int
    hops_left: int = DEFAULT_MAX_HOPS
    route: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "wrapped_key": self.wrapped_key,
            "iv": self.iv,
            "ciphertext": self.ciphertext,
            "created_at_ms": self.created_at_ms,
            "hops_left": self.hops_left,
            "route": list(self.route),
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "SealedEnvelope":
        if not isinstance(value, dict):
            raise PacketValidationError("envelope must be an object")
        required = {"version", "wrapped_key", "iv", "ciphertext", "created_at_ms"}
        missing = required - set(value)
        if missing:
            raise PacketValidationError(f"missing envelope fields: {sorted(missing)}")
        route = value.get("route", [])
        if not isinstance(route, (list, tuple)):
            raise PacketValidationError("route must be a list")
        envelope = cls(
            version=int(value["version"]),
            wrapped_key=value["wrapped_key"],
            iv=value["iv"],
            ciphertext=value["ciphertext"],
            created_at_ms=int(value["created_at_ms"]),
            hops_left=int(value.get("hops_left", DEFAULT_MAX_HOPS)),
            route=tuple(str(hop) for hop in route),
        )
        if envelope.version != ENVELOPE_VERSION:
            raise PacketValidationError("unsupported envelope version")
        if envelope.hops_left < 0:
            raise PacketValidationError("hops_left cannot be negative")
        if envelope.created_at_ms <= 0:
            raise PacketValidationError("created_at_ms must be positive")
        return envelope

    @property
    def envelope_id(self) -> str:
        """Content hash used by relays to suppress forwarding loops."""
        import hashlib

        digest = hashlib.sha256()
        for part in (
            str(self.version).encode("ascii"),
            b64d(self.wrapped_key),
            b64d(self.iv),
            b64d(self.ciphertext),
        ):
            digest.update(len(part).to_bytes(4, "big"))
            digest.update(part)
        return digest.hexdigest()

    def with_hop(self, node_id: str) -> "SealedEnvelope":
        if self.hops_left <= 0:
            raise ValueError("packet has no hops left")
        return replace(
            self,
            hops_left=self.hops_left - 1,
            route=self.route + (node_id,),
        )

    def is_stale(self, at_ms: int | None = None, max_age_ms: int = MAX_TTL_SECONDS * 1000) -> bool:
        at = now_ms() if at_ms is None else at_ms
        # Relays do not know the inner TTL, so they use the protocol maximum.
        # A future-dated envelope is also dropped.
        return self.created_at_ms + max_age_ms < at or self.created_at_ms > at + MAX_CLOCK_SKEW_MS


def seal_payment(
    payload: PaymentPayload,
    sender_private_key: ed25519.Ed25519PrivateKey,
    bank_public_key: rsa.RSAPublicKey,
    *,
    max_hops: int = DEFAULT_MAX_HOPS,
) -> SealedEnvelope:
    payload.validate()
    signature = crypto.sign_ed25519(
        sender_private_key, PAYMENT_SIGNING_PREFIX + payload.canonical()
    )
    inner = {
        "schema": SCHEMA_VERSION,
        "payload": payload.to_dict(),
        "signature": b64e(signature),
    }
    aes_key = crypto.new_aes_key()
    iv = crypto.new_gcm_iv()
    ciphertext = crypto.aes_gcm_encrypt(
        aes_key, iv, canonical_json(inner), ENVELOPE_AAD
    )
    wrapped = crypto.wrap_key(bank_public_key, aes_key)
    return SealedEnvelope(
        version=ENVELOPE_VERSION,
        wrapped_key=b64e(wrapped),
        iv=b64e(iv),
        ciphertext=b64e(ciphertext),
        created_at_ms=payload.created_at_ms,
        hops_left=max_hops,
    )


def open_payment(
    envelope: SealedEnvelope, bank_private_key: rsa.RSAPrivateKey
) -> OpenedPayment:
    try:
        wrapped = b64d(envelope.wrapped_key)
        iv = b64d(envelope.iv)
        ciphertext = b64d(envelope.ciphertext)
    except ValueError as exc:
        raise crypto.MalformedCrypto("envelope contains invalid base64") from exc

    aes_key = crypto.unwrap_key(bank_private_key, wrapped)
    plaintext = crypto.aes_gcm_decrypt(aes_key, iv, ciphertext, ENVELOPE_AAD)

    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise crypto.MalformedCrypto("decrypted payload is not valid JSON") from exc
    if not isinstance(inner, dict) or inner.get("schema") != SCHEMA_VERSION:
        raise crypto.MalformedCrypto("unsupported inner schema")
    try:
        payload = PaymentPayload.from_dict(inner.get("payload", {}))
        signature = b64d(inner["signature"])
    except (KeyError, ValueError, TypeError, PacketValidationError) as exc:
        raise crypto.MalformedCrypto("inner payment payload is invalid") from exc
    if len(signature) != 64:
        raise crypto.MalformedCrypto("Ed25519 signature has the wrong length")

    return OpenedPayment(
        payload=payload,
        sender_signature=signature,
        signed_bytes=PAYMENT_SIGNING_PREFIX + payload.canonical(),
        envelope_id=envelope.envelope_id,
    )


def verify_sender_signature(
    opened: OpenedPayment, public_key: ed25519.Ed25519PublicKey
) -> bool:
    return crypto.verify_ed25519(
        public_key, opened.sender_signature, opened.signed_bytes
    )
