from __future__ import annotations

import copy

import pytest

from meshpaysim import crypto
from meshpaysim.config import SCHEMA_VERSION
from meshpaysim.packet import (
    PacketValidationError,
    PaymentPayload,
    SealedEnvelope,
    open_payment,
    seal_payment,
    verify_sender_signature,
)
from meshpaysim.util import b64d, b64e

SENDER = "asha@demo"
RECEIVER = "ravi@demo"


def _payload(**overrides):
    values = {
        "sender_vpa": SENDER,
        "receiver_vpa": RECEIVER,
        "amount_paise": 50_000,
        "ttl_seconds": 120,
    }
    values.update(overrides)
    return PaymentPayload.create(**values)


def test_payload_roundtrip_and_validation():
    payload = _payload()
    assert PaymentPayload.from_dict(payload.to_dict()) == payload
    assert payload.expires_at_ms - payload.created_at_ms == 120_000
    assert len(payload.nonce) == 64


@pytest.mark.parametrize(
    "overrides",
    [
        {"sender_vpa": "not-a-vpa"},
        {"receiver_vpa": "bad@"},
        {"amount_paise": 0},
        {"amount_paise": -1},
        {"amount_paise": True},
        {"ttl_seconds": 0},
        {"ttl_seconds": 301},
        {"memo": "x" * 129},
    ],
)
def test_payload_rejects_invalid_fields(overrides):
    with pytest.raises(PacketValidationError):
        _payload(**overrides)


def test_sender_and_receiver_must_differ():
    with pytest.raises(PacketValidationError):
        _payload(receiver_vpa=SENDER)


def test_seal_and_open_roundtrip(funded_bank):
    bank, key = funded_bank
    payload = _payload()
    envelope = seal_payment(payload, key, bank.encryption_public_key)
    opened = open_payment(envelope, bank._encryption_private)
    assert opened.payload == payload
    assert verify_sender_signature(opened, key.public_key())


def test_wrong_sender_key_fails_verification(funded_bank):
    bank, key = funded_bank
    attacker = crypto.generate_ed25519_keypair()
    payload = _payload()
    envelope = seal_payment(payload, attacker, bank.encryption_public_key)
    opened = open_payment(envelope, bank._encryption_private)
    assert not verify_sender_signature(opened, key.public_key())


def test_ciphertext_tamper_is_detected(funded_bank):
    bank, key = funded_bank
    envelope = seal_payment(_payload(), key, bank.encryption_public_key)
    raw = bytearray(b64d(envelope.ciphertext))
    raw[-1] ^= 0x01
    tampered = SealedEnvelope.from_dict(
        {**envelope.to_dict(), "ciphertext": b64e(bytes(raw))}
    )
    with pytest.raises(crypto.TamperDetected):
        open_payment(tampered, bank._encryption_private)


def test_wrong_bank_key_cannot_open(funded_bank):
    bank, key = funded_bank
    envelope = seal_payment(_payload(), key, bank.encryption_public_key)
    other_bank = crypto.generate_rsa_keypair()
    with pytest.raises(crypto.TamperDetected):
        open_payment(envelope, other_bank)


def test_envelope_json_roundtrip_and_stable_id(funded_bank):
    bank, key = funded_bank
    envelope = seal_payment(_payload(), key, bank.encryption_public_key)
    restored = SealedEnvelope.from_dict(envelope.to_dict())
    assert restored == envelope
    hopped = envelope.with_hop("relay-01")
    assert hopped.hops_left == envelope.hops_left - 1
    assert hopped.route == ("relay-01",)
    assert hopped.envelope_id == envelope.envelope_id


def test_envelope_staleness_and_hop_limit(funded_bank):
    bank, key = funded_bank
    payload = _payload()
    envelope = seal_payment(payload, key, bank.encryption_public_key)
    assert not envelope.is_stale(at_ms=payload.created_at_ms)
    assert envelope.is_stale(at_ms=payload.created_at_ms + 301_000)
    assert envelope.is_stale(at_ms=payload.created_at_ms - 120_000)
    for index in range(envelope.hops_left):
        envelope = envelope.with_hop(f"relay-{index}")
    with pytest.raises(ValueError):
        envelope.with_hop("too-far")


def test_envelope_rejects_bad_schema(funded_bank):
    bank, key = funded_bank
    envelope = seal_payment(_payload(), key, bank.encryption_public_key)
    data = copy.deepcopy(envelope.to_dict())
    data["version"] = 99
    with pytest.raises(PacketValidationError):
        SealedEnvelope.from_dict(data)
    assert SCHEMA_VERSION.startswith("meshpaysim")
