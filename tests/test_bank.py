from __future__ import annotations

import uuid
from dataclasses import replace

from meshpaysim import crypto
from meshpaysim.bank import BankServer
from meshpaysim.config import Status
from meshpaysim.fraud import FraudEngine
from meshpaysim.packet import PaymentPayload, seal_payment
from meshpaysim.util import b64d, b64e
from tests.conftest import AMOUNT, RECEIVER, SENDER, make_packet


def test_approved_payment_moves_money_and_signs_receipt(funded_bank):
    bank, key = funded_bank
    payload, envelope = make_packet(bank, key)
    result = bank.submit(envelope)

    assert result.status == Status.APPROVED
    assert result.packet_id == payload.packet_id
    assert bank.balance(SENDER) == 1_000_000 - AMOUNT
    assert bank.balance(RECEIVER) == AMOUNT
    assert len(bank.ledger) == 1
    assert result.receipt is not None
    assert result.receipt.status == Status.APPROVED
    assert bank.verify_receipt(result.receipt)


def test_duplicate_returns_stored_result_without_moving_money(funded_bank):
    bank, key = funded_bank
    _, envelope = make_packet(bank, key)
    first = bank.submit(envelope)
    second = bank.submit(envelope)

    assert first.status == Status.APPROVED
    assert second.status == Status.DUPLICATE
    assert second.original_status == Status.APPROVED
    assert second.receipt is not None
    assert second.receipt.receipt_id == first.receipt.receipt_id
    assert bank.balance(SENDER) == 1_000_000 - AMOUNT
    assert bank.balance(RECEIVER) == AMOUNT
    assert len(bank.ledger) == 1
    assert bank.stats()["by_status"] == {Status.APPROVED: 1, Status.DUPLICATE: 1}


def test_insufficient_funds_does_not_move_money(funded_bank):
    bank, key = funded_bank
    _, envelope = make_packet(bank, key, amount=2_000_000)
    result = bank.submit(envelope)

    assert result.status == Status.INSUFFICIENT_FUNDS
    assert bank.balance(SENDER) == 1_000_000
    assert bank.balance(RECEIVER) == 0
    assert bank.ledger == []
    # The packet ID is still consumed: retrying the same packet must not
    # suddenly succeed after a top-up.
    bank.top_up(SENDER, 2_000_000)
    retry = bank.submit(envelope)
    assert retry.status == Status.DUPLICATE
    assert retry.original_status == Status.INSUFFICIENT_FUNDS
    assert bank.balance(SENDER) == 3_000_000


def test_expired_packet_is_rejected(funded_bank, fixed_now):
    bank, key = funded_bank
    _, envelope = make_packet(
        bank,
        key,
        created_at_ms=fixed_now - 10_000,
        ttl_seconds=1,
    )
    result = bank.submit(envelope)
    assert result.status == Status.EXPIRED
    assert bank.ledger == []


def test_future_dated_packet_is_rejected(funded_bank, fixed_now):
    bank, key = funded_bank
    _, envelope = make_packet(bank, key, created_at_ms=fixed_now + 120_000)
    result = bank.submit(envelope)
    assert result.status == Status.INVALID
    assert bank.ledger == []


def test_nonce_reuse_with_new_packet_id_is_replay(funded_bank):
    bank, key = funded_bank
    payload, first_envelope = make_packet(bank, key)
    reused = replace(payload, packet_id=str(uuid.uuid4()))
    reused.validate()
    second_envelope = seal_payment(reused, key, bank.encryption_public_key)

    first = bank.submit(first_envelope)
    second = bank.submit(second_envelope)
    assert first.status == Status.APPROVED
    assert second.status == Status.REPLAY
    assert bank.balance(SENDER) == 1_000_000 - AMOUNT
    assert len(bank.ledger) == 1


def test_unknown_receiver_is_rejected(funded_bank):
    bank, key = funded_bank
    _, envelope = make_packet(bank, key, receiver="ghost@demo")
    result = bank.submit(envelope)
    assert result.status == Status.UNKNOWN_ACCOUNT
    assert bank.ledger == []


def test_unknown_sender_without_device_is_rejected(funded_bank):
    bank, _ = funded_bank
    attacker = crypto.generate_ed25519_keypair()
    payload = PaymentPayload.create("ghost@demo", RECEIVER, 10_000, created_at_ms=bank.now_ms())
    envelope = seal_payment(payload, attacker, bank.encryption_public_key)
    result = bank.submit(envelope)
    assert result.status == Status.UNKNOWN_ACCOUNT
    assert bank.ledger == []


def test_forged_sender_signature_is_rejected(funded_bank):
    bank, _ = funded_bank
    attacker = crypto.generate_ed25519_keypair()
    payload = PaymentPayload.create(SENDER, RECEIVER, AMOUNT, created_at_ms=bank.now_ms())
    envelope = seal_payment(payload, attacker, bank.encryption_public_key)
    result = bank.submit(envelope)
    assert result.status == Status.BAD_SIGNATURE
    assert bank.balance(SENDER) == 1_000_000
    assert bank.ledger == []


def test_tampered_ciphertext_is_rejected(funded_bank):
    bank, key = funded_bank
    _, envelope = make_packet(bank, key)
    raw = bytearray(b64d(envelope.ciphertext))
    raw[0] ^= 0x01
    tampered = replace(envelope, ciphertext=b64e(bytes(raw)))
    result = bank.submit(tampered)
    assert result.status == Status.TAMPERED
    assert bank.ledger == []


def test_flagged_approval_uses_custom_threshold(fixed_now):
    bank = BankServer(
        clock=lambda: fixed_now,
        fraud_engine=FraudEngine(flag_threshold=1, block_threshold=100),
    )
    bank.create_account(SENDER, 1_000_000)
    bank.create_account(RECEIVER, 0)
    key = bank.register_new_device(SENDER)
    _, envelope = make_packet(bank, key)
    result = bank.submit(envelope)
    assert result.status == Status.FLAGGED_APPROVED
    assert result.risk_score >= 1
    assert bank.balance(RECEIVER) == AMOUNT


def test_blocked_fraud_does_not_move_money(fixed_now):
    bank = BankServer(
        clock=lambda: fixed_now,
        fraud_engine=FraudEngine(flag_threshold=0, block_threshold=1),
    )
    bank.create_account(SENDER, 1_000_000)
    bank.create_account(RECEIVER, 0)
    key = bank.register_new_device(SENDER)
    _, envelope = make_packet(bank, key)
    result = bank.submit(envelope)
    assert result.status == Status.BLOCKED_FRAUD
    assert result.risk_score >= 1
    assert bank.balance(SENDER) == 1_000_000
    assert bank.ledger == []


def test_forged_receipt_fails_verification(funded_bank):
    bank, key = funded_bank
    _, envelope = make_packet(bank, key)
    result = bank.submit(envelope)
    assert result.receipt is not None
    raw = bytearray(b64d(result.receipt.bank_signature))
    raw[0] ^= 0x01
    forged = replace(result.receipt, bank_signature=b64e(bytes(raw)))
    assert not bank.verify_receipt(forged)


def test_reset_state_restores_balances_and_clears_state(funded_bank):
    bank, key = funded_bank
    _, envelope = make_packet(bank, key)
    bank.submit(envelope)
    assert bank.balance(SENDER) == 1_000_000 - AMOUNT
    bank.reset_state()
    assert bank.balance(SENDER) == 1_000_000
    assert bank.balance(RECEIVER) == 0
    assert bank.ledger == []
    assert bank.audit == []
    assert bank.stats()["processed_packet_ids"] == 0
