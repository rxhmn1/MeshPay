"""Shared pytest fixtures and helpers."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from meshpaysim.bank import BankServer
from meshpaysim.client import InProcessBankClient
from meshpaysim.packet import PaymentPayload, seal_payment

FIXED_NOW_MS = int(datetime(2026, 12, 12, 14, 0, tzinfo=timezone.utc).timestamp() * 1000)
SENDER = "asha@demo"
RECEIVER = "ravi@demo"
AMOUNT = 50_000


@pytest.fixture
def fixed_now() -> int:
    return FIXED_NOW_MS


@pytest.fixture
def bank(fixed_now: int) -> BankServer:
    return BankServer(clock=lambda: fixed_now)


@pytest.fixture
def funded_bank(bank: BankServer):
    bank.create_account(SENDER, 1_000_000)
    bank.create_account(RECEIVER, 0)
    sender_key = bank.register_new_device(SENDER)
    return bank, sender_key


@pytest.fixture
def client(funded_bank) -> InProcessBankClient:
    bank, _ = funded_bank
    return InProcessBankClient(bank)


def make_packet(
    bank: BankServer,
    sender_key,
    *,
    sender: str = SENDER,
    receiver: str = RECEIVER,
    amount: int = AMOUNT,
    created_at_ms: int | None = None,
    ttl_seconds: int = 120,
    memo: str = "",
):
    payload = PaymentPayload.create(
        sender,
        receiver,
        amount,
        ttl_seconds=ttl_seconds,
        created_at_ms=bank.now_ms() if created_at_ms is None else created_at_ms,
        memo=memo,
    )
    envelope = seal_payment(payload, sender_key, bank.encryption_public_key)
    return payload, envelope
