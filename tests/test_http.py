from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

from meshpaysim.bank import BankServer
from meshpaysim.bank_http import BankHTTPServer
from meshpaysim.client import HttpBankClient
from meshpaysim.config import Status
from meshpaysim.packet import PaymentPayload, seal_payment
from tests.conftest import AMOUNT, RECEIVER, SENDER, FIXED_NOW_MS


def test_http_bank_accepts_payment_and_absorbs_duplicate():
    bank = BankServer(clock=lambda: FIXED_NOW_MS)
    bank.create_account(SENDER, 1_000_000)
    bank.create_account(RECEIVER, 0)
    sender_key = bank.register_new_device(SENDER)

    with BankHTTPServer(bank) as server:
        client = HttpBankClient(server.url)
        payload = PaymentPayload.create(
            SENDER, RECEIVER, AMOUNT, created_at_ms=FIXED_NOW_MS
        )
        envelope = seal_payment(payload, sender_key, client.encryption_public_key())

        first = client.submit(envelope, observed_hops=3)
        second = client.submit(envelope, observed_hops=3)

        assert first.status == Status.APPROVED
        assert first.hops_observed == 3
        assert second.status == Status.DUPLICATE
        assert first.receipt is not None
        assert client.verify_receipt(first.receipt)
        assert bank.balance(SENDER) == 1_000_000 - AMOUNT
        assert bank.balance(RECEIVER) == AMOUNT

        with urllib.request.urlopen(f"{server.url}/health", timeout=5) as response:
            health = json.loads(response.read().decode())
        assert health["status"] == "ok"
        assert health["bank"]["ledger_transactions"] == 1


def test_http_bank_rejects_malformed_json():
    bank = BankServer(clock=lambda: FIXED_NOW_MS)
    with BankHTTPServer(bank) as server:
        request = urllib.request.Request(
            f"{server.url}/v1/payments",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(request, timeout=5)
        assert exc.value.code == 400
        body = json.loads(exc.value.read().decode())
        assert body["status"] == Status.MALFORMED


def test_http_bank_unknown_route_returns_404():
    bank = BankServer(clock=lambda: FIXED_NOW_MS)
    with BankHTTPServer(bank) as server:
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"{server.url}/nope", timeout=5)
        assert exc.value.code == 404
