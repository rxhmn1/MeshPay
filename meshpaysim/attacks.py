"""Adversarial tests expressed as runnable scenarios.

Each attack gets a fresh bank so that its balance delta is unambiguous.  The
``passed`` flag means both "the bank returned the expected rejection" **and**
"no unintended money moved".
"""

from __future__ import annotations

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric import ed25519

from . import crypto
from .bank import BankServer, BankResult
from .client import InProcessBankClient
from .config import Status
from .packet import PaymentPayload, SealedEnvelope, seal_payment
from .util import b64d, b64e, now_ms

AMOUNT = 50_000  # Rs 500 in paise
OPENING_BALANCE = 1_000_000  # Rs 10,000


@dataclass(frozen=True)
class AttackCheck:
    name: str
    description: str
    expected: str
    attempts: int
    observed: dict[str, int]
    sender_delta_paise: int
    receiver_delta_paise: int
    total_supply_delta_paise: int
    passed: bool
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "expected": self.expected,
            "attempts": self.attempts,
            "observed": self.observed,
            "sender_delta_paise": self.sender_delta_paise,
            "receiver_delta_paise": self.receiver_delta_paise,
            "total_supply_delta_paise": self.total_supply_delta_paise,
            "passed": self.passed,
            "notes": list(self.notes),
        }


@dataclass
class AttackScenario:
    bank: BankServer
    client: InProcessBankClient
    sender_vpa: str
    receiver_vpa: str
    sender_key: ed25519.Ed25519PrivateKey
    initial_sender: int
    initial_receiver: int
    amount: int = AMOUNT

    @classmethod
    def fresh(cls, *, amount: int = AMOUNT, balance: int = OPENING_BALANCE) -> "AttackScenario":
        bank = BankServer()
        bank.create_account("asha@demo", balance)
        bank.create_account("ravi@demo", 0)
        sender_key = bank.register_new_device("asha@demo")
        return cls(
            bank=bank,
            client=InProcessBankClient(bank),
            sender_vpa="asha@demo",
            receiver_vpa="ravi@demo",
            sender_key=sender_key,
            initial_sender=balance,
            initial_receiver=0,
            amount=amount,
        )

    def payload(
        self,
        *,
        amount: int | None = None,
        ttl_seconds: int = 120,
        created_at_ms: int | None = None,
        sender_vpa: str | None = None,
        receiver_vpa: str | None = None,
        nonce: str | None = None,
        packet_id: str | None = None,
    ) -> PaymentPayload:
        payload = PaymentPayload.create(
            sender_vpa or self.sender_vpa,
            receiver_vpa or self.receiver_vpa,
            self.amount if amount is None else amount,
            ttl_seconds=ttl_seconds,
            created_at_ms=created_at_ms,
        )
        updates: dict[str, Any] = {}
        if nonce is not None:
            updates["nonce"] = nonce
        if packet_id is not None:
            updates["packet_id"] = packet_id
        if updates:
            payload = replace(payload, **updates)
        payload.validate()
        return payload

    def seal(
        self,
        payload: PaymentPayload | None = None,
        *,
        signing_key: ed25519.Ed25519PrivateKey | None = None,
    ) -> SealedEnvelope:
        return seal_payment(
            payload or self.payload(),
            signing_key or self.sender_key,
            self.bank.encryption_public_key,
        )

    def balances(self) -> tuple[int, int]:
        return self.bank.balance(self.sender_vpa), self.bank.balance(self.receiver_vpa)

    def deltas(self) -> tuple[int, int, int]:
        sender, receiver = self.balances()
        return (
            sender - self.initial_sender,
            receiver - self.initial_receiver,
            (sender + receiver) - (self.initial_sender + self.initial_receiver),
        )

    def check(
        self,
        name: str,
        description: str,
        expected: str,
        results: list[BankResult],
        *,
        attempts: int | None = None,
        passed_extra: bool = True,
        notes: tuple[str, ...] = (),
    ) -> AttackCheck:
        counts: dict[str, int] = {}
        for result in results:
            counts[result.status] = counts.get(result.status, 0) + 1
        sender_delta, receiver_delta, supply_delta = self.deltas()
        return AttackCheck(
            name=name,
            description=description,
            expected=expected,
            attempts=len(results) if attempts is None else attempts,
            observed=dict(sorted(counts.items())),
            sender_delta_paise=sender_delta,
            receiver_delta_paise=receiver_delta,
            total_supply_delta_paise=supply_delta,
            passed=passed_extra and supply_delta == 0,
            notes=notes,
        )


def attack_replay(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    envelope = scenario.seal()
    first = scenario.bank.submit(envelope)
    second = scenario.bank.submit(envelope)
    passed = (
        first.status == Status.APPROVED
        and second.status == Status.DUPLICATE
        and second.original_status == Status.APPROVED
        and scenario.deltas() == (-scenario.amount, scenario.amount, 0)
    )
    return scenario.check(
        "Exact replay",
        "Submit an already-approved envelope a second time.",
        "First copy APPROVED, second DUPLICATE, exactly one debit.",
        [first, second],
        passed_extra=passed,
        notes=("The stored result is returned; the ledger is not touched again.",),
    )


def attack_nonce_reuse(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    first_payload = scenario.payload()
    second_payload = replace(
        first_payload,
        packet_id=str(uuid.uuid4()),
        # Same nonce, different packet ID: idempotency alone would miss this.
    )
    second_payload.validate()
    first = scenario.bank.submit(scenario.seal(first_payload))
    second = scenario.bank.submit(scenario.seal(second_payload))
    passed = (
        first.status == Status.APPROVED
        and second.status == Status.REPLAY
        and scenario.deltas() == (-scenario.amount, scenario.amount, 0)
    )
    return scenario.check(
        "Nonce reuse with a new packet ID",
        "A buggy or malicious sender reuses the nonce but changes the packet ID.",
        "First APPROVED, second REPLAY because the nonce store is independent.",
        [first, second],
        passed_extra=passed,
        notes=("This is why the packet ID and the nonce are both checked.",),
    )


def attack_duplicate_flood(seed: int = 1, workers: int = 50) -> AttackCheck:
    scenario = AttackScenario.fresh()
    envelope = scenario.seal()
    barrier = threading.Barrier(workers)

    def deliver(_: int) -> BankResult:
        barrier.wait(timeout=10)
        return scenario.bank.submit(envelope)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(deliver, range(workers)))

    approved = sum(1 for result in results if result.status == Status.APPROVED)
    duplicates = sum(1 for result in results if result.status == Status.DUPLICATE)
    passed = (
        approved == 1
        and duplicates == workers - 1
        and scenario.deltas() == (-scenario.amount, scenario.amount, 0)
    )
    return scenario.check(
        "Concurrent duplicate flood",
        f"Fire {workers} identical copies at the bank at the same instant.",
        "Exactly one APPROVED, the rest DUPLICATE, one debit.",
        results,
        passed_extra=passed,
        notes=(
            "The packet-ID reservation and balance mutation happen under one lock.",
            "A check-then-record implementation would let multiple copies through.",
        ),
    )


def attack_tamper_ciphertext(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    envelope = scenario.seal()
    raw = bytearray(b64d(envelope.ciphertext))
    raw[0] ^= 0x01
    tampered = replace(envelope, ciphertext=b64e(bytes(raw)))
    result = scenario.bank.submit(tampered)
    passed = (
        result.status == Status.TAMPERED
        and scenario.deltas() == (0, 0, 0)
    )
    return scenario.check(
        "Ciphertext tampering",
        "A relay flips one byte of the encrypted payload.",
        "TAMPERED from AES-GCM authentication; no money moves.",
        [result],
        passed_extra=passed,
    )


def attack_tamper_wrapped_key(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    envelope = scenario.seal()
    raw = bytearray(b64d(envelope.wrapped_key))
    raw[0] ^= 0x01
    tampered = replace(envelope, wrapped_key=b64e(bytes(raw)))
    result = scenario.bank.submit(tampered)
    passed = (
        result.status == Status.TAMPERED
        and scenario.deltas() == (0, 0, 0)
    )
    return scenario.check(
        "Wrapped-key tampering",
        "A relay corrupts the RSA-wrapped AES key.",
        "TAMPERED during RSA-OAEP unwrap; no money moves.",
        [result],
        passed_extra=passed,
    )


def attack_expired(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    payload = scenario.payload(
        ttl_seconds=1,
        created_at_ms=now_ms() - 10_000,
    )
    result = scenario.bank.submit(scenario.seal(payload))
    passed = result.status == Status.EXPIRED and scenario.deltas() == (0, 0, 0)
    return scenario.check(
        "Expired packet",
        "A packet captured yesterday is replayed today.",
        "EXPIRED from the TTL check; no money moves.",
        [result],
        passed_extra=passed,
        notes=("TTL alone still allows replays inside the window, hence the nonce.",),
    )


def attack_future_dated(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    payload = scenario.payload(created_at_ms=now_ms() + 120_000)
    result = scenario.bank.submit(scenario.seal(payload))
    passed = result.status == Status.INVALID and scenario.deltas() == (0, 0, 0)
    return scenario.check(
        "Future-dated packet",
        "An attacker tries to mint a packet that stays valid for a long time.",
        "INVALID because the timestamp exceeds the allowed clock skew.",
        [result],
        passed_extra=passed,
    )


def attack_forged_sender(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    attacker_key = crypto.generate_ed25519_keypair()
    forged_payload = scenario.payload()
    # Encrypt with the bank's public key (anyone can do that), but sign with
    # the attacker's key.  The bank looks up the victim's registered key.
    forged_envelope = scenario.seal(forged_payload, signing_key=attacker_key)
    result = scenario.bank.submit(forged_envelope)
    passed = result.status == Status.BAD_SIGNATURE and scenario.deltas() == (0, 0, 0)
    return scenario.check(
        "Forged sender signature",
        "An attacker encrypts a payment claiming to be another user.",
        "BAD_SIGNATURE because encryption does not authenticate the sender.",
        [result],
        passed_extra=passed,
        notes=("This is the gap Ed25519 signatures close.",),
    )


def attack_unknown_account(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    attacker_key = crypto.generate_ed25519_keypair()
    payload = scenario.payload(sender_vpa="ghost@demo")
    result = scenario.bank.submit(scenario.seal(payload, signing_key=attacker_key))
    passed = result.status == Status.UNKNOWN_ACCOUNT and scenario.deltas() == (0, 0, 0)
    return scenario.check(
        "Unknown sender",
        "A packet claims a VPA that has no registered device.",
        "UNKNOWN_ACCOUNT; nothing is debited.",
        [result],
        passed_extra=passed,
    )


def attack_forged_receipt(seed: int = 1) -> AttackCheck:
    scenario = AttackScenario.fresh()
    result = scenario.bank.submit(scenario.seal())
    assert result.receipt is not None
    raw = bytearray(b64d(result.receipt.bank_signature))
    raw[0] ^= 0x01
    forged = replace(result.receipt, bank_signature=b64e(bytes(raw)))
    verifies = scenario.bank.verify_receipt(forged)
    passed = result.status == Status.APPROVED and not verifies
    check = scenario.check(
        "Forged bank receipt",
        "A relay or receiver alters the bank's signature on the approval receipt.",
        "RSA-PSS verification fails; the underlying payment is still valid.",
        [result],
        passed_extra=passed,
        notes=("Receipts are signed so the sender can prove the bank approved.",),
    )
    # The legitimate payment was approved, but the forged receipt itself was
    # rejected.  Show that outcome so the attack chart is not misleading.
    return replace(check, observed={"RECEIPT_REJECTED": 1})


ATTACKS: list[Callable[..., AttackCheck]] = [
    attack_replay,
    attack_nonce_reuse,
    attack_duplicate_flood,
    attack_tamper_ciphertext,
    attack_tamper_wrapped_key,
    attack_expired,
    attack_future_dated,
    attack_forged_sender,
    attack_unknown_account,
    attack_forged_receipt,
]


def run_all_attacks() -> list[AttackCheck]:
    return [attack() for attack in ATTACKS]
