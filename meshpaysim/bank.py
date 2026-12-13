"""Mock bank: authenticated decryption, exactly-once settlement, fraud checks.

The critical section is ``submit``.  Inside one lock the bank:

1. checks the packet ID and reserves it before any balance change,
2. checks TTL, nonce, accounts and funds,
3. scores fraud,
4. debits and credits once,
5. stores the terminal result and returns it.

Every later copy of the same packet ID gets the stored result with status
``DUPLICATE``.  In a production system the reservation would be a database
unique constraint, a Redis ``SETNX``, or an equivalent atomic primitive.
"""

from __future__ import annotations

import statistics
import threading
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from . import crypto, packet
from .config import (
    MAX_CLOCK_SKEW_MS,
    RECEIPT_SCHEMA_VERSION,
    RECEIPT_SIGNING_PREFIX,
    Status,
    STATUS_DESCRIPTIONS,
)
from .fraud import FraudEngine, FraudFeatures, RiskAssessment
from .packet import PaymentPayload, SealedEnvelope, is_valid_vpa
from .util import b64d, b64e, canonical_json, now_ms

_PENDING = object()


@dataclass(frozen=True)
class Receipt:
    schema: str
    receipt_id: str
    packet_id: str
    status: str
    amount_paise: int
    sender_vpa: str
    receiver_vpa: str
    issued_at_ms: int
    bank_signature: str = ""

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "receipt_id": self.receipt_id,
            "packet_id": self.packet_id,
            "status": self.status,
            "amount_paise": self.amount_paise,
            "sender_vpa": self.sender_vpa,
            "receiver_vpa": self.receiver_vpa,
            "issued_at_ms": self.issued_at_ms,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned_dict(), "bank_signature": self.bank_signature}

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Receipt":
        required = {
            "schema",
            "receipt_id",
            "packet_id",
            "status",
            "amount_paise",
            "sender_vpa",
            "receiver_vpa",
            "issued_at_ms",
        }
        missing = required - set(value)
        if missing:
            raise ValueError(f"receipt missing fields: {sorted(missing)}")
        if value["schema"] != RECEIPT_SCHEMA_VERSION:
            raise ValueError("unsupported receipt schema")
        return cls(
            schema=value["schema"],
            receipt_id=value["receipt_id"],
            packet_id=value["packet_id"],
            status=value["status"],
            amount_paise=int(value["amount_paise"]),
            sender_vpa=value["sender_vpa"],
            receiver_vpa=value["receiver_vpa"],
            issued_at_ms=int(value["issued_at_ms"]),
            bank_signature=value.get("bank_signature", ""),
        )


@dataclass(frozen=True)
class BankResult:
    status: str
    message: str
    packet_id: str | None = None
    sender_vpa: str = ""
    receiver_vpa: str = ""
    amount_paise: int = 0
    risk_score: int = 0
    risk_band: str = "low"
    risk_flags: tuple[str, ...] = ()
    risk_explanations: tuple[str, ...] = ()
    receipt: Receipt | None = None
    original_status: str | None = None
    ledger_id: str | None = None
    hops_observed: int = 0

    @property
    def approved(self) -> bool:
        return self.status in {Status.APPROVED, Status.FLAGGED_APPROVED}

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "message": self.message,
            "packet_id": self.packet_id,
            "sender_vpa": self.sender_vpa,
            "receiver_vpa": self.receiver_vpa,
            "amount_paise": self.amount_paise,
            "risk_score": self.risk_score,
            "risk_band": self.risk_band,
            "risk_flags": list(self.risk_flags),
            "risk_explanations": list(self.risk_explanations),
            "receipt": self.receipt.to_dict() if self.receipt else None,
            "original_status": self.original_status,
            "ledger_id": self.ledger_id,
            "hops_observed": self.hops_observed,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "BankResult":
        receipt_value = value.get("receipt")
        return cls(
            status=value["status"],
            message=value.get("message", ""),
            packet_id=value.get("packet_id"),
            sender_vpa=value.get("sender_vpa", ""),
            receiver_vpa=value.get("receiver_vpa", ""),
            amount_paise=int(value.get("amount_paise", 0)),
            risk_score=int(value.get("risk_score", 0)),
            risk_band=value.get("risk_band", "low"),
            risk_flags=tuple(value.get("risk_flags", [])),
            risk_explanations=tuple(value.get("risk_explanations", [])),
            receipt=Receipt.from_dict(receipt_value) if receipt_value else None,
            original_status=value.get("original_status"),
            ledger_id=value.get("ledger_id"),
            hops_observed=int(value.get("hops_observed", 0)),
        )


@dataclass
class Account:
    vpa: str
    initial_balance_paise: int
    balance_paise: int
    history: list[dict[str, Any]] = field(default_factory=list)


class BankServer:
    """An in-memory bank with atomic, idempotent payment processing."""

    def __init__(
        self,
        *,
        clock: Callable[[], int] | None = None,
        fraud_engine: FraudEngine | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._encryption_private = crypto.generate_rsa_keypair()
        self._signing_private = crypto.generate_rsa_keypair()
        self._clock = clock or now_ms
        self.fraud = fraud_engine or FraudEngine()
        self._accounts: dict[str, Account] = {}
        self._devices: dict[str, ed25519.Ed25519PublicKey] = {}
        self._results: dict[str, BankResult | object] = {}
        self._nonces: dict[str, str] = {}
        self._incidents: defaultdict[str, list[int]] = defaultdict(list)
        self._ledger: list[dict[str, Any]] = []
        self._audit: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ keys
    @property
    def encryption_public_key(self) -> rsa.RSAPublicKey:
        return self._encryption_private.public_key()

    @property
    def signing_public_key(self) -> rsa.RSAPublicKey:
        return self._signing_private.public_key()

    @property
    def encryption_public_pem(self) -> bytes:
        return crypto.rsa_public_pem(self.encryption_public_key)

    @property
    def signing_public_pem(self) -> bytes:
        return crypto.rsa_public_pem(self.signing_public_key)

    def now_ms(self) -> int:
        return int(self._clock())

    # -------------------------------------------------------------- accounts
    def create_account(self, vpa: str, initial_balance_paise: int = 0) -> Account:
        if not is_valid_vpa(vpa):
            raise ValueError(f"invalid VPA: {vpa!r}")
        if isinstance(initial_balance_paise, bool) or not isinstance(initial_balance_paise, int):
            raise ValueError("initial balance must be an integer number of paise")
        if initial_balance_paise < 0:
            raise ValueError("initial balance cannot be negative")
        with self._lock:
            if vpa in self._accounts:
                raise ValueError(f"account already exists: {vpa}")
            account = Account(
                vpa=vpa,
                initial_balance_paise=initial_balance_paise,
                balance_paise=initial_balance_paise,
            )
            self._accounts[vpa] = account
            return account

    def register_device(
        self, vpa: str, public_key: ed25519.Ed25519PublicKey
    ) -> None:
        with self._lock:
            if vpa not in self._accounts:
                raise ValueError(f"unknown account: {vpa}")
            self._devices[vpa] = public_key

    def register_new_device(self, vpa: str) -> ed25519.Ed25519PrivateKey:
        private_key = crypto.generate_ed25519_keypair()
        self.register_device(vpa, private_key.public_key())
        return private_key

    def top_up(self, vpa: str, amount_paise: int) -> int:
        if amount_paise <= 0:
            raise ValueError("top-up must be positive")
        with self._lock:
            account = self._accounts[vpa]
            account.balance_paise += amount_paise
            account.initial_balance_paise += amount_paise
            return account.balance_paise

    def balance(self, vpa: str) -> int:
        with self._lock:
            return self._accounts[vpa].balance_paise

    def account_history(self, vpa: str) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(row) for row in self._accounts[vpa].history]

    def accounts_snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {
                vpa: {"balance_paise": account.balance_paise, "history": len(account.history)}
                for vpa, account in self._accounts.items()
            }

    @property
    def ledger(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(row) for row in self._ledger]

    @property
    def audit(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(row) for row in self._audit]

    def reset_state(self) -> None:
        """Clear transaction state while keeping keys, accounts and devices.

        Experiments reuse one bank (RSA key generation is expensive) and call
        this between independent trials.
        """
        with self._lock:
            for account in self._accounts.values():
                account.balance_paise = account.initial_balance_paise
                account.history.clear()
            self._results.clear()
            self._nonces.clear()
            self._incidents.clear()
            self._ledger.clear()
            self._audit.clear()

    # ------------------------------------------------------------ processing
    def submit(self, envelope: SealedEnvelope, observed_hops: int = 0) -> BankResult:
        observed_hops = max(0, int(observed_hops))
        try:
            opened = packet.open_payment(envelope, self._encryption_private)
        except crypto.TamperDetected:
            return self._reject(
                Status.TAMPERED,
                "Envelope failed authenticated decryption; it was modified or not addressed to this bank.",
                hops=observed_hops,
            )
        except crypto.MalformedCrypto:
            return self._reject(
                Status.MALFORMED,
                "Envelope could not be parsed after decryption.",
                hops=observed_hops,
            )

        payload = opened.payload
        with self._lock:
            device_key = self._devices.get(payload.sender_vpa)
        if device_key is None:
            return self._reject(
                Status.UNKNOWN_ACCOUNT,
                f"No registered device for sender {payload.sender_vpa}.",
                payload=payload,
                hops=observed_hops,
            )
        if not packet.verify_sender_signature(opened, device_key):
            return self._reject(
                Status.BAD_SIGNATURE,
                "Sender device signature did not verify; packet may be forged.",
                payload=payload,
                hops=observed_hops,
            )

        with self._lock:
            existing = self._results.get(payload.packet_id)
            if isinstance(existing, BankResult):
                duplicate = replace(
                    existing,
                    status=Status.DUPLICATE,
                    original_status=existing.status,
                    message=(
                        f"Duplicate of packet {payload.packet_id[:8]}...; "
                        f"original outcome was {existing.status}. No money moved."
                    ),
                    hops_observed=observed_hops,
                )
                self._record_audit(duplicate)
                return duplicate

            # Atomic reservation: this happens before any balance mutation.
            self._results[payload.packet_id] = _PENDING
            try:
                result = self._process_authenticated(payload, observed_hops, opened.envelope_id)
            except Exception as exc:  # pragma: no cover - defensive path
                self._results.pop(payload.packet_id, None)
                result = BankResult(
                    status=Status.BANK_ERROR,
                    message=f"Unexpected bank error: {type(exc).__name__}",
                    packet_id=payload.packet_id,
                    sender_vpa=payload.sender_vpa,
                    receiver_vpa=payload.receiver_vpa,
                    amount_paise=payload.amount_paise,
                    hops_observed=observed_hops,
                )
            self._results[payload.packet_id] = result
            self._record_audit(result)
            return result

    def _process_authenticated(
        self, payload: PaymentPayload, observed_hops: int, envelope_id: str
    ) -> BankResult:
        now = self.now_ms()

        if payload.created_at_ms > now + MAX_CLOCK_SKEW_MS:
            return self._result(
                Status.INVALID,
                "Packet timestamp is too far in the future.",
                payload,
                hops=observed_hops,
            )
        if now > payload.expires_at_ms:
            return self._result(
                Status.EXPIRED,
                f"Packet expired at {payload.expires_at_ms} ms; bank time is {now} ms.",
                payload,
                hops=observed_hops,
            )
        if payload.nonce in self._nonces:
            self._record_incident(payload.sender_vpa, now)
            return self._result(
                Status.REPLAY,
                (
                    f"Nonce already used by packet {self._nonces[payload.nonce][:8]}...; "
                    "replay rejected."
                ),
                payload,
                hops=observed_hops,
            )
        self._nonces[payload.nonce] = payload.packet_id

        sender = self._accounts.get(payload.sender_vpa)
        receiver = self._accounts.get(payload.receiver_vpa)
        if sender is None or receiver is None:
            return self._result(
                Status.UNKNOWN_ACCOUNT,
                "Sender or receiver account is not registered.",
                payload,
                hops=observed_hops,
            )
        if sender.balance_paise < payload.amount_paise:
            return self._result(
                Status.INSUFFICIENT_FUNDS,
                (
                    f"Sender balance {sender.balance_paise} paise is below "
                    f"the amount {payload.amount_paise} paise."
                ),
                payload,
                hops=observed_hops,
            )

        features = self._build_fraud_features(payload, now, observed_hops, sender, receiver)
        assessment = self.fraud.score(features)
        if assessment.blocked:
            return self._result(
                Status.BLOCKED_FRAUD,
                (
                    f"Fraud score {assessment.score}/100 reached the block threshold "
                    f"{self.fraud.block_threshold}."
                ),
                payload,
                hops=observed_hops,
                assessment=assessment,
            )

        status = (
            Status.FLAGGED_APPROVED
            if assessment.score >= self.fraud.flag_threshold
            else Status.APPROVED
        )
        ledger_id = str(uuid.uuid4())
        sender.balance_paise -= payload.amount_paise
        receiver.balance_paise += payload.amount_paise
        sender.history.append(
            {
                "direction": "debit",
                "counterparty_vpa": payload.receiver_vpa,
                "amount_paise": payload.amount_paise,
                "timestamp_ms": now,
                "packet_id": payload.packet_id,
                "status": status,
                "ledger_id": ledger_id,
            }
        )
        receiver.history.append(
            {
                "direction": "credit",
                "counterparty_vpa": payload.sender_vpa,
                "amount_paise": payload.amount_paise,
                "timestamp_ms": now,
                "packet_id": payload.packet_id,
                "status": status,
                "ledger_id": ledger_id,
            }
        )
        self._ledger.append(
            {
                "ledger_id": ledger_id,
                "packet_id": payload.packet_id,
                "envelope_id": envelope_id,
                "sender_vpa": payload.sender_vpa,
                "receiver_vpa": payload.receiver_vpa,
                "amount_paise": payload.amount_paise,
                "timestamp_ms": now,
                "status": status,
                "risk_score": assessment.score,
                "risk_flags": list(assessment.flag_codes),
                "hops_observed": observed_hops,
            }
        )

        receipt = self._issue_receipt(payload, status, now)
        return self._result(
            status,
            STATUS_DESCRIPTIONS[status],
            payload,
            hops=observed_hops,
            assessment=assessment,
            receipt=receipt,
            ledger_id=ledger_id,
        )

    # ------------------------------------------------------------- fraud data
    def _build_fraud_features(
        self,
        payload: PaymentPayload,
        now: int,
        observed_hops: int,
        sender: Account,
        receiver: Account,
    ) -> FraudFeatures:
        debits = [row for row in sender.history if row["direction"] == "debit"]
        amounts = [row["amount_paise"] for row in debits]
        average = statistics.fmean(amounts) if amounts else 0.0
        stddev = statistics.pstdev(amounts) if len(amounts) > 1 else 0.0
        recent_60 = sum(1 for row in debits if now - row["timestamp_ms"] <= 60_000)
        prior_receivers = {row["counterparty_vpa"] for row in debits}
        same_amount = sum(
            1
            for row in debits
            if row["amount_paise"] == payload.amount_paise
            and now - row["timestamp_ms"] <= 600_000
        )
        credits = [row for row in receiver.history if row["direction"] == "credit"]
        fan_in = len(
            {
                row["counterparty_vpa"]
                for row in credits
                if now - row["timestamp_ms"] <= 600_000
            }
        )
        hour = datetime.fromtimestamp(now / 1000).hour
        incidents = sum(1 for ts in self._incidents.get(payload.sender_vpa, []) if now - ts <= 600_000)
        return FraudFeatures(
            amount_paise=payload.amount_paise,
            sender_avg_paise=average,
            sender_std_paise=stddev,
            sender_tx_count=len(debits),
            new_receiver=payload.receiver_vpa not in prior_receivers,
            velocity_60s=recent_60,
            unusual_hour=0 <= hour < 6,
            round_amount=payload.amount_paise % 10_000 == 0 and payload.amount_paise >= 100_000,
            relay_hops=observed_hops,
            receiver_fan_in=fan_in,
            same_amount_count=same_amount,
            recent_incidents=incidents,
            new_account=len(debits) < 2,
        )

    def _record_incident(self, sender_vpa: str, now: int) -> None:
        window = [ts for ts in self._incidents[sender_vpa] if now - ts <= 600_000]
        window.append(now)
        self._incidents[sender_vpa] = window

    # ------------------------------------------------------------- receipts
    def _issue_receipt(self, payload: PaymentPayload, status: str, now: int) -> Receipt:
        unsigned = {
            "schema": RECEIPT_SCHEMA_VERSION,
            "receipt_id": str(uuid.uuid4()),
            "packet_id": payload.packet_id,
            "status": status,
            "amount_paise": payload.amount_paise,
            "sender_vpa": payload.sender_vpa,
            "receiver_vpa": payload.receiver_vpa,
            "issued_at_ms": now,
        }
        signature = crypto.sign_rsa_pss(
            self._signing_private,
            RECEIPT_SIGNING_PREFIX + canonical_json(unsigned),
        )
        return Receipt(**unsigned, bank_signature=b64e(signature))

    def verify_receipt(self, receipt: Receipt) -> bool:
        if receipt.schema != RECEIPT_SCHEMA_VERSION:
            return False
        try:
            signature = b64d(receipt.bank_signature)
        except ValueError:
            return False
        return crypto.verify_rsa_pss(
            self._signing_private.public_key(),
            signature,
            RECEIPT_SIGNING_PREFIX + canonical_json(receipt.unsigned_dict()),
        )

    # -------------------------------------------------------------- helpers
    def _result(
        self,
        status: str,
        message: str,
        payload: PaymentPayload,
        *,
        hops: int = 0,
        assessment: RiskAssessment | None = None,
        receipt: Receipt | None = None,
        ledger_id: str | None = None,
    ) -> BankResult:
        return BankResult(
            status=status,
            message=message,
            packet_id=payload.packet_id,
            sender_vpa=payload.sender_vpa,
            receiver_vpa=payload.receiver_vpa,
            amount_paise=payload.amount_paise,
            risk_score=assessment.score if assessment else 0,
            risk_band=assessment.band if assessment else "low",
            risk_flags=assessment.flag_codes if assessment else (),
            risk_explanations=assessment.explanations if assessment else (),
            receipt=receipt,
            ledger_id=ledger_id,
            hops_observed=hops,
        )

    def _reject(
        self,
        status: str,
        message: str,
        *,
        payload: PaymentPayload | None = None,
        hops: int = 0,
    ) -> BankResult:
        result = BankResult(
            status=status,
            message=message,
            packet_id=payload.packet_id if payload else None,
            sender_vpa=payload.sender_vpa if payload else "",
            receiver_vpa=payload.receiver_vpa if payload else "",
            amount_paise=payload.amount_paise if payload else 0,
            hops_observed=hops,
        )
        with self._lock:
            self._record_audit(result)
        return result

    def _record_audit(self, result: BankResult) -> None:
        self._audit.append(
            {
                "at_ms": self.now_ms(),
                "status": result.status,
                "packet_id": result.packet_id,
                "sender_vpa": result.sender_vpa,
                "receiver_vpa": result.receiver_vpa,
                "amount_paise": result.amount_paise,
                "risk_score": result.risk_score,
                "risk_band": result.risk_band,
                "risk_flags": list(result.risk_flags),
                "hops_observed": result.hops_observed,
                "original_status": result.original_status,
            }
        )

    def stats(self) -> dict[str, Any]:
        with self._lock:
            counts = Counter(row["status"] for row in self._audit)
            return {
                "submissions": len(self._audit),
                "by_status": dict(sorted(counts.items())),
                "ledger_transactions": len(self._ledger),
                "settled_paise": sum(row["amount_paise"] for row in self._ledger),
                "processed_packet_ids": len(self._results),
                "seen_nonces": len(self._nonces),
                "accounts": len(self._accounts),
            }
