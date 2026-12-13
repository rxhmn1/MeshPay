"""Shared constants for the MeshPay simulation.

Money is represented in *paise* (1 rupee = 100 paise) everywhere.  Integers
avoid the rounding surprises that floating point introduces in financial code.
"""

from __future__ import annotations

SCHEMA_VERSION = "meshpaysim.payment.v1"
RECEIPT_SCHEMA_VERSION = "meshpaysim.receipt.v1"
ENVELOPE_VERSION = 1

DEFAULT_TTL_SECONDS = 120
MAX_TTL_SECONDS = 300
MAX_CLOCK_SKEW_MS = 60_000
DEFAULT_MAX_HOPS = 8
MAX_AMOUNT_PAISE = 1_000_000_000  # Rs 1 crore

PAYMENT_SIGNING_PREFIX = b"meshpaysim.payment.v1|"
RECEIPT_SIGNING_PREFIX = b"meshpaysim.receipt.v1|"
ENVELOPE_AAD = b"meshpaysim.envelope.v1"

SUCCESS_STATUSES = frozenset({"APPROVED", "FLAGGED_APPROVED"})


class Status:
    """Terminal states returned by the mock bank."""

    APPROVED = "APPROVED"
    FLAGGED_APPROVED = "FLAGGED_APPROVED"
    DUPLICATE = "DUPLICATE"
    REPLAY = "REPLAY"
    EXPIRED = "EXPIRED"
    TAMPERED = "TAMPERED"
    BAD_SIGNATURE = "BAD_SIGNATURE"
    MALFORMED = "MALFORMED"
    UNKNOWN_ACCOUNT = "UNKNOWN_ACCOUNT"
    INSUFFICIENT_FUNDS = "INSUFFICIENT_FUNDS"
    INVALID = "INVALID"
    BLOCKED_FRAUD = "BLOCKED_FRAUD"
    BANK_ERROR = "BANK_ERROR"


STATUS_DESCRIPTIONS = {
    Status.APPROVED: "Payment approved and settled.",
    Status.FLAGGED_APPROVED: "Payment approved but flagged for review.",
    Status.DUPLICATE: "Packet ID already processed; no money moved.",
    Status.REPLAY: "Nonce already used; packet rejected as a replay.",
    Status.EXPIRED: "Packet TTL elapsed before it reached the bank.",
    Status.TAMPERED: "Envelope failed authenticated decryption.",
    Status.BAD_SIGNATURE: "Sender device signature could not be verified.",
    Status.MALFORMED: "Authenticated payload failed schema validation.",
    Status.UNKNOWN_ACCOUNT: "Sender or receiver account is not registered.",
    Status.INSUFFICIENT_FUNDS: "Sender balance does not cover the amount.",
    Status.INVALID: "Payload failed a business-rule check.",
    Status.BLOCKED_FRAUD: "Fraud engine blocked the payment.",
    Status.BANK_ERROR: "Unexpected internal bank error.",
}
