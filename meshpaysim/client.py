"""Bank clients used by relays.

``InProcessBankClient`` is the fast default for tests and simulations.
``HttpBankClient`` proves that an online relay really can upload over a local
HTTP connection, without changing the mesh or bank code.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric import rsa

from . import crypto
from .bank import BankResult, BankServer, Receipt
from .packet import SealedEnvelope
from .util import b64d


class BankClient(Protocol):
    def submit(self, envelope: SealedEnvelope, observed_hops: int = 0) -> BankResult:
        ...


class InProcessBankClient:
    def __init__(self, bank: BankServer) -> None:
        self.bank = bank

    def submit(self, envelope: SealedEnvelope, observed_hops: int = 0) -> BankResult:
        return self.bank.submit(envelope, observed_hops=observed_hops)

    def encryption_public_key(self) -> rsa.RSAPublicKey:
        return self.bank.encryption_public_key

    def signing_public_key(self) -> rsa.RSAPublicKey:
        return self.bank.signing_public_key

    def verify_receipt(self, receipt: Receipt) -> bool:
        return self.bank.verify_receipt(receipt)


class HttpBankClient:
    """Minimal JSON-over-HTTP client for the localhost mock bank."""

    def __init__(self, base_url: str, *, timeout: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._encryption_key: rsa.RSAPublicKey | None = None
        self._signing_key: rsa.RSAPublicKey | None = None

    def submit(self, envelope: SealedEnvelope, observed_hops: int = 0) -> BankResult:
        body = json.dumps(
            {"envelope": envelope.to_dict(), "observed_hops": observed_hops}
        ).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url}/v1/payments",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
                return BankResult.from_dict(payload)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                return BankResult.from_dict(json.loads(raw))
            except Exception:  # noqa: BLE001
                raise RuntimeError(f"bank HTTP {exc.code}: {raw}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"bank is unreachable: {exc}") from exc

    def _fetch_pem(self, path: str) -> bytes:
        with urllib.request.urlopen(f"{self.base_url}{path}", timeout=self.timeout) as response:
            return response.read()

    def encryption_public_key(self) -> rsa.RSAPublicKey:
        if self._encryption_key is None:
            self._encryption_key = crypto.load_rsa_public_pem(
                self._fetch_pem("/v1/bank-key")
            )
        return self._encryption_key

    def signing_public_key(self) -> rsa.RSAPublicKey:
        if self._signing_key is None:
            self._signing_key = crypto.load_rsa_public_pem(
                self._fetch_pem("/v1/bank-signing-key")
            )
        return self._signing_key

    def verify_receipt(self, receipt: Receipt) -> bool:
        if receipt.schema != "meshpaysim.receipt.v1":
            return False
        try:
            signature = b64d(receipt.bank_signature)
        except ValueError:
            return False
        from .config import RECEIPT_SIGNING_PREFIX
        from .util import canonical_json

        return crypto.verify_rsa_pss(
            self.signing_public_key(),
            signature,
            RECEIPT_SIGNING_PREFIX + canonical_json(receipt.unsigned_dict()),
        )
