"""Optional localhost HTTP transport for the mock bank.

This is intentionally built on ``http.server`` so the project has no web
framework dependency.  It is a demonstration transport: use TLS, authentication
and a real gateway in production.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .bank import BankResult, BankServer
from .packet import SealedEnvelope, PacketValidationError


class _BankHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], bank: BankServer) -> None:
        self.bank = bank
        super().__init__(address, _BankHandler)


class _BankHandler(BaseHTTPRequestHandler):
    server: _BankHTTPServer
    server_version = "MeshPayBank/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        # Keep the demo output readable.
        return

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, value: Any) -> None:
        self._send(
            code,
            json.dumps(value).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "bank": self.server.bank.stats()})
            return
        if self.path == "/v1/bank-key":
            self._send(200, self.server.bank.encryption_public_pem, "application/x-pem-file")
            return
        if self.path == "/v1/bank-signing-key":
            self._send(200, self.server.bank.signing_public_pem, "application/x-pem-file")
            return
        if self.path == "/v1/stats":
            self._json(200, self.server.bank.stats())
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/v1/payments":
            self._json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 5_000_000:
                raise ValueError("invalid Content-Length")
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            envelope = SealedEnvelope.from_dict(body["envelope"])
            observed_hops = int(body.get("observed_hops", 0))
        except (KeyError, ValueError, TypeError, json.JSONDecodeError, PacketValidationError) as exc:
            self._json(
                400,
                BankResult(
                    status="MALFORMED",
                    message=f"Malformed request: {type(exc).__name__}",
                ).to_dict(),
            )
            return

        result = self.server.bank.submit(envelope, observed_hops=observed_hops)
        self._json(200, result.to_dict())


class BankHTTPServer:
    """Context-managed wrapper around the threaded HTTP server."""

    def __init__(self, bank: BankServer, *, host: str = "127.0.0.1", port: int = 0) -> None:
        self._server = _BankHTTPServer((host, port), bank)
        self._thread: threading.Thread | None = None
        self.host = host
        self.port = int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "BankHTTPServer":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name="meshpaysim-bank-http",
                daemon=True,
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "BankHTTPServer":
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
