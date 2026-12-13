"""Small, dependency-free helpers used across the simulator."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import time
from typing import Any


def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64d(value: str) -> bytes:
    """Decode standard base64, rejecting non-string input."""
    if not isinstance(value, str):
        raise ValueError("base64 value must be a string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64") from exc


def canonical_json(value: Any) -> bytes:
    """Stable UTF-8 JSON bytes used as signing / encryption input."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def now_ms() -> int:
    return int(time.time() * 1000)


def short_hash(value: bytes, length: int = 16) -> str:
    return hashlib.sha256(value).hexdigest()[:length]
