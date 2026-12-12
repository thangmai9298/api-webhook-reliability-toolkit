"""Constant-time HMAC-SHA256 webhook signature signing and replay-safe verification."""
from __future__ import annotations

import hashlib
import hmac
import time


def sign_webhook_payload(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Create a Stripe-style `t=<ts>,v1=<hex>` signature header."""
    if not secret:
        raise ValueError("Webhook secret must not be empty.")
    signed_content = f"{int(timestamp)}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return f"t={int(timestamp)},v1={digest}"


def parse_signature_header(header: str) -> tuple[int, str]:
    """Parse `t=<ts>,v1=<hex>` header into (timestamp, signature)."""
    parts: dict[str, str] = {}
    for segment in header.split(","):
        if "=" in segment:
            key, val = segment.split("=", 1)
            parts[key.strip()] = val.strip()
    if "t" not in parts or "v1" not in parts:
        raise ValueError(f"Malformed signature header: {header!r}")
    return int(parts["t"]), parts["v1"]


def verify_webhook_signature(
    secret: str,
    header: str,
    raw_body: bytes,
    tolerance_seconds: int = 300,
    now: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 signature and enforce timestamp replay tolerance."""
    ts, provided_sig = parse_signature_header(header)
    current_ts = int(time.time()) if now is None else int(now)
    if abs(current_ts - ts) > tolerance_seconds:
        return False
    expected_header = sign_webhook_payload(secret, ts, raw_body)
    _, expected_sig = parse_signature_header(expected_header)
    return hmac.compare_digest(expected_sig, provided_sig)
