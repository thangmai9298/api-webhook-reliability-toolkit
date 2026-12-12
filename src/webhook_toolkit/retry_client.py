"""Stdlib HTTP client with Retry-After support, bounded backoff, and idempotency keys."""
from __future__ import annotations

from dataclasses import dataclass
import json
import random
import time
from typing import Any, Callable
import urllib.error
import urllib.request

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


@dataclass
class HttpResult:
    status_code: int
    body: str
    attempts: int
    delays: list[float]


def compute_backoff_delay(
    attempt: int,
    base_delay: float = 0.5,
    max_delay: float = 16.0,
    retry_after: str | None = None,
    jitter_fn: Callable[[float, float], float] = random.uniform,
) -> float:
    """Compute delay in seconds honoring Retry-After when present."""
    if retry_after is not None:
        try:
            parsed = float(retry_after.strip())
            if parsed >= 0:
                return min(parsed, max_delay)
        except ValueError:
            pass
    exp = min(max_delay, base_delay * (2 ** max(0, attempt - 1)))
    return round(exp + jitter_fn(0.0, min(0.25, exp * 0.2)), 4)


def post_json_with_retry(
    url: str,
    payload: dict[str, Any],
    idempotency_key: str | None = None,
    headers: dict[str, str] | None = None,
    max_attempts: int = 3,
    base_delay: float = 0.5,
    opener: Callable[..., Any] = urllib.request.urlopen,
    sleep_fn: Callable[[float], None] = time.sleep,
    jitter_fn: Callable[[float, float], float] = random.uniform,
) -> HttpResult:
    """Send a JSON POST request with retries on 429/5xx and transport errors."""
    req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    if idempotency_key:
        req_headers["Idempotency-Key"] = idempotency_key

    data = json.dumps(payload).encode("utf-8")
    delays: list[float] = []
    last_error = ""

    for attempt in range(1, max_attempts + 1):
        req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
        try:
            with opener(req, timeout=15) as resp:
                code = int(resp.getcode())
                body = resp.read().decode("utf-8", errors="replace")
                return HttpResult(status_code=code, body=body, attempts=attempt, delays=delays)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
            if exc.code not in RETRYABLE_STATUS_CODES or attempt == max_attempts:
                return HttpResult(status_code=exc.code, body=body, attempts=attempt, delays=delays)
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            delay = compute_backoff_delay(attempt, base_delay=base_delay, retry_after=retry_after, jitter_fn=jitter_fn)
            delays.append(delay)
            sleep_fn(delay)
            last_error = f"HTTP {exc.code}: {body}"
        except urllib.error.URLError as exc:
            last_error = str(exc)
            if attempt == max_attempts:
                raise RuntimeError(f"Request failed after {max_attempts} attempts: {last_error}") from exc
            delay = compute_backoff_delay(attempt, base_delay=base_delay, jitter_fn=jitter_fn)
            delays.append(delay)
            sleep_fn(delay)

    raise RuntimeError(f"Unexpected retry exit: {last_error}")
