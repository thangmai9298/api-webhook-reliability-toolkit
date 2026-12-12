"""Unit tests for HMAC webhook auth, retry client, schema validator, and CLI."""
import io
import json
import unittest
import urllib.error

from webhook_toolkit.cli import main as cli_main
from webhook_toolkit.hmac_auth import sign_webhook_payload, verify_webhook_signature
from webhook_toolkit.retry_client import compute_backoff_delay, post_json_with_retry
from webhook_toolkit.schema_check import validate_payload_contract


class _FakeResponse:
    def __init__(self, code: int, text: str) -> None:
        self._code = code
        self._text = text

    def getcode(self) -> int:
        return self._code

    def read(self) -> bytes:
        return self._text.encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


class TestWebhookToolkit(unittest.TestCase):
    def test_hmac_sign_verify_and_tamper_detection(self) -> None:
        body = b'{"event":"lead.created","id":"l_1"}'
        sig = sign_webhook_payload("whsec_test", 1797000000, body)
        self.assertTrue(verify_webhook_signature("whsec_test", sig, body, tolerance_seconds=300, now=1797000050))
        self.assertFalse(verify_webhook_signature("whsec_test", sig, b'{"event":"tampered"}', tolerance_seconds=300, now=1797000050))
        self.assertFalse(verify_webhook_signature("whsec_test", sig, body, tolerance_seconds=300, now=1797001000))

    def test_retry_after_and_exponential_backoff(self) -> None:
        self.assertEqual(compute_backoff_delay(1, retry_after="3.5"), 3.5)
        self.assertEqual(compute_backoff_delay(2, base_delay=0.5, jitter_fn=lambda a, b: 0.0), 1.0)

    def test_post_json_retries_429_then_succeeds(self) -> None:
        calls = {"n": 0}

        def fake_opener(req, timeout=15):
            calls["n"] += 1
            if calls["n"] == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 429, "Too Many Requests", {"Retry-After": "1"}, io.BytesIO(b"rate limited")
                )
            return _FakeResponse(200, '{"ok":true}')

        slept: list[float] = []
        res = post_json_with_retry(
            "https://api.example.com/events",
            {"ping": True},
            idempotency_key="idem-1",
            max_attempts=3,
            opener=fake_opener,
            sleep_fn=slept.append,
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.attempts, 2)
        self.assertEqual(slept, [1.0])

    def test_schema_contract_diagnostics(self) -> None:
        contract = {"event_id": "str", "score": "int", "active": "bool"}
        self.assertEqual(validate_payload_contract({"event_id": "e1", "score": 90, "active": True}, contract), [])
        errs = validate_payload_contract({"event_id": 123, "score": True}, contract)
        self.assertEqual(len(errs), 3)

    def test_cli_validate_payload(self) -> None:
        rc = cli_main([
            "validate-payload",
            "--payload-json", json.dumps({"id": "abc", "count": 2}),
            "--contract-json", json.dumps({"id": "str", "count": "int"}),
        ])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
