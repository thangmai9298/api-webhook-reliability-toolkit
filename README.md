# API & Webhook Reliability Toolkit

Lightweight zero-dependency Python toolkit for debugging, verifying, and hardening **REST API integrations & webhooks** in customer support engineering and automation workflows.

## Capabilities
- **HMAC-SHA256 Webhook Auth (`hmac_auth.py`):** Constant-time signature verification (`hmac.compare_digest`) with replay-window enforcement (`t=<unix_ts>,v1=<hex_sig>`).
- **Resilient HTTP Retry Client (`retry_client.py`):** Handles HTTP `429 Retry-After` and `5xx` transient errors with bounded exponential backoff, jitter, and idempotency keys.
- **JSON Contract Validator (`schema_check.py`):** Diffs incoming webhook payloads against expected field types and required keys for rapid customer ticket diagnostics.
- **CLI (`cli.py`):** Run `verify-hmac` or `validate-payload` directly from the terminal.

## Quickstart & Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
