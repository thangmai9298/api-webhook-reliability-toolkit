"""CLI utility for HMAC webhook verification and JSON contract validation."""
from __future__ import annotations

import argparse
import json
import sys

from webhook_toolkit.hmac_auth import verify_webhook_signature
from webhook_toolkit.schema_check import validate_payload_contract


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="API & Webhook Reliability CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify-hmac", help="Verify HMAC-SHA256 webhook signature header.")
    v.add_argument("--secret", required=True)
    v.add_argument("--header", required=True)
    v.add_argument("--body", required=True)
    v.add_argument("--tolerance", type=int, default=300)

    c = sub.add_parser("validate-payload", help="Validate JSON payload against contract JSON.")
    c.add_argument("--payload-json", required=True)
    c.add_argument("--contract-json", required=True)

    args = parser.parse_args(argv)
    if args.command == "verify-hmac":
        ok = verify_webhook_signature(args.secret, args.header, args.body.encode("utf-8"), tolerance_seconds=args.tolerance)
        print(json.dumps({"valid": ok}))
        return 0 if ok else 1

    if args.command == "validate-payload":
        errors = validate_payload_contract(json.loads(args.payload_json), json.loads(args.contract_json))
        print(json.dumps({"valid": not errors, "errors": errors}))
        return 0 if not errors else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
