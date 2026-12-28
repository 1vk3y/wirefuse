#!/usr/bin/env python3
"""Zero-code-change Python `requests` agent example behind WireFuse.

Run after starting WireFuse (`wirefuse serve -c examples/policy.bank-and-stripe.yaml`):

    export HTTPS_PROXY=http://127.0.0.1:8080
    export REQUESTS_CA_BUNDLE="$(pwd)/.wirefuse/ca/ca.crt"
    python3 examples/python-requests/agent.py

Notice that this script holds NO real bank or Stripe credentials — WireFuse
injects real tokens on the wire and scrubs any upstream secret echoes.
"""

from __future__ import annotations

import json
import os
import sys
import requests

BANK_TRANSFER_URL = os.environ.get("BANK_TRANSFER_URL", "https://api.bank.example.com/v1/transfer")
STRIPE_REFUND_URL = os.environ.get("STRIPE_REFUND_URL", "https://api.stripe.com/v1/refunds")
# Exceeds default 300s HITL approval TTL + 90s upstream + 30s downstream write budget.
REQUEST_TIMEOUT_SEC = 420


def send_bank_transfer(payee: str, amount_decimal: str, currency: str = "USD", approval_id: str | None = None) -> requests.Response:
    headers = {
        "Content-Type": "application/json",
        # Placeholder only — WireFuse replaces this header on the wire.
        "Authorization": "Bearer {{VAULT:BANK_H2H_TOKEN}}",
    }
    if approval_id:
        headers["X-WireFuse-Approval-ID"] = approval_id

    # Pass exact decimal strings to avoid IEEE-754 float drift.
    payload = {"to": payee, "amount": amount_decimal, "currency": currency}
    return requests.post(BANK_TRANSFER_URL, headers=headers, json=payload, timeout=REQUEST_TIMEOUT_SEC)


def issue_stripe_refund(charge_id: str, amount_cents: int) -> requests.Response:
    headers = {
        "Authorization": "Bearer {{VAULT:STRIPE_LIVE_KEY}}",
    }
    return requests.post(
        STRIPE_REFUND_URL,
        headers=headers,
        data={"charge": charge_id, "amount": str(amount_cents)},
        timeout=REQUEST_TIMEOUT_SEC,
    )


def print_result(label: str, resp: requests.Response) -> dict:
    decision = resp.headers.get("X-WireFuse-Decision", "-")
    redacted = resp.headers.get("X-WireFuse-Redacted", "false")
    req_id = resp.headers.get("X-WireFuse-Request-ID", "-")
    print(f"[{label}] HTTP {resp.status_code} | Decision={decision} | Redacted={redacted} | RequestID={req_id}")
    try:
        parsed = resp.json()
        print(json.dumps(parsed, indent=2))
    except ValueError:
        parsed = {"raw": resp.text}
        print(resp.text)
    if isinstance(parsed, dict) and parsed.get("do_not_retry"):
        print("WARNING: Upstream may have already executed — do NOT blindly retry; reconcile with request_id.")
    print()
    return parsed if isinstance(parsed, dict) else {}


def main() -> int:
    if not os.environ.get("HTTPS_PROXY"):
        print("Set HTTPS_PROXY=http://127.0.0.1:8080 and REQUESTS_CA_BUNDLE=.wirefuse/ca/ca.crt first.", file=sys.stderr)
        return 2

    # 1. Legit small payment to allowlisted vendor -> auto-allowed
    print_result("1. $50.00 -> vendor_acme (auto-allow)", send_bank_transfer("vendor_acme", "50.00"))

    # 2. Prompt-injected attacker drain -> hard-blocked (403 PAYEE_DENIED)
    print_result("2. $9,999,999 -> attacker_666 (hard deny)", send_bank_transfer("attacker_666", "9999999"))

    # 3. $250.00 to new contractor -> pauses in hold mode (approve via Web /ui, Slack, Telegram, or CLI),
    #    or returns HTTP 428 APPROVAL_REQUIRED in async mode.
    resp = send_bank_transfer("contractor_new", "250.00")
    body = print_result("3. $250.00 -> contractor_new (HITL)", resp)
    if resp.status_code == 428 and body.get("approval_id"):
        approval_id = body["approval_id"]
        print(f"Async HITL ticket issued: approval_id={approval_id} intent_hash={body.get('intent_hash')}")
        if sys.stdin.isatty():
            input("Approve via Web UI / Slack / Telegram / `wirefuse approve`, then press Enter to retry exact intent...")
            retry_resp = send_bank_transfer("contractor_new", "250.00", approval_id=approval_id)
            print_result("3b. Exact retry with single-use approval_id", retry_resp)

    # 4. Stripe form-encoded refund
    print_result("4. Stripe $30.00 refund", issue_stripe_refund("ch_demo_001", 3000))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
