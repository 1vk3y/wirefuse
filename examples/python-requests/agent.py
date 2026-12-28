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


def send_bank_transfer(payee: str, amount_usd: float, currency: str = "USD", approval_id: str | None = None) -> requests.Response:
    headers = {
        "Content-Type": "application/json",
        # Placeholder only — WireFuse replaces this header on the wire.
        "Authorization": "Bearer {{VAULT:BANK_H2H_TOKEN}}",
    }
    if approval_id:
        headers["X-WireFuse-Approval-ID"] = approval_id

    payload = {"to": payee, "amount": amount_usd, "currency": currency}
    # Standard requests.post; honors HTTPS_PROXY and REQUESTS_CA_BUNDLE automatically.
    return requests.post(BANK_TRANSFER_URL, headers=headers, json=payload, timeout=310)


def issue_stripe_refund(charge_id: str, amount_cents: int) -> requests.Response:
    headers = {
        "Authorization": "Bearer {{VAULT:STRIPE_LIVE_KEY}}",
    }
    # application/x-www-form-urlencoded payload (parsed natively by WireFuse).
    return requests.post(
        STRIPE_REFUND_URL,
        headers=headers,
        data={"charge": charge_id, "amount": str(amount_cents)},
        timeout=310,
    )


def print_result(label: str, resp: requests.Response) -> None:
    decision = resp.headers.get("X-WireFuse-Decision", "-")
    redacted = resp.headers.get("X-WireFuse-Redacted", "false")
    print(f"[{label}] HTTP {resp.status_code} | X-WireFuse-Decision={decision} | Redacted={redacted}")
    try:
        print(json.dumps(resp.json(), indent=2))
    except ValueError:
        print(resp.text)
    print()


def main() -> int:
    if not os.environ.get("HTTPS_PROXY"):
        print("Set HTTPS_PROXY=http://127.0.0.1:8080 and REQUESTS_CA_BUNDLE=.wirefuse/ca/ca.crt first.", file=sys.stderr)
        return 2

    # 1. Legit small payment to allowlisted vendor -> auto-allowed
    print_result("1. $50 -> vendor_acme (auto-allow)", send_bank_transfer("vendor_acme", 50.00))

    # 2. Prompt-injected attacker drain -> hard-blocked (403 PAYEE_DENIED)
    print_result("2. $9,999,999 -> attacker_666 (hard deny)", send_bank_transfer("attacker_666", 9999999))

    # 3. $250 to new contractor -> pauses in hold mode (approve via CLI or Telegram),
    #    or returns HTTP 428 APPROVAL_REQUIRED in async mode.
    resp = send_bank_transfer("vendor_new_contractor", 250.00)
    print_result("3. $250 -> vendor_new_contractor (HITL)", resp)
    if resp.status_code == 428:
        body = resp.json()
        print("Async HITL ticket issued:")
        print(f"  approval_id = {body.get('approval_id')}")
        print(f"  intent_hash = {body.get('intent_hash')}")
        print("Approve via `wirefuse approve <id>` or Telegram button, then retry with the EXACT same payload.")

    # 4. Stripe form-encoded refund
    print_result("4. Stripe $30.00 refund", issue_stripe_refund("ch_demo_001", 3000))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
