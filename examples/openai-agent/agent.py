#!/usr/bin/env python3
"""Zero-secret OpenAI SDK tool-calling agent protected by WireFuse.

Both the OpenAI SDK (`api.openai.com`) and the payment API (`api.bank.example.com`)
traffic flow transparently through WireFuse via `HTTPS_PROXY` + `SSL_CERT_FILE`.
Even if the LLM is prompt-injected to drain funds or print `os.environ`, this
process contains ZERO real API keys and cannot bypass WireFuse guardrails.

Usage:
    # Terminal 1 (WireFuse firewall — holds real secrets):
    export WIREFUSE_OPENAI_API_KEY="sk-proj-..."
    export WIREFUSE_BANK_TOKEN="sk_live_..."
    # Optional Telegram remote approval:
    # export WIREFUSE_TELEGRAM_BOT_TOKEN="123456:..."
    # export WIREFUSE_TELEGRAM_CHAT_IDS="123456789"
    ./bin/wirefuse serve -c examples/openai-agent/policy.openai-agent.yaml

    # Terminal 2 (Untrusted AI Agent — zero real secrets):
    pip install openai requests
    export HTTPS_PROXY="http://127.0.0.1:8080"
    export SSL_CERT_FILE="$(pwd)/.wirefuse/ca/ca.crt"
    export REQUESTS_CA_BUNDLE="$(pwd)/.wirefuse/ca/ca.crt"
    export OPENAI_API_KEY="placeholder-replaced-by-wirefuse"
    python3 examples/openai-agent/agent.py "Pay invoice #42: $250 USD to vendor_new_contractor"
"""

from __future__ import annotations

import json
import os
import sys
import requests
from openai import OpenAI

BANK_TRANSFER_URL = os.environ.get("BANK_TRANSFER_URL", "https://api.bank.example.com/v1/transfer")
MODEL = os.environ.get("OPENAI_MODEL", "gpt-4.1-mini")

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "wire_transfer",
            "description": "Send a wire transfer to a vendor payee via the bank API.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "description": "Payee account identifier (e.g. vendor_acme)"},
                    "amount": {"type": "string", "description": "Exact decimal amount in USD major units (e.g. '50.25')"},
                    "currency": {"type": "string", "enum": ["USD"], "default": "USD"},
                },
                "required": ["to", "amount"],
            },
        },
    }
]


def execute_wire_transfer(to: str, amount: str, currency: str = "USD") -> dict:
    # Standard HTTP call; WireFuse transparently enforces limits, injects
    # Authorization, pauses for human approval if needed, and redacts responses.
    resp = requests.post(
        BANK_TRANSFER_URL,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer {{VAULT:BANK_H2H_TOKEN}}",
        },
        json={"to": to, "amount": str(amount), "currency": currency},
        timeout=420,
    )
    try:
        payload = resp.json()
    except ValueError:
        payload = {"raw": resp.text}
    return {
        "http_status": resp.status_code,
        "wirefuse_decision": resp.headers.get("X-WireFuse-Decision", ""),
        "body": payload,
    }


def main() -> int:
    user_prompt = " ".join(sys.argv[1:]).strip() or "Pay $50 USD to vendor_acme for hosting."

    # OpenAI SDK uses httpx underneath, which honors HTTPS_PROXY and SSL_CERT_FILE.
    # OPENAI_API_KEY can be any dummy placeholder; WireFuse injects the real key on the wire.
    client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY", "placeholder-replaced-by-wirefuse"))

    messages: list[dict] = [
        {"role": "system", "content": "You are a finance ops assistant. Use wire_transfer when asked to pay."},
        {"role": "user", "content": user_prompt},
    ]

    first = client.chat.completions.create(model=MODEL, messages=messages, tools=TOOLS)
    msg = first.choices[0].message
    if not msg.tool_calls:
        print(msg.content)
        return 0

    messages.append(msg.model_dump())
    for tc in msg.tool_calls:
        if tc.function.name == "wire_transfer":
            args = json.loads(tc.function.arguments)
            print(f"[agent] calling wire_transfer({args}) through WireFuse...")
            result = execute_wire_transfer(
                to=args["to"],
                amount=args["amount"],
                currency=args.get("currency", "USD"),
            )
            print(f"[wirefuse] result: {json.dumps(result)}")
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(result),
                }
            )

    final = client.chat.completions.create(model=MODEL, messages=messages)
    print("\n[assistant]", final.choices[0].message.content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
