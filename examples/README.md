# WireFuse Integration Examples (Zero-Code-Change Agent Onboarding)

WireFuse acts as a standard transparent `HTTP_PROXY` / `HTTPS_PROXY`. Any agent, SDK, or script can route outbound financial/API calls through WireFuse with **zero code changes**—just set proxy + CA env vars and pass placeholder credentials.

## 1. Start WireFuse (Optional: With Telegram Phone Approval)

```bash
# Generate local Root CA once
./bin/wirefuse ca init

# Supply real secrets ONLY to the WireFuse firewall process (never to the agent!)
export WIREFUSE_BANK_TOKEN="sk_live_your_real_bank_token"
export WIREFUSE_STRIPE_KEY="sk_live_your_real_stripe_key"

# Optional: enable zero-public-IP Telegram long-polling remote approval
# export WIREFUSE_TELEGRAM_BOT_TOKEN="123456:ABC..."
# export WIREFUSE_TELEGRAM_CHAT_IDS="123456789"
# export WIREFUSE_TELEGRAM_USER_IDS="123456789"

./bin/wirefuse serve -c examples/policy.bank-and-stripe.yaml
```

## 2. Export Proxy & CA Variables in the Agent Environment

```bash
export HTTPS_PROXY="http://127.0.0.1:8080"
export HTTP_PROXY="http://127.0.0.1:8080"
export SSL_CERT_FILE="$(pwd)/.wirefuse/ca/ca.crt"
export REQUESTS_CA_BUNDLE="$(pwd)/.wirefuse/ca/ca.crt"
export NODE_EXTRA_CA_CERTS="$(pwd)/.wirefuse/ca/ca.crt"
```

> Notice: `WIREFUSE_BANK_TOKEN` and `WIREFUSE_STRIPE_KEY` are **NOT** exported into the agent shell. The agent holds only dummy placeholders like `{{VAULT:BANK_H2H_TOKEN}}`.

## Available Examples

| Example | Path | What It Demonstrates |
| --- | --- | --- |
| `curl` CLI | [curl/run.sh](curl/run.sh) | Plain `curl` hitting bank transfer & Stripe refund endpoints through WireFuse |
| Python `requests` | [python-requests/agent.py](python-requests/agent.py) | Unmodified `requests` client handling auto-allow, `403` hard stops, `hold` waiting, and `428` async retries |
| OpenAI SDK Tool-Calling Agent | [openai-agent/agent.py](openai-agent/agent.py) + [policy.openai-agent.yaml](openai-agent/policy.openai-agent.yaml) | Real OpenAI SDK agent with zero real keys in process (even `OPENAI_API_KEY` is injected on the wire) calling payment tools under WireFuse guardrails |
