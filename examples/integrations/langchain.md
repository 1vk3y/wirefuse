# Zero-Code Integration: LangChain (Python)

LangChain's Python ecosystem uses `httpx` (OpenAI / Anthropic SDKs) and `requests` (HTTP tools). Both honor standard proxy and CA bundle environment variables automatically—meaning **zero code changes** inside your LangChain agent or tools.

## Step 1: Start WireFuse with Combined LLM + Payment Policy

Use [`examples/openai-agent/policy.openai-agent.yaml`](../openai-agent/policy.openai-agent.yaml) (or merge [`examples/policies/openai-anthropic.yaml`](../policies/openai-anthropic.yaml) + [`examples/policies/stripe.yaml`](../policies/stripe.yaml)):

```bash
export WIREFUSE_OPENAI_API_KEY="sk-your-real-openai-key"
export WIREFUSE_STRIPE_KEY="sk_test_your-real-stripe-key"

# Optional: enable Slack Socket Mode so finance approves high-value tool calls from Slack
# export WIREFUSE_SLACK_BOT_TOKEN="xoxb-..."
# export WIREFUSE_SLACK_APP_TOKEN="xapp-..."
# export WIREFUSE_SLACK_CHANNEL_IDS="C0123456789"
# export WIREFUSE_SLACK_USER_IDS="U0123456789"

./bin/wirefuse serve -c examples/policies/stripe.yaml
```

## Step 2: Export Proxy + CA Variables in the LangChain Process

```bash
export HTTPS_PROXY="http://127.0.0.1:8080"
export HTTP_PROXY="http://127.0.0.1:8080"
export SSL_CERT_FILE="$(pwd)/.wirefuse/ca/ca.crt"        # honored by httpx / OpenAI / Anthropic / ssl
export REQUESTS_CA_BUNDLE="$(pwd)/.wirefuse/ca/ca.crt"   # honored by Python requests
export CURL_CA_BUNDLE="$(pwd)/.wirefuse/ca/ca.crt"       # honored by pycurl / curl

# Agent holds placeholders ONLY — real keys never enter LangChain memory:
export OPENAI_API_KEY="{{VAULT:OPENAI_API_KEY}}"
export STRIPE_API_KEY="{{VAULT:STRIPE_API_KEY}}"
```

## Step 3: Standard LangChain Tool (Unchanged Code)

```python
import os
import requests
from langchain_core.tools import tool


@tool
def issue_stripe_refund(charge_id: str, amount_cents: int) -> str:
    """Issue a Stripe refund (in cents). High-value calls pause transparently for human approval."""
    resp = requests.post(
        "https://api.stripe.com/v1/refunds",
        headers={"Authorization": f"Bearer {os.environ['STRIPE_API_KEY']}"},
        data={"charge": charge_id, "amount": str(amount_cents)},
        timeout=310,  # >= WireFuse approval_ttl (default 5m) when using approval_mode: hold
    )
    if resp.status_code == 403:
        return f"Blocked by WireFuse policy: {resp.text}"
    resp.raise_for_status()
    return resp.text
```

### Key Production Tips for LangChain

1. **Tool timeout >= `approval_ttl`**: When `approval_mode: hold` is active, set the tool's HTTP client timeout slightly above `defaults.approval_ttl` (e.g., `timeout=310` for `approval_ttl: 5m`) so the tool call waits cleanly for human approval instead of cancelling early.
2. **Cancelled calls never leak grants**: If a LangChain timeout or user abort cancels a waiting `hold` request, WireFuse atomically revokes that ticket (`APPROVAL_CANCELLED`) so a retry cannot hijack an abandoned approval.
3. **Zero prompt-injection key leak**: Even if a tool returns an error or an upstream endpoint echoes the `Authorization` header in its response body, WireFuse's 5-layer redactor scrubs it before the LLM ever sees the tool output.
