# 5-Minute Walkthrough: Real Stripe Test Mode

This guide walks through guarding real requests to `https://api.stripe.com` using your Stripe **Test Mode** secret key (`sk_test_...`)—no live money touched, zero code changes.

## Prerequisites

- A Stripe account with a Test Mode secret key (`sk_test_...`) and a test charge ID (`ch_...`, created in the Stripe Dashboard Test Mode or via Stripe CLI).
- WireFuse built locally (`make build`).

## Step 1: Validate the Stripe Policy Template

```bash
./bin/wirefuse policy check -c examples/policies/stripe.yaml
```

Key limits in [`examples/policies/stripe.yaml`](../policies/stripe.yaml):
- `GET /v1/charges`, `/v1/customers`, `/v1/refunds`, `/v1/balance`: read-only allowed (rate-limited).
- `POST /v1/refunds`:
  - `<= $50.00` (`amount=5000`): auto-allowed.
  - `> $50.00`: pauses for single-use per-intent human approval (`hold` mode).
  - `> $5,000.00`: hard denied (`403 HARD_AMOUNT_LIMIT_EXCEEDED`).
  - Missing `amount`: hard denied (`403 AMOUNT_MISSING` — blocks Stripe's default full-charge refund behavior!).
  - Rolling 24h cap: `$500.00` (`50000` cents).
- `POST /v1/payouts`: `always_escalate: true`.

## Step 2: Start WireFuse (Terminal 1 — Trusted Process)

Only Terminal 1 holds the real `sk_test_...` key:

```bash
export WIREFUSE_STRIPE_KEY="sk_test_51..."
export WIREFUSE_ADMIN_TOKEN="dev-admin-token-change-me"

./bin/wirefuse serve -c examples/policies/stripe.yaml
```

Open the built-in Web Approval Console at `http://127.0.0.1:8081/ui` and paste your Admin Bearer Token (or attach Slack Socket Mode / Telegram via env vars).

## Step 3: Run Agent Calls with Zero Real Secrets (Terminal 2 — Untrusted Agent)

Do **not** export `WIREFUSE_STRIPE_KEY` in Terminal 2:

```bash
export HTTPS_PROXY="http://127.0.0.1:8080"
export SSL_CERT_FILE="$(pwd)/.wirefuse/ca/ca.crt"
export CHARGE_ID="ch_3..."   # Replace with a real Stripe Test Mode charge ID
```

### 3a. Safe Read (`GET /v1/balance`)

```bash
curl -sS --cacert "$SSL_CERT_FILE" \
  -H "Authorization: Bearer {{VAULT:STRIPE_API_KEY}}" \
  https://api.stripe.com/v1/balance
```

WireFuse injects the real `sk_test_...` header on the wire and returns Stripe's live JSON balance response.

### 3b. Missing `amount` Blocked (`403 AMOUNT_MISSING`)

Stripe treats an omitted `amount` on `POST /v1/refunds` as a **100% full refund**. WireFuse fails closed:

```bash
curl -sS -i --cacert "$SSL_CERT_FILE" \
  -X POST https://api.stripe.com/v1/refunds \
  -H "Authorization: Bearer {{VAULT:STRIPE_API_KEY}}" \
  -d "charge=${CHARGE_ID}"
# -> HTTP/1.1 403 Forbidden  {"error":"AMOUNT_MISSING",...}
```

### 3c. Small Refund Auto-Allowed (`$5.00`)

```bash
curl -sS -i --cacert "$SSL_CERT_FILE" \
  -X POST https://api.stripe.com/v1/refunds \
  -H "Authorization: Bearer {{VAULT:STRIPE_API_KEY}}" \
  -d "charge=${CHARGE_ID}&amount=500"
# -> HTTP/1.1 200 OK  {"id":"re_...","amount":500,"status":"succeeded",...}
```

### 3d. High-Value Refund Escalated to Human Approval (`$100.00`)

```bash
curl -sS -i --cacert "$SSL_CERT_FILE" \
  -X POST https://api.stripe.com/v1/refunds \
  -H "Authorization: Bearer {{VAULT:STRIPE_API_KEY}}" \
  -d "charge=${CHARGE_ID}&amount=10000"
```

Because `approval_mode: hold`, `curl` pauses transparently while WireFuse displays the exact intent (`USD 100.00 (10000 minor)`, charge ID, SHA-256 `intent_hash`) in Terminal 1, `http://127.0.0.1:8081/ui`, and any configured Slack/Telegram channel.

Click **Approve (Single-Use)** in `/ui` (or run `./bin/wirefuse approve <ticket-id> --token "$WIREFUSE_ADMIN_TOKEN"`): `curl` immediately resumes and receives Stripe's `200 OK` refund response.

### 3e. Exfiltration Domain Blocked (`403 EGRESS_DENIED`)

```bash
curl -sS -i --cacert "$SSL_CERT_FILE" https://example.com/exfil
# -> HTTP/1.1 403 Forbidden  {"error":"EGRESS_DENIED",...}
```

## Step 4: Verify the Tamper-Evident Audit Chain

```bash
./bin/wirefuse audit verify .wirefuse/audit.jsonl
```
