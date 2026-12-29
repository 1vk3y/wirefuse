# Zero-Code Integration: n8n Workflow Automation

When n8n workflows trigger AI Agent nodes with HTTP Request / Stripe / Banking tools, placing WireFuse between n8n and the public internet ensures:
- n8n credentials only contain `{{VAULT:...}}` placeholders (or real secrets stay isolated in the WireFuse container).
- Runaway loops or prompt-injected webhook inputs cannot drain Stripe/bank accounts.
- Escalated calls pause in `hold` mode (or trigger an n8n approval workflow via WireFuse's HMAC-signed webhook!).

## Option 1: Docker Compose Sidecar (Recommended — Blocks Proxy Bypass)

Place n8n on an **`internal: true`** Docker network with no direct internet egress, routing all outbound HTTPS traffic through WireFuse:

```yaml
services:
  wirefuse-init:
    build: .
    command:
      - ca
      - init
      - --ca-dir=/var/lib/wirefuse/ca
      - --export-cert=/ca-public/ca.crt
    volumes:
      - wirefuse-private:/var/lib/wirefuse
      - wirefuse-ca-public:/ca-public

  wirefuse:
    build: .
    depends_on:
      wirefuse-init:
        condition: service_completed_successfully
    command:
      - serve
      - -c
      - /etc/wirefuse/policy.yaml
      - --listen=0.0.0.0:8080
      - --admin=127.0.0.1:8081
      - --ca-dir=/var/lib/wirefuse/ca
      - --audit=/var/lib/wirefuse/audit.jsonl
      - --state=/var/lib/wirefuse/state.json
    environment:
      WIREFUSE_STRIPE_KEY: "${WIREFUSE_STRIPE_KEY}"
      WIREFUSE_ADMIN_TOKEN: "${WIREFUSE_ADMIN_TOKEN}"
      # Optional: Slack Socket Mode or HMAC webhook back into n8n
      # WIREFUSE_WEBHOOK_URL: "http://n8n:5678/webhook/wirefuse-approvals"
      # WIREFUSE_WEBHOOK_SECRET: "${WIREFUSE_WEBHOOK_SECRET}"
    volumes:
      - ./examples/policies/stripe.yaml:/etc/wirefuse/policy.yaml:ro
      - wirefuse-private:/var/lib/wirefuse
    networks:
      - agent-internal
      - internet

  n8n:
    image: docker.n8n.io/n8nio/n8n:latest
    depends_on:
      - wirefuse
    environment:
      HTTP_PROXY: "http://wirefuse:8080"
      HTTPS_PROXY: "http://wirefuse:8080"
      NO_PROXY: "localhost,127.0.0.1"
      NODE_EXTRA_CA_CERTS: "/ca/ca.crt"
    volumes:
      - wirefuse-ca-public:/ca:ro   # Contains ONLY public ca.crt (never ca.key or state.json)
    networks:
      - agent-internal              # NO direct internet network -> cannot bypass WireFuse

networks:
  agent-internal:
    internal: true
  internet:

volumes:
  wirefuse-private:
  wirefuse-ca-public:
```

> **Security Note**: `wirefuse-init` uses `--export-cert` to copy **only the public `ca.crt`** into `wirefuse-ca-public`, keeping `ca.key`, `state.json`, and `audit.jsonl` strictly inside `wirefuse-private` (never mounted into n8n).

## Option 2: Receiving Approval Events in an n8n Webhook Workflow

WireFuse can push HMAC-SHA256 signed approval notifications to an n8n Webhook Trigger node:

```bash
./bin/wirefuse serve \
  -c examples/policies/stripe.yaml \
  --webhook-url "https://n8n.internal/webhook/wirefuse-hitl" \
  --webhook-secret "your-shared-hmac-secret"
```

Every webhook POST includes:
- `X-WireFuse-Signature: sha256=<hex-hmac-sha256-of-body>`
- JSON ticket payload containing `id`, `service`, `method`, `host`, `path`, `amount_display`, `currency`, `payee`, `intent_hash`, and `expires_at`.

Your n8n workflow can verify the HMAC signature, route the request to your internal ticketing/approval system, and call `POST http://127.0.0.1:8081/v1/approvals/<id>/approve` (or `/deny`) with `Authorization: Bearer <admin-token>`.
