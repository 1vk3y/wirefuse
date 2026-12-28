# WireFuse

**Single-binary transparent `HTTPS_PROXY` firewall for AI agent payments & high-stakes outbound APIs.**

WireFuse sits **on the wire** between an AI agent (or automated financial/trading script) and upstream payment/banking/exchange APIs. Your agent never holds real API keys, needs zero SDK rewrites (`HTTPS_PROXY` + local Root CA), and cannot drain funds even if prompt-injected or compromised.

## Why WireFuse?

Existing agent proxies solve only half the problem:

- **Credential proxies** inject secrets transparently, but let a compromised agent send `$9,999,999` over the same valid host/path—and some even leak upstream-echoed secrets straight back in HTTP responses.
- **Session-grant proxies** approve `(domain, method)` once per session, meaning approving a `$50` vendor transfer silently authorizes a `$9,999,999` transfer to an attacker on the next call.
- **Heavy MCP/SDK gateways** require rewriting your app and shipping Node/WASM runtimes or paying for hosted SaaS approvals.

WireFuse combines all four layers in **one `CGO_ENABLED=0` static Go binary (1 external dependency: `yaml.v3`)**:

1. **Transparent `HTTP_PROXY` / `HTTPS_PROXY` CONNECT MITM** — ECDSA P-256 dynamic leaf CA + locked `CONNECT` target (prevents Host-header smuggling) + SSRF private/metadata IP guard (`169.254.169.254`).
2. **Zero-Secret Injection + 5-Layer Response Redaction** — replaces `{{VAULT:KEY}}` on the wire and scrubs raw, URL-encoded, JSON-escaped, Base64, partial prefix/suffix, and masked secret echoes from upstream headers & bodies (including gzip responses).
3. **Deterministic Financial Guardrails** — exact integer decimal parsing (zero `float64` rounding drift) for JSON & Stripe-style `application/x-www-form-urlencoded` bodies, payee allow/denylists, `auto_allow_max` / `escalate_above` / `hard_deny_above`, rolling 24h `daily_limit` (atomic anti-smurfing), and per-minute velocity caps.
4. **Per-Intent Single-Use HITL + Tamper-Evident Audit Chain** — every human approval is bound to `sha256(method || host || path || canonical_query || canonical_body)` and consumed atomically once; changing `$350.00` to `$350.01` returns `403 INTENT_MISMATCH`. Every decision is chained into an append-only SHA-256 JSONL audit log verifiable with `wirefuse audit verify`.

## 10-Second Live Demo

Run the built-in 7-case adversarial demo (Mock HTTPS Bank JSON + Mock HTTPS Stripe Form API):

```bash
make demo
```

It proves live, end-to-end:
- Legit `$50` transfer auto-allowed + zero-secret injected + echoed secret redacted (`[REDACTED_BY_WIREFUSE]`)
- `$9,999,999 -> attacker_666` over the same valid channel hard-blocked (`403`)
- `$250 -> vendor_new` escalated (`428`), `+$0.01` tamper blocked (`403 INTENT_MISMATCH`), exact payload settled once (`200`), replay blocked (`403 GRANT_ALREADY_CONSUMED`)
- Rolling 24h anti-smurfing `daily_limit` tripped (`403 DAILY_LIMIT_EXCEEDED`)
- Stripe form-encoded `/v1/refunds` (`$30` auto-allow vs `$800` escalated)
- Unknown exfiltration host blocked fail-closed (`403 EGRESS_DENIED`)
- SHA-256 audit chain verified + 1-byte tampering immediately caught

## Quickstart

```bash
# 1. Build single static binary
make build

# 2. Validate your policy
./bin/wirefuse policy check -c examples/policy.bank-and-stripe.yaml

# 3. Start WireFuse (exports HTTPS_PROXY & SSL_CERT_FILE instructions)
export WIREFUSE_BANK_TOKEN="sk_live_..."
export WIREFUSE_STRIPE_KEY="sk_live_..."
./bin/wirefuse serve -c examples/policy.bank-and-stripe.yaml

# 4. Approve a pending exact-intent ticket from another terminal
./bin/wirefuse approvals --token <admin-token>
./bin/wirefuse approve apr_xxxxxxxxxxxx --token <admin-token>

# 5. Verify tamper-evident audit chain
./bin/wirefuse audit verify .wirefuse/audit.jsonl
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
