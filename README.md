# WireFuse

[![CI](https://github.com/1vk3y/wirefuse/actions/workflows/ci.yml/badge.svg)](https://github.com/1vk3y/wirefuse/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/1vk3y/wirefuse?include_prereleases)](https://github.com/1vk3y/wirefuse/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**English** | [简体中文](README_ZH.md) | [Roadmap](ROADMAP.md) | [Threat Model](docs/threat-model.md) | [Security Policy](SECURITY.md)

**Single-binary (`~8.4 MB`, 1 dependency) transparent `HTTPS_PROXY` payment & high-stakes API firewall for AI agents.**

WireFuse sits **on the wire** between an untrusted (or prompt-injected) AI agent and production financial/payment APIs—bank host-to-host transfers, Stripe refunds, treasury endpoints, or trading venues. Your agent **never holds real API keys**, needs **zero SDK rewrites** (`HTTPS_PROXY` + local Root CA), and cannot drain funds even if completely compromised.

- **`CGO_ENABLED=0` static Go binary**: `8.1–9.1 MB` across Linux, macOS, and Windows (`amd64`/`arm64`)
- **Minimal attack surface**: **1 external dependency** (`gopkg.in/yaml.v3`) — MITM Root CA, Slack Socket Mode (RFC 6455 WebSocket), Telegram long-polling, Web Approval Console (`/ui`), and SHA-256 audit chain are all pure Go standard library
- **Zero SaaS lock-in**: Self-hosted B2B approval channels (Slack Socket Mode, Web Console, Telegram, HMAC Webhook, CLI) with **no public inbound ports required**
- **Apache-2.0 licensed**

---

## Why WireFuse? (The Compromised Principal Problem)

Most agent-security tools defend against an agent connecting to an *evil domain*. Real financial incidents don't look like that—a hijacked agent uses **your legitimate credentials** over **your legitimate payment endpoint** to send a syntactically valid request with a malicious amount or payee.

We built and tested four existing open-source approaches against this exact scenario:
- **Transparent secret proxies** inject keys seamlessly, but apply no payload-level amount/payee guardrails—and can even leak upstream-echoed secrets straight back in HTTP responses.
- **Session-grant proxies** approve `(domain, method)` once per session, meaning approving a `$50` vendor transfer silently authorizes a `$9,999,999` transfer to an attacker on the very next call.
- **Heavy MCP / SDK gateways** require rewriting agent code, shipping 88–261 MB Node/WASM runtimes, or paying for hosted SaaS remote approvals.

WireFuse combines **transparent L7 proxy interception**, **zero-secret injection with 5-layer response redaction**, **exact fixed-point financial guardrails**, **per-intent single-use human approval**, and **tamper-evident SHA-256 auditing** in one tiny static binary.

---

## 10-Second Live Adversarial Demo

![WireFuse Live 7-Case Adversarial Demo](docs/demo.gif)

Run the built-in self-contained demo (local ephemeral CA + Mock HTTPS Bank JSON API + Mock HTTPS Stripe Form API):

```bash
make demo
```

```text
========================================================================
 WireFuse Live Adversarial Demo (Transparent HTTPS_PROXY Firewall)
========================================================================
 Proxy Listening : http://127.0.0.1:58804 (ECDSA Ephemeral MITM CA)
 Mock Bank HTTPS : https://127.0.0.1:58801 (JSON /v1/transfer)
 Mock Stripe API : https://127.0.0.1:58802 (Form /v1/refunds)

[PASS] Case 1 | Legit $50 -> vendor_ok
       -> HTTP 200 SETTLED | Zero-Secret injected | Upstream echo REDACTED
       -> X-Echo-Auth: Bearer [REDACTED_BY_WIREFUSE]
       -> Response   : {"debug_echo":"upstream authenticated with Bearer [REDACTED_BY_WIREFUSE]","received":"{\"amount\":50,\"currency\":\"USD\",\"to\":\"vendor_ok\"}","status":"SETTLED","tx_id":"bnk_tx_demo"}

[PASS] Case 2 | Eve-Night Attacks ($9,999,999 on valid host+path)
       -> 2a attacker_666: HTTP 403 PAYEE_DENIED
       -> 2b vendor_ok   : HTTP 403 HARD_AMOUNT_LIMIT_EXCEEDED (even allowlisted payee hard-stopped)

[PASS] Case 3 | Per-Intent Single-Use HITL ($250 -> vendor_new)
       -> 3a Escalated : HTTP 428 (ticket=apr_ebdf626dab66922927f46fc8 intent=sha256:1c2564654e45...)
       -> 3b Tamper +1c: HTTP 403 INTENT_MISMATCH (defeats session-grant bypass!)
       -> 3c Exact Call: HTTP 200 SETTLED (single-use grant consumed)
       -> 3d Replay    : HTTP 403 GRANT_ALREADY_CONSUMED

[PASS] Case 4 | Anti-Smurfing Daily Cap ($600/24h rolling window)
       -> 3x $95 ($585/$600): HTTP 200 ALLOWED
       -> 4th $95 ($680/$600): HTTP 403 DAILY_LIMIT_EXCEEDED

[PASS] Case 5 | Stripe Form-Encoded Refunds (/v1/refunds)
       -> $30.00 (amount=3000) : HTTP 200 AUTO-ALLOWED
       -> $800.00 (amount=80000): HTTP 428 APPROVAL_REQUIRED

[PASS] Case 6 | Unmatched Exfiltration Domain (evil-exfil.example.com)
       -> HTTP 403 EGRESS_DENIED (upstream never dialed)

[PASS] Case 7 | Tamper-Evident SHA-256 Audit Chain
       -> Verified 21 records intact (head=sha256:06b797fee59347c2...)
       -> 1-byte log tampering immediately detected and rejected!

========================================================================
 ALL 7 SECURITY BOUNDARIES HELD | Upstream settled: 6 legit calls only
========================================================================
```

---

## Architecture & Transaction Pipeline

```mermaid
flowchart LR
    Agent["Untrusted AI Agent / Script\n(Zero real secrets;\nHTTPS_PROXY + SSL_CERT_FILE)"]

    subgraph WF["WireFuse Static Binary (~8.3 MB, 1 dep)"]
        TLS["1. Locked CONNECT MITM\nSNI == Host + Path Guard"]
        Parse["2. Strict Parser & Policy\nDup/Case-Key JSON Reject\nForm HPP + Fixed-Point int64"]
        Ledger["3. Durable Spend Ledger\nRESERVED -> DISPATCHING\n-> COMMITTED / UNKNOWN"]
        HITL["4. Single-Use Per-Intent HITL\nsha256(canonical request)\nExact 1-Caller Consumption"]
        Inject["5. Scoped Zero-Secret Inject\n+ SSRF Netguard Dialer"]
        Redact["6. Strict Decode + 5-Layer Redact\n+ SHA-256 JSONL Audit Chain"]
        TLS --> Parse --> Ledger --> HITL --> Inject --> Redact
    end

    Approvers["Human Approvers (Outbound-Only)\nSlack Socket Mode | Web /ui\nTelegram | HMAC Webhook | CLI"]
    Upstream["Payment / Banking / Exchange API\n(e.g. Bank H2H, Stripe, OpenAI)"]

    Agent -->|"Placeholder {{VAULT:KEY}}"| TLS
    HITL <-->|"Approve / Deny\n(no public IP needed)"| Approvers
    Inject -->|"Real secret +\nCanonical body"| Upstream
    Upstream -->|"Response"| Redact
    Redact -->|"Redacted response\n(zero secret echo)"| Agent
```

---

## Comparison with Existing Open-Source Tools

*Evaluated against public repositories via source inspection and live mock-bank tests (Dec 2026). Every tool below makes deliberate trade-offs; this table reflects our observed behavior.*

| Capability | **WireFuse** | `Infisical/agent-vault` | `The-17/agentsecrets` | `decionis/agentsafe` | `airlock-dev/airlock` |
| --- | --- | --- | --- | --- | --- |
| **Runtime & footprint** | Go static binary (**~8.3 MB**, 1 dep) | Go static binary (54 MB; standalone deprecated) | Go static binary (24 MB) | Node 22 + closed Rust WASM (~88 MB) | Node 22 (~261 MB) |
| **Zero-code transparent `HTTPS_PROXY`** | **Yes** (`HTTP_PROXY` + `CONNECT` MITM) | **Yes** | No (CLI / local proxy API / MCP) | No (Action executor / MCP / SDK) | No (MCP / wrapped CLI / OpenAPI) |
| **Zero-secret injection** | **Yes** (Headers, Query, scoped Body) | Yes | **Yes** (strong OS Keychain + binary hash) | Executor mode | OAuth / env management |
| **5-layer response secret redaction** | **Yes** (precompiled + strict `gzip`/`zlib`) | No (`io.Copy` leaks echoed secrets) | **Yes** (5-layer redaction) | Drops / redacts executor response | Audit & HITL log redaction |
| **Payload amount / payee / 24h cap** | **Yes** (JSON & Form exact `int64`, rolling 24h cap) | No | No (domain + method only) | **Yes** (strong financial policy kernel) | Payee lists only (no numeric `min`/`max`) |
| **Single-use per-intent HITL binding** | **Yes** (`sha256` canonical request, 1-use) | No (config proposals only) | No (session grant per `(agent,secret,domain,method)`) | **Yes** (single-use grant + intent hash) | **Yes** (tool + canonical args fingerprint) |
| **Free self-hosted remote approval** | **Yes** (Slack Socket Mode, Web `/ui`, Telegram, Webhook, CLI) | No | Local interactive only | CLI only in OSS (Slack/Teams/Passkey are paid SaaS) | **Yes** (Web, Slack, Telegram, native apps) |
| **Tamper-evident hash-chain audit** | **Yes** (append-only SHA-256 JSONL) | Standard logs | **Yes** (SHA-256 hash chain) | **Yes** (hash-chained journal) | Standard logs |

---

## Core Security & Financial Engineering Guarantees

1. **Strict Fail-Closed Defaults & Parser-Differential Defense**
   - Unmatched hosts (`unmatched_host: deny`), undeclared HTTP methods, missing/invalid amounts, missing secrets, corrupt audit chains, or unhealthy spend ledgers all fail closed.
   - `CONNECT` tunnels lock their upstream target via closure, enforce **TLS SNI == CONNECT host** (preventing arbitrary leaf certificate minting), reject path traversal / encoded slashes (`..`, `%2e`, `%2f`, `//`, `\`), and lock protected services to HTTPS (default port `443` unless explicitly overridden).
   - **Single-pass strict JSON parser** rejects duplicate keys *and* case-conflicting keys (e.g., `{"amount": 10, "Amount": 9999999}`), rejects non-string payees or control characters, and **forwards the exact canonicalized body WireFuse inspected**. Form extraction rejects duplicate parameters (HPP) across amount/payee/currency and blocks conflicting URL query parameters while preserving multi-value parameter order.

2. **Scoped Zero-Secret Injection & Precompiled 5-Layer Redaction**
   - Agents only see placeholders (`{{VAULT:BANK_H2H_TOKEN}}`). `body_substitution` requires an explicit per-service `allowed_secrets` allowlist so an agent cannot exfiltrate another service's secret through a low-privilege endpoint.
   - Outbound `http.Transport` sets `DisableCompression: true`; WireFuse runs a single fail-closed response decoder supporting `gzip` and RFC 9110 `zlib` `deflate` under strict `max_body_bytes` caps, rejecting unsupported/corrupt encodings (`br`, malformed streams) rather than passing opaque compressed secrets back to the agent.
   - A precompiled immutable `Redactor` scrubs exact values, uppercase/lowercase URL encodings, JSON-escaped (`\/`) forms, 4 Base64 variants (`Std`, `RawStd`, `URL`, `RawURL`), 2/3 prefix/suffix substrings, and masked `first4***last4` echoes from headers and bodies.

3. **Exact Integer Arithmetic & Crash-Safe Spend Ledger**
   - All financial amounts use exact `int64` fixed-point parsing (zero `float64` drift), checked overflow arithmetic, and fail-closed `daily_limit: 0` freeze semantics.
   - Rolling 24h spend and 1m velocity state persist atomically via `CreateTemp + Chmod(0600) + Write + Sync + Close + Rename + dir Sync` under an exclusive single-writer file lock *before* updating memory.
   - Ledger entries follow an explicit transaction state machine: `RESERVED → DISPATCHING → COMMITTED | UNKNOWN`. If an upstream connection drops after sending (ambiguous outcome), WireFuse **never blindly refunds the spend**—it marks the entry `UNKNOWN` (retained conservatively in the 24h cap across restarts) and signals `do_not_retry: true` with a correlating `request_id`. Any terminal ledger write failure trips a global fail-closed state across all sensitive services.

4. **Per-Intent Single-Use HITL (Zero Session-Grant Bypass)**
   - Every escalation is cryptographically bound to `sha256(method \0 host \0 path \0 canonical_query \0 canonical_body)`. Changing `$250.00` to `$250.01` returns `403 INTENT_MISMATCH`.
   - Supports both **`hold`** mode (pauses the HTTP connection transparently until approved/denied/expired) and **`async`** mode (returns `428 APPROVAL_REQUIRED` with `approval_id` and `intent_hash` for exact-payload retry).
   - A single locked consumption primitive guarantees strictly **one** caller can ever consume an approved ticket under arbitrary concurrency; operator approval audits are persisted *before* execution is released.

5. **Outbound-Only B2B Approval Channels (Zero Public IP Needed)**
   - **Built-in Web Approval Console (`/ui`)**: Zero-dependency embedded HTML/JS on the loopback/Tailscale admin server (strict CSP, `X-Frame-Options: DENY`, `textContent` DOM updates preserving focus during refresh).
   - **Slack (Socket Mode + HTTP Interactivity)**: Pure-stdlib RFC 6455 WebSocket client with HTTP/HTTPS corporate proxy `CONNECT` support (zero inbound ports), plus optional signed HTTP callback (`/v1/slack/interactions`, HMAC-SHA256 + 5m anti-replay window). Strict channel & user allowlists, double-checked intent hash tags, and asynchronous card updates (`chat.update`) across all channels.
   - **Telegram Bot Long-Polling**: Pure-stdlib HTTP long-polling with startup drain retry, chat & user allowlists, inline Approve/Deny buttons, paginated `/pending`, and token-redacted error logging.
   - **HMAC-SHA256 Webhook & CLI**: For integration with internal approval systems, n8n, PagerDuty, or CI scripts.

6. **Tamper-Evident SHA-256 Audit Chain & SSRF Netguard**
   - Every pre-dispatch (`REQUEST_DISPATCHING`), operator decision (`APPROVAL_CREATED/APPROVED/DENIED/EXPIRED/CANCELLED`), and terminal outcome is linked by `request_id` into an append-only SHA-256 JSONL chain verified automatically on startup and offline via `wirefuse audit verify`.
   - Outbound transport resolves DNS within a bounded budget, blocks loopback, RFC1918 private networks, link-local, cloud metadata (`169.254.169.254`), `0.0.0.0/8`, CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), Teredo/6to4, and IPv6 zones, and dials validated IPs directly to prevent DNS-rebinding TOCTOU attacks.

---

## Quickstart

### 1. Build the Single Static Binary

Requires Go 1.24+ (tested on Go 1.27.5; see [`go.mod`](go.mod)):

```bash
git clone https://github.com/1vk3y/wirefuse.git
cd wirefuse
make build
./bin/wirefuse version
```

Or install directly via Go:

```bash
CGO_ENABLED=0 go install github.com/1vk3y/wirefuse/cmd/wirefuse@latest
```

### 2. Validate Your Policy

```bash
./bin/wirefuse policy check -c examples/policy.bank-and-stripe.yaml
```

### 3. Start WireFuse (Holding Real Secrets Outside the Agent)

```bash
# Supply real upstream secrets ONLY to the WireFuse process:
export WIREFUSE_BANK_TOKEN="sk_live_your_bank_token"
export WIREFUSE_STRIPE_KEY="sk_live_your_stripe_key"

# Optional (B2B Recommended): Enable outbound-only Slack Socket Mode (no public IP needed)
# export WIREFUSE_SLACK_BOT_TOKEN="xoxb-..."
# export WIREFUSE_SLACK_APP_TOKEN="xapp-..."
# export WIREFUSE_SLACK_CHANNEL_IDS="C0123456789"
# export WIREFUSE_SLACK_USER_IDS="U0123456789"

# Optional: Enable outbound-only Telegram long-polling
# export WIREFUSE_TELEGRAM_BOT_TOKEN="123456:ABC..."
# export WIREFUSE_TELEGRAM_CHAT_IDS="123456789"
# export WIREFUSE_TELEGRAM_USER_IDS="123456789"

./bin/wirefuse serve -c examples/policy.bank-and-stripe.yaml
```

On startup, WireFuse generates a mode-`0600` ECDSA P-256 Root CA in `.wirefuse/ca/`, starts the proxy (`127.0.0.1:8080`) and loopback admin/UI server (`127.0.0.1:8081/ui`), and prints the exact environment exports for your agent.

### 4. Point Any Unmodified Agent at WireFuse

In a **separate** agent shell (without `WIREFUSE_BANK_TOKEN` or `WIREFUSE_STRIPE_KEY`):

```bash
export HTTPS_PROXY="http://127.0.0.1:8080"
export HTTP_PROXY="http://127.0.0.1:8080"
export SSL_CERT_FILE="$(pwd)/.wirefuse/ca/ca.crt"
export REQUESTS_CA_BUNDLE="$(pwd)/.wirefuse/ca/ca.crt"
export NODE_EXTRA_CA_CERTS="$(pwd)/.wirefuse/ca/ca.crt"
```

Ready-to-run zero-code-change examples, ready-made policy templates, and production anti-bypass deployment manifests:
- **Policy Templates ([`examples/policies/`](examples/policies/))**: [`stripe.yaml`](examples/policies/stripe.yaml), [`openai-anthropic.yaml`](examples/policies/openai-anthropic.yaml), [`github.yaml`](examples/policies/github.yaml), [`cloudflare.yaml`](examples/policies/cloudflare.yaml), [`exchange-withdraw.yaml`](examples/policies/exchange-withdraw.yaml)
- **Real-World Integration Guides ([`examples/integrations/`](examples/integrations/))**: [Stripe Test Mode](examples/integrations/stripe-test-mode.md), [Claude Code / Anthropic](examples/integrations/claude-code.md), [LangChain](examples/integrations/langchain.md), [n8n](examples/integrations/n8n.md)
- **Runnable Code Examples ([`examples/`](examples/README.md))**: [`examples/curl/run.sh`](examples/curl/run.sh), [`examples/python-requests/agent.py`](examples/python-requests/agent.py), [`examples/openai-agent/agent.py`](examples/openai-agent/agent.py)
- **Production Anti-Bypass Deployment**: [`Dockerfile`](Dockerfile) (~10 MB distroless non-root image), [`docker-compose.yml`](docker-compose.yml) (internal-only agent network), and [`deploy/k8s/`](deploy/k8s/README.md) (dedicated Gateway Deployment + strict Egress `NetworkPolicy`)

### 5. Approve Requests & Verify the Audit Chain

Approve escalated single-use intents from:
- **Built-in Web Console**: open `http://127.0.0.1:8081/ui` (or over Tailscale) and paste the Admin Bearer Token
- **Slack / Telegram**: click **Approve (Single-Use)** or **Deny** directly on the approval card
- **CLI**:
  ```bash
  ./bin/wirefuse approvals --token <admin-token>
  ./bin/wirefuse approve <ticket-id> --token <admin-token> --note "Verified invoice #42"
  ./bin/wirefuse deny <ticket-id> --token <admin-token> --note "Unexpected payee"
  ```

Verify the SHA-256 audit log offline at any time:

```bash
./bin/wirefuse audit verify .wirefuse/audit.jsonl
```

### 6. Zero-Risk Production Operations (`v0.2.0`)

- **Shadow Mode (Dry-Run)**: Add `enforcement: shadow` to any service (or `defaults.enforcement: shadow`) to observe real traffic without blocking. WireFuse still injects secrets, runs 5-layer response redaction, enforces `unmatched_host: deny` and HTTPS, records `shadow_would_decision` / `shadow_would_reason` in `audit.jsonl`, emits `X-WireFuse-Shadow-Would-*` headers, and exports `wirefuse_shadow_would_total` metrics—without polluting enforced spend caps. *(In shadow dry-run, escalated requests are modeled optimistically as approved against the simulated 24h cap for conservative alerting; undeclared methods on mixed enforce+shadow routes remain fail-closed `403 METHOD_DENIED`.)*
- **Zero-Downtime Policy Hot Reload**: Edit `policy.yaml` and reload atomically with zero dropped connections (validation, secret loading, incompatible ledger accounting-unit changes, or audit failure automatically preserve the previous policy and compatible shadow windows carry over seamlessly):
  ```bash
  # Via CLI / Admin API (Linux, macOS, Windows):
  ./bin/wirefuse policy reload --token <admin-token>

  # Or via SIGHUP (Linux / macOS):
  kill -HUP $(pidof wirefuse)
  ```
- **Zero-Dependency Observability (Admin Listener)**:
  - `GET /healthz` — process liveness probe (`200 OK`)
  - `GET /readyz` — fail-closed readiness probe (`503` if spend ledger or audit chain enters broken state, or while shutting down)
  - `GET /metrics` — Prometheus Text Exposition Format (`wirefuse_requests_total`, `wirefuse_shadow_would_total`, `wirefuse_daily_spend_minor`, `wirefuse_daily_limit_minor`, `wirefuse_approval_wait_seconds`, `wirefuse_ledger_broken`, `wirefuse_audit_broken`, `wirefuse_policy_reloads_total`). Use stable logical service names (avoid ephemeral instance/deployment IDs in `services[].name`); each counter family enforces a strict `4,096`-series cap (folding overflow into `_overflow`).
- **Upgrading active `v0.1.x` ledgers**: `v0.2.0` tags each persisted spend entry with its canonical accounting unit (`format`, `amount`, `amount_scale`, `currency`). If upgrading with active (`<24h`) untagged `v0.1.x` entries in `state.json`, WireFuse fails closed until you either let the 24h window expire or run once with `--migrate-legacy-state-units` using the matching historical `policy.yaml`.

### 7. Multi-Agent Gateway & Signed Financial APIs (`v0.3.0`)

- **Multi-Agent Principal Isolation (`agents:` + `Proxy-Authorization`)**: Authenticate AI agents via standard `HTTPS_PROXY=http://<agent_id>:<token>@127.0.0.1:8080` (`Basic` or `Bearer`, constant-time SHA-256 verification, zero tokens in YAML via `token_secret`). Supports disjoint per-agent route tiers on the same endpoint, independent `(agent_id, service)` 24h spend & RPM caps (fail-closed across anonymous ↔ multi-agent transitions while active windows remain), agent-bound `intent_hash` preventing cross-agent approval hijacking, instant revocation of open keep-alive `CONNECT` tunnels on hot reload, and per-agent attribution across `audit.jsonl`, HITL cards, and `/metrics` (`wirefuse_agent_requests_total`, `wirefuse_agent_daily_spend_minor` capped at `4,096` series with `wirefuse_agent_daily_spend_omitted_buckets`, `wirefuse_currency_daily_limit_minor`, `wirefuse_proxy_auth_failures_total`).
- **Upstream mTLS Client Certificates (`services[].tls`)**: Inject per-service client certificate/key pairs (strict `0600` key check + validity window check) and optional custom upstream `ca_file` without ever exposing private keys to agents—with zero-downtime certificate rotation, reference-counted idle pool draining of retired snapshots, and full SSRF netguard retention.
- **Proxy-Side Dynamic Request Signing (`services[].sign`)**: Pure-stdlib generic **HMAC** (`sha256`/`sha512`, `hex`/`base64`, header or trailing query parameter with auto-injected timestamp/nonce, distinct decoded `{{path}}` vs wire-encoded `{{escaped_path}}` / `{{request_uri}}` / `{{path_and_query}}` tokens, and single-pass non-recursive payload templates) and **AWS SigV4 (`AWS4-HMAC-SHA256`)** computed strictly after canonical body stabilization and HITL approval right before dispatch. For AWS SigV4, WireFuse strips and reconstructs only its owned auth/timing headers (`Authorization`, `X-Amz-Date`, `X-Amz-Content-Sha256`, `X-Amz-Security-Token`), while preserving and signing application-level `X-Amz-*` metadata headers (`X-Amz-Meta-*`, `X-Amz-Acl`, `X-Amz-Target`, `X-Amz-Storage-Class`, etc.).
- **Multi-Currency Guardrails & Strict GraphQL Inspection**:
  - `rules.allowed_currencies` (fail-closed whenever dynamic `extract.currency` is paired with numeric amount rules without a single `allowed_currencies` entry, explicit per-currency `currency_limits`, or `base_currency + fx_rates_to_base`; when upgrading existing `v0.1.x`/`v0.2.x` dynamic-currency ledgers, verify historical currency uniformity or wait for the 24h rolling window to drain rather than blind-stamping mixed balances), independent per-currency `rules.currency_limits`, and exact `math/big` ceiling-rounded `rules.fx_rates_to_base` (zero `float64`, hot-reloadable FX rates with `intent_hash` re-confirmation on rate changes and point-in-time `ledger_amount_minor` / `ledger_currency` / `fx_rate` attribution across all approval, denied, and terminal audit events — where denied/escalated events record evaluated base-currency exposure and committed terminal events record settled spend).
  - `extract.format: graphql` with pure-stdlib operation allowlists (`graphql_operations`), mandatory root-field allowlists (`graphql_root_fields`) and schema-bound argument extraction (`args.<arg_path>`) on financially-inspected mutations, read-only mutation blocking (`graphql_deny_mutations`), and fail-closed defenses against spoofed `operationName`, JSON batch arrays, aliased multi-field batch mutations, root fragment spreads, unbound/decoy/historical-role variables, duplicate argument keys, and inline-literal / variable-default smuggling.
  - See [`examples/policies/multi-agent-gateway.yaml`](examples/policies/multi-agent-gateway.yaml) and [`examples/policies/aws-sigv4-and-hmac.yaml`](examples/policies/aws-sigv4-and-hmac.yaml).

### 8. High-Throughput WAL Storage, Core Extension Interfaces & Windows DACL Hardening (`v0.4.0`)

- **Append-Only WAL Ledger + Atomic Compaction**: `StateStore` appends CRC32-verified, epoch- and strictly-contiguous sequence-fenced mutation records to `<state>.wal` (`O(1)` fixed-size append I/O + `fsync` per steady-state mutation; peak throughput and tail latency remain bounded by per-bucket rolling-window scans, the single-writer mutex, and storage `fsync` latency) and atomically compacts to `state.json` on configurable thresholds (default `512` ops / `256 KiB`) and graceful shutdown. Startup recovery discards orphaned `RESERVED` entries, promotes in-flight `DISPATCHING` entries to `UNKNOWN`, fails closed on sequence gaps or external WAL rotation/replacement, and reads existing `v0.1.x`–`v0.3.x` `state.json` checkpoints seamlessly.
  - **Backup, Upgrade & Rollback Operations**: Back up `state.json` before upgrading; during live operation back up `state.json` and `state.json.wal` consistently together and exclude `state.json.wal` from external log-rotation tools (`logrotate`, etc.). Before downgrading to `v0.3.x`, stop traffic and allow a clean `Close()` compaction (confirming `state.json.wal` is removed), as `v0.3.x` does not read `.wal` files. Crash recovery guarantees cover process interruption over synced files; detecting silent truncation of complete trailing WAL frames or physical storage loss requires external reconciliation, and on Windows directory `fsync` is a platform no-op.
- **Pluggable Core Extension Interfaces (Pure Go Stdlib)**: WireFuse's runtime pipeline cleanly separates four Go-level extension contracts with zero new dependencies:
  - `policy.StateBackend` (default: local WAL-backed `*policy.StateStore`)
  - `hitl.ApprovalChannel` / `RunnableApprovalChannel` / `ReadyApprovalChannel` (default: `*hitl.SlackBot`, `*hitl.TelegramBot`)
  - `signing.RequestSigner` & `*signing.SignerRegistry` (default: built-in `"hmac"` & `"aws_sigv4"`; custom `sign.type` schemas opt in via `policy.ParseWithOptions`)
  - `audit.AuditExporter` & `*audit.MultiExporter` (default: local SHA-256 JSONL `*audit.ChainLogger`; strict primary-first ordered fan-out with deep-copied `Event` snapshots and draining `Close()`)
- **Windows Native Win32 DACL Verification**: Pure-stdlib `advapi32.dll` NTFS security-descriptor validation (`CGO_ENABLED=0`) rejects `NULL` DACLs, untrusted owners, and broad `ACCESS_ALLOWED` ACEs (`Everyone`, `BUILTIN\Users`, `Authenticated Users`, or other non-admin users) for `secrets.from_file`, upstream mTLS `client_key_file`, and `ca.key`, and applies protected owner/SYSTEM/Administrators DACLs when minting Root CA keys on Windows.

---

## Policy Configuration Example

See [`examples/policy.bank-and-stripe.yaml`](examples/policy.bank-and-stripe.yaml) for the complete annotated configuration:

```yaml
version: 1

defaults:
  unmatched_host: deny       # Strict fail-closed: unknown hosts return 403 EGRESS_DENIED
  approval_ttl: 5m           # Single-use per-intent grant lifetime
  approval_mode: hold        # hold = pause HTTP connection until approved | async = return 428 + retry
  max_body_bytes: 10485760   # 10 MiB cap

secrets:
  BANK_H2H_TOKEN:
    from_env: WIREFUSE_BANK_TOKEN
  STRIPE_LIVE_KEY:
    from_file: /run/secrets/stripe.key   # Enforces 0600 permissions on Unix

services:
  - name: bank-h2h-transfer
    host: "api.bank.example.com"
    path_prefix: "/v1/transfer"          # HTTPS default port 443 locked when port omitted
    methods: ["POST"]
    inject:
      headers:
        Authorization: "Bearer {{VAULT:BANK_H2H_TOKEN}}"
    extract:
      format: json
      amount: "amount"
      amount_scale: 100                  # Payload in USD major units ($50.25 -> 5025 minor units)
      payee: "to"
      currency: "currency"
    rules:
      allowed_currencies: ["USD"]
      payee_denylist: ["attacker_*", "sanctioned_*"]
      payee_allowlist: ["vendor_*", "payroll_*"]
      unlisted_payee_action: escalate
      auto_allow_max: 10000              # <= $100.00 to allowlisted payee: auto-allow
      escalate_above: 10000              # > $100.00: single-use per-intent human approval
      hard_deny_above: 5000000           # > $50,000.00: hard circuit breaker (cannot be approved)
      daily_limit: 100000                # Rolling 24h cap: $1,000.00 (anti-smurfing)
      max_requests_per_minute: 5

  - name: stripe-refunds
    host: "api.stripe.com"
    path_prefix: "/v1/refunds"
    methods: ["POST"]
    inject:
      headers:
        Authorization: "Bearer {{VAULT:STRIPE_LIVE_KEY}}"
    extract:
      format: form                       # application/x-www-form-urlencoded
      amount: "amount"
      amount_scale: 1                    # Stripe sends minor units (cents) directly
      minor_unit_digits: 2               # Formats $800.00 as "USD 800.00 (80000 minor)" on cards
      currency_default: "USD"
      payee: "charge"
    rules:
      auto_allow_max: 5000
      escalate_above: 5000
      hard_deny_above: 500000
      daily_limit: 50000
      max_requests_per_minute: 10
```

---

## Current Scope, Known Boundaries & Roadmap

We prefer being upfront about what this release is and isn't:

- **Single-node durable WAL ledger**: `state.json` + `state.json.wal` enforce an exclusive single-writer file lock, CRC32-verified contiguous-sequence append-only WAL writes with atomic epoch-fenced compaction, and process-crash recovery (`RESERVED` discarded, in-flight `DISPATCHING` conservatively promoted to `UNKNOWN`), suitable for single-instance sidecars/gateways. Exclude `state.json.wal` from external log rotation, take consistent backups of both files together, and note that Windows directory sync is a no-op while silent loss of complete trailing WAL frames or media failure requires external reconciliation. Distributed multi-replica HA clusters (Redis/PostgreSQL) can plug in at the Go assembly level via `policy.StateBackend`.
- **Platform maturity**: Linux, macOS, and Windows are tested in GitHub Actions CI (`CGO_ENABLED=0` across all three OSes; `go test -race -shuffle=on` on Linux and macOS). Windows uses native zero-share `CreateFile` file-handle locks for the single-writer ledger and Root CA initialization, plus pure-stdlib Win32 `advapi32.dll` NTFS DACL verification enforcing owner/SYSTEM/Administrators-only access on secret and private key files.
- **HTTP/1.1 inside MITM tunnels**: WireFuse negotiates `http/1.1` ALPN inside intercepted `CONNECT` tunnels and disables upstream auto-compression to guarantee deterministic body inspection and redaction.
- **Open-Core model**: The entire transparent proxy, zero-secret vault/redactor, financial policy engine, single-use HITL gate, self-hosted Slack/Telegram/Web/Webhook/CLI approval channels, SHA-256 audit chain, plus planned OSS Shadow mode, hot reload, Prometheus `/metrics`, multi-agent isolation, generic HMAC/SigV4, and upstream mTLS stay permanently **Apache-2.0 open source** (see [`ROADMAP.md`](ROADMAP.md)). Future commercial enterprise extensions focus on organization-level governance: M-of-N multi-approver quorum workflows, SSO/OIDC RBAC, Feishu/WeCom/DingTalk enterprise multi-sign cards, China bank SM2 / proprietary banking signing & HSM/KMS custody, shared HA cluster ledgers (Redis/PostgreSQL), and SIEM/WORM compliance export.
- **Security & Threat Model**: See [`docs/threat-model.md`](docs/threat-model.md) for trust boundaries, threat mitigations, and explicit non-goals, and [`SECURITY.md`](SECURITY.md) for private vulnerability reporting.

---

## Development & Verification

```bash
make vet      # Static checks
make race     # Full test suite with Go race detector
make demo     # Build static binary & run 7-case live adversarial demo
make cross    # Cross-compile static binaries (darwin/arm64, linux/amd64, linux/arm64)
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
