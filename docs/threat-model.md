# WireFuse Threat Model

This document defines the security model, trust boundaries, concrete threat mitigations, and explicit non-goals for WireFuse (`v0.1.x`). It is written for security engineers, platform teams, and CISOs evaluating WireFuse as a production egress control for AI agents.

---

## 1. The Core Problem: The Compromised Principal

Conventional egress proxies and DLP filters assume the primary risk is an agent reaching a *malicious domain*. In financial and operational AI workflows, the higher-impact failure mode is the **Compromised Principal**:

> A prompt-injected, hallucinating, or hijacked AI agent uses **legitimate credentials** over a **legitimate API endpoint** (e.g., `api.stripe.com/v1/refunds` or a bank host-to-host `/v1/transfer` endpoint) to execute a syntactically valid request with a malicious amount, unauthorized payee, or rapid split-payment ("smurfing") sequence.

WireFuse assumes the **AI agent process is fully untrusted** (compromised via prompt injection, malicious tool output, supply-chain dependency, or model error) and enforces deterministic, fail-closed financial and API invariants **outside the agent's memory space**.

---

## 2. Trust Boundaries & Deployment Architecture

```mermaid
flowchart TB
    subgraph Z1["Untrusted Zone: AI Agent Container / Pod"]
        Agent["AI Agent Process\n- Zero real API keys\n- Only placeholders {{VAULT:KEY}}\n- HTTPS_PROXY + WireFuse CA cert\n- NO direct internet egress (NetworkPolicy)"]
    end

    subgraph Z2["WireFuse Trust Boundary (Isolated Sidecar / Gateway)"]
        Proxy["Proxy Listener (:8080)\n- Locked CONNECT MITM\n- Strict Parser & Policy Engine\n- Durable Spend Ledger (state.json)\n- Scoped Secret Store + 5-Layer Redactor\n- SSRF Netguard Dialer"]
        Admin["Admin / UI / Bot Loop (:8081 loopback)\n- Bearer Token Auth\n- Single-Use Per-Intent HITL Gate\n- Outbound-Only Slack/Telegram Clients"]
        Disk["Local State (.wirefuse/ 0700/0600)\n- Root CA private key (ca.key)\n- Locked spend ledger (state.json)\n- SHA-256 hash-chained audit.jsonl"]
        Proxy <--> Admin
        Proxy <--> Disk
        Admin <--> Disk
    end

    subgraph Z3["Approver Zone (Human Operators)"]
        Human["Authorized Approvers\nSlack / Telegram / Web /ui / CLI\n(Explicit Channel + User Allowlists)"]
    end

    subgraph Z4["Upstream Zone"]
        API["Production Financial / Cloud APIs\n(Bank H2H, Stripe, OpenAI, GitHub)"]
    end

    Agent -->|"Only permitted egress\n(TCP :8080)"| Proxy
    Admin <-->|"Outbound HTTPS / WSS\n(Zero inbound ports)"| Human
    Proxy -->|"Real secret injected +\nCanonical body"| API
```

### Trust Assumptions

| Component | Trust Level | Rationale |
| --- | --- | --- |
| AI Agent process, prompts, tools, LLM outputs | **Untrusted** | Treated as actively adversarial. May forge headers, manipulate JSON/Form syntax, replay approval IDs, or attempt SSRF/exfiltration. |
| WireFuse process, `policy.yaml`, `.wirefuse/` volume | **Trusted** | Holds real upstream secrets, Root CA private key, spend ledger, and audit chain. Must run in a separate container/OS user from the agent. |
| Network fabric between Agent and Internet | **Enforced by Infra** | Container networking (Docker `internal: true` network or Kubernetes Egress `NetworkPolicy`) must prevent the agent from bypassing the proxy. |
| Authorized human approvers (allowlisted IDs) | **Trusted (Single-Operator in OSS)** | Authorized to approve exact single-use intents up to `hard_deny_above`. Cannot override `hard_deny_above` or `payee_denylist`. |
| Upstream API responses | **Semi-Trusted** | May inadvertently echo back authentication headers/secrets in debug fields, redirect responses, or error payloads; therefore scrubbed before returning to the agent. |

---

## 3. Protected Assets

1. **Upstream API Credentials**: Real bearer tokens, API keys, and secret files never enter the agent's address space, environment, or HTTP responses.
2. **Financial & Action Invariants**: Per-transaction auto-allow limits, hard circuit-breaker ceilings (`hard_deny_above`), payee allowlists/denylists, rolling 24-hour cumulative spend caps, and per-minute velocity limits.
3. **Human Approval Integrity**: Every operator approval authorizes **one exact canonical HTTP request** (`intent_hash`) and can be consumed **at most once**.
4. **Forensic Audit Integrity**: Append-only SHA-256 hash-chained `audit.jsonl` recording pre-dispatch intent, operator decisions, and terminal outcomes linked by `request_id`.
5. **Internal Infrastructure**: Private RFC1918 networks, loopback services, and cloud metadata endpoints (`169.254.169.254`) protected against SSRF.

---

## 4. Threat Matrix & Implemented Mitigations

### T1. Prompt-Injected High-Value or Unauthorized Payee Transfer

- **Attack**: Hijacked agent submits a valid transfer for `$9,999,999` or to `attacker_666` over a legitimate bank endpoint.
- **Mitigation**:
  - `payee_denylist` immediately returns `403 PAYEE_DENIED` (cannot be overridden by HITL).
  - `hard_deny_above` immediately returns `403 HARD_AMOUNT_LIMIT_EXCEEDED` (cannot be overridden by HITL, even for allowlisted payees).
  - Unlisted payees or amounts above `escalate_above` escalate to per-intent HITL or deny (`unlisted_payee_action: deny`).
  - All currency calculations use exact `int64` fixed-point math (`amount_scale` power-of-10 validation + checked overflow addition); zero `float64` rounding errors.

### T2. Session-Grant Escalation, 1-Cent Tampering & Replay Attacks

- **Attack**: Agent gets human approval for `$250.00 -> vendor_new`, then either (a) tampers the payload to `$250.01` or `$9,999,999` using the same ticket, (b) replays the exact approved request multiple times, or (c) races 20 concurrent requests against a single approval ticket.
- **Mitigation**:
  - Every ticket binds to `intent_hash = sha256(METHOD \0 host \0 normPath \0 canonicalQuery \0 canonicalBody)`. Any 1-byte or 1-cent modification fails with `403 INTENT_MISMATCH`.
  - Single locked atomic consumption primitive (`consumeApprovedLocked`) transitions `Approved -> Consumed` strictly once; all concurrent losers or replays receive `403 GRANT_ALREADY_CONSUMED`.
  - In `hold` mode, if the primary requesting client cancels before consumption, the grant is atomically revoked (`StatusCancelled`) so neither secondary waiters nor later requests carrying `X-WireFuse-Approval-ID` can hijack it.
  - Operator approval audit records are flushed to disk **before** execution is unlocked.

### T3. Anti-Smurfing (Rapid Split Transfers) & Ambiguous Upstream Crashes

- **Attack**: Agent splits `$1,000` into 20 concurrent `$50` requests under `auto_allow_max`, or induces timeouts hoping WireFuse refunds its daily cap after upstream settlement.
- **Mitigation**:
  - `ReserveDailySpend` reserves against the rolling 24h window atomically under an exclusive single-writer file lock and persists to disk (`CreateTemp + Chmod(0600) + Write + Sync + Close + Rename + dir Sync`) **before** updating in-memory state or dispatching upstream.
  - Explicit transaction state machine: `RESERVED -> DISPATCHING -> COMMITTED | UNKNOWN`.
  - If the upstream connection drops or times out *after* `DISPATCHING`, WireFuse **never blindly releases the spend**—it marks the entry `UNKNOWN` (conservatively retained in the 24h cap across restarts) and returns `do_not_retry: true` with `request_id`.
  - Any persistence failure across all 6 ledger mutation paths trips a global fail-closed lock (`brokenErr`), rejecting subsequent sensitive traffic with `503 STATE_PERSISTENCE_ERROR` / `LEDGER_PERSISTENCE_FAILED`.

### T4. Parser Differentials & HTTP Smuggling

- **Attack**:
  - Duplicate or case-conflicting JSON keys (`{"amount": 10, "Amount": 9999999}`) so proxy reads `10` while upstream reads `9999999`.
  - HTTP Parameter Pollution (HPP) in form bodies (`amount=10&amount=9999999`) or conflicting URL query parameters (`?amount=9999999`).
  - Path traversal / encoded slashes (`/v1/public/../transfer`, `%2e%2e`, `%2f`, `//`, `\`).
  - `CONNECT` Host/SNI smuggling (opening tunnel to `good.example.com:443` while sending `Host: api.bank.example.com` or mismatched TLS SNI).
  - HTTP downgrade (`http://` cleartext request to an HTTPS-protected service) or cross-port credential reuse.
- **Mitigation**:
  - Single-pass streaming JSON parser rejects duplicate keys, case-conflicting keys, excessive nesting (`>64`), and trailing data, and **forwards the exact canonicalized JSON WireFuse inspected**.
  - Strict Form parser rejects duplicate extracted fields and conflicting URL query parameters, and forwards deterministic canonical form encoding.
  - `ValidateAndNormalizePath` rejects dot segments, double slashes, backslashes, control characters, and encoded `%2e`/`%2f`/`%5c`/`%00`.
  - `CONNECT` handler closure-locks the dialed `host:port`, enforces `TLS SNI == CONNECT host` before minting a leaf certificate, rejects mismatched inner `Host` headers, locks sensitive services to HTTPS port `443` unless explicitly overridden, and enforces `unmatched_host: deny` by default.

### T5. Credential Exfiltration & Upstream Secret Echo

- **Attack**:
  - Compromised agent puts `{{VAULT:BANK_H2H_TOKEN}}` in the request body of a low-privilege service to exfiltrate another service's secret.
  - Upstream API echoes the `Authorization` header back in a response header (`X-Echo-Auth`), JSON debug body, URL-encoded query string, Base64 blob, or gzip/deflate compressed payload.
- **Mitigation**:
  - `inject.body_substitution: true` fails validation unless `inject.allowed_secrets` explicitly enumerates permitted keys for that service.
  - Outbound transport sets `DisableCompression: true`; WireFuse runs a single fail-closed response decoder supporting `gzip` and RFC 9110 `zlib` `deflate` under `max_body_bytes` caps, rejecting unsupported/corrupt encodings (e.g., `br`) rather than returning opaque uninspected bytes.
  - Precompiled 5-layer `Redactor` scrubs exact values, upper/lower URL-encoded forms, JSON-escaped (`\/`) forms, 4 Base64 variants (`Std`, `RawStd`, `URL`, `RawURL`), 2/3 prefix/suffix substrings, and `first4***last4` masks from both response headers and bodies.

### T6. SSRF & DNS Rebinding

- **Attack**: Agent tricks a permitted or passthrough route into resolving to `127.0.0.1`, `169.254.169.254` (AWS/GCP/Azure metadata), RFC1918 internal services, or a DNS-rebinding domain that returns a public IP on check #1 and `127.0.0.1` on dial #2.
- **Mitigation**:
  - `SafeDialContext` (enabled by default unless `--allow-private-upstream` is explicitly passed for testing) resolves DNS with bounded timeout, rejects loopback, RFC1918, link-local, cloud metadata, `0.0.0.0/8`, CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), Teredo/6to4, multicast, and IPv6 zones, and **dials the validated IP literal directly** (eliminating DNS-rebinding TOCTOU).

### T7. Audit Log Tampering & Silent Logging Failure

- **Attack**: Disk fills up or audit file is unmounted so requests proceed unlogged, or an attacker retroactively alters `audit.jsonl` to conceal an approved/executed transfer.
- **Mitigation**:
  - `audit.Open` verifies the entire existing SHA-256 hash chain on startup and refuses to start if corrupted.
  - WireFuse writes `REQUEST_DISPATCHING` *before* transmitting to upstream. If pre-dispatch audit fails, the request is aborted (`503 AUDIT_UNAVAILABLE`) and never sent.
  - If post-dispatch terminal audit fails, WireFuse marks the logger permanently broken (`ErrBroken`), does **not** return a misleading `200 OK`, and returns a structured `503 AUDIT_UNAVAILABLE` with `upstream_executed: true, do_not_retry: true` and `request_id`.
  - Offline verification (`wirefuse audit verify audit.jsonl`) detects any 1-byte edit, insertion, deletion, or reordering.

### T8. Approval Channel Spoofing & Unauthorized Operator Actions

- **Attack**: Unauthorized user clicks an Approve button in a shared Slack channel / Telegram group, sends a forged HTTP webhook to `/v1/slack/interactions`, or accesses `/ui` without authentication.
- **Mitigation**:
  - Slack Socket Mode and HTTP Interactivity enforce explicit `AllowedChannelIDs` and optional `AllowedUserIDs`; HTTP callbacks verify Slack `X-Slack-Signature` (HMAC-SHA256) with a 5-minute anti-replay timestamp window.
  - Telegram long-polling enforces explicit `AllowedChatIDs` and optional `AllowedUserIDs`, draining stale startup updates before accepting actions.
  - Interactive button payloads embed an intent-hash tag double-checked against the live ticket before approval.
  - Admin API (`/v1/approvals*`) enforces constant-time Bearer token comparison; Web `/ui` sets strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and uses `textContent` DOM updates to prevent XSS from untrusted payee/path strings.

---

## 5. Explicit Non-Goals & Known Boundaries

Security clarity requires stating what WireFuse **does not** solve on its own:

1. **Network-Level Proxy Bypass Prevention**: If the untrusted agent runs in a network namespace with unrestricted direct outbound internet access, a compromised agent can run `unset HTTPS_PROXY` and bypass WireFuse completely. **Production deployments MUST enforce egress confinement** (Docker `internal: true` network, Kubernetes Egress `NetworkPolicy`, or host firewall rules allowing egress *only* from the WireFuse sidecar/gateway). See [`deploy/k8s/`](../deploy/k8s/) and [`docker-compose.yml`](../docker-compose.yml).
2. **Host / Root Compromise**: WireFuse does not defend against an attacker with root access or ptrace privileges on the WireFuse host/container itself. Keep WireFuse in a separate container/OS user from the agent with isolated secrets and mode-`0600` key material.
3. **Malicious or Compromised Approvers**: In the open-source single-approver model, an authorized operator can approve any request up to `hard_deny_above`. Defense-in-depth relies on setting conservative `hard_deny_above`, `daily_limit`, and `payee_denylist` ceilings that **no approver can bypass**. (M-of-N multi-approver quorum is planned as an Enterprise extension.)
4. **Upstream Business Idempotency on `UNKNOWN` Outcomes**: WireFuse prevents double-spend drift in its own ledger when an upstream drops mid-response, but cannot undo a payment that the remote bank/PSP already committed. Operators must reconcile `UNKNOWN` entries using `request_id` and upstream idempotency keys.
5. **Non-HTTP/1.1 or Certificate-Pinned Clients**: WireFuse negotiates `http/1.1` ALPN inside intercepted `CONNECT` tunnels. Agents using custom binary protocols, UDP/QUIC, or hard-coded upstream certificate pinning will fail closed (unable to bypass).
6. **Multi-Replica Shared Rate/Spend Caps**: `v0.1.x` enforces single-node consistency via exclusive file locks (`flock` on Unix, zero-share `CreateFile` on Windows). Running multiple independent WireFuse replicas against the same payment account divides effective daily caps per replica until shared distributed storage (`StateBackend`) is introduced.
7. **Windows Multi-User File ACLs**: On Unix, WireFuse enforces strict `0600` permissions on `ca.key` and `from_file` secret files. Native Win32 DACL enforcement for multi-user Windows hosts is scheduled for `v0.4.0`.

---

## 6. Cryptographic Primitives & Key Handling

| Function | Implementation (Go Standard Library) |
| --- | --- |
| Root CA & Dynamic Leaf Certificates | ECDSA P-256 (`crypto/ecdsa`, `crypto/x509`), SHA-256 signatures, Root CA key written atomically at mode `0600` |
| TLS Termination & Upstream Client | TLS 1.2+ minimum (`tls.VersionTLS12`), ALPN `http/1.1` |
| Intent Fingerprinting | SHA-256 over NUL-delimited canonical request fields |
| Audit Hash Chain | Sequential SHA-256 (`prev_hash` + canonical event payload) |
| Admin Token & Ticket IDs | `crypto/rand` CSPRNG + constant-time `subtle.ConstantTimeCompare` |
| Webhook & Slack HTTP Signatures | HMAC-SHA256 (`crypto/hmac`) + constant-time comparison |
