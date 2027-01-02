# WireFuse Roadmap

WireFuse is an open-core, single-binary transparent `HTTPS_PROXY` payment and high-stakes API firewall for AI agents. This document outlines the release milestones from `v0.1.0-rc1` to `v1.0.0` and the permanent boundary between the Apache-2.0 open-source core and future commercial enterprise extensions.

## Non-Negotiable Engineering Invariants

Every open-source release preserves four core guarantees:

1. **Minimal static footprint**: `CGO_ENABLED=0` single static Go binary (`<10 MB`), minimal external dependencies (currently strictly 1: `gopkg.in/yaml.v3`).
2. **Strict Fail-Closed defaults**: Unmatched hosts, undeclared methods, missing/invalid amounts, missing secrets, broken audit chains, and unhealthy spend ledgers all fail closed.
3. **Per-intent single-use HITL**: Human approvals remain cryptographically bound to `sha256(canonical request)` and atomically consumed once—never weakened to session-wide grants.
4. **Deterministic verification**: Every change passes `gofmt`, cross-OS `CGO_ENABLED=0 go vet ./...`, `go test -race -shuffle=on ./...`, and the live adversarial `make demo`.

---

## Milestones

### `v0.1.0-rc1` — Hardened Core Pre-Release (Shipped)

- Transparent `HTTP_PROXY` / `HTTPS_PROXY CONNECT` MITM with locked upstream targets and SNI == Host enforcement.
- Strict single-pass JSON & Form parsers (duplicate/case-conflicting key rejection, HPP defense, canonical body forwarding) and exact `int64` fixed-point arithmetic.
- Durable single-writer spend ledger (`RESERVED -> DISPATCHING -> COMMITTED | UNKNOWN`) with fail-closed persistence locking.
- Zero-secret injection (headers, query, scoped body substitution) + precompiled 5-layer response redaction under fail-closed `gzip`/`zlib` decoding.
- Single-use per-intent HITL (`hold` + `async` modes) with self-hosted **Slack Socket Mode** (pure-stdlib RFC 6455 WebSocket), **Slack HTTP Interactivity**, **Built-in Web Console (`/ui`)**, **Telegram long-polling**, **HMAC Webhook**, and **CLI**.
- Append-only SHA-256 JSONL audit chain + SSRF/DNS-rebinding netguard.
- Native CI verified on Linux, macOS, and Windows; 6-platform static release archives.

### `v0.1.0` — General Availability & Production Adoption Baseline (Shipped)

*Focus: zero-risk onboarding, SecOps documentation, anti-bypass deployment templates, and closing remaining RC1 test coverage gaps.*

- **Security & Trust Documentation**: `SECURITY.md`, comprehensive `docs/threat-model.md`, Chinese `README_ZH.md`, and live terminal recording (`docs/demo.tape` + `docs/demo.gif`).
- **Ready-to-Use Policy Templates (`examples/policies/`)**: Pre-validated templates for Stripe, OpenAI/Anthropic, GitHub, Cloudflare, and exchange withdrawal guardrails.
- **Real-World Integration Guides (`examples/integrations/`)**: Zero-code onboarding guides for Stripe Test Mode, Claude Code / Anthropic, LangChain, and n8n.
- **Production Anti-Bypass Deployment Templates**: Multi-stage `Dockerfile` (`~10 MB` distroless non-root image), isolated `docker-compose.yml`, `wirefuse ca init --export-cert`, read-only CA mount support, and Kubernetes Gateway + strict Egress `NetworkPolicy` manifests (`deploy/k8s/`).
- **Test Debt Closure**: Cross-component real `CONNECT/TLS` post-publish hold-cancellation proxy regression test + `cmd/wirefuse` (`runServe`/CLI) and `internal/demo` integration tests pushing unified cross-package coverage past 80%.

### `v0.2.0` — Zero-Risk Production Operations (Shipped)

*Focus: giving engineering and security teams safe rollout, zero-downtime policy changes, and native observability.*

- **Shadow Mode (Dry-Run)**: Per-service or default `enforcement: enforce | shadow` (default `enforce`) that evaluates all business guardrails (including isolated in-memory velocity & 24h anti-smurfing simulation), logs `shadow_would_decision` / `shadow_would_reason` to the SHA-256 audit chain, emits `X-WireFuse-Shadow-Would-*` response headers, and never mutates the enforced spend ledger or weakens unmatched-host / HTTPS / broken-ledger fail-closed locks.
- **Zero-Downtime Policy Hot Reload**: Lock-free `atomic.Pointer` runtime swap via `SIGHUP` (Unix), `POST /v1/policy/reload` (Bearer-authenticated Admin API), and `wirefuse policy reload` CLI. Full YAML, secret, and audit validation runs before swap; any failure keeps the previous policy untouched.
- **Zero-Dependency Observability**: Pure-stdlib Prometheus `GET /metrics` (`wirefuse_requests_total`, `wirefuse_shadow_would_total`, `wirefuse_secrets_redacted_total`, `wirefuse_approval_wait_seconds`, `wirefuse_daily_spend_minor`, `wirefuse_daily_limit_minor`, `wirefuse_ledger_broken`, `wirefuse_audit_broken`, `wirefuse_policy_reloads_total`) plus Kubernetes `GET /healthz` and fail-closed `GET /readyz` probes.

### `v0.3.0` — Multi-Agent Gateway & Signed Financial APIs (Shipped)

*Focus: graduating from single-agent protection to an organization-wide multi-agent gateway and unlocking signed/mTLS financial & cloud APIs.*

- **Multi-Agent Principal Isolation**: Standard HTTP `Proxy-Authorization` authentication assigning `agent_id` identities, enabling `(agent_id, service)` scoped policies, independent rolling 24h spend caps, and per-agent attribution across audit logs, approval cards, and `/metrics`.
- **Upstream mTLS Client Certificates**: Per-service client certificate/key injection (`from_file` with strict permissions) while keeping private keys inaccessible to agents, with zero-downtime cert rotation and reference-counted idle pool draining.
- **Proxy-Side Dynamic Request Signing**: Configurable generic **HMAC** and **AWS SigV4** signing computed strictly over the validated canonicalized request right before dispatch (unlocking crypto exchanges, payment gateways, and cloud control-plane APIs without exposing signing keys).
- **Payload & Currency Enhancements**: Multi-currency guardrails (single fixed currency, per-currency caps, or exact `math/big` ceiling-rounded FX reference rates with full audit snapshots & rate-change HITL re-confirmation) and schema-bound GraphQL mutation inspection (`graphql_root_fields` + `args.<arg_path>`).

### `v0.4.0` — High-Throughput Storage & Extension Architecture

*Focus: removing single-file snapshot throughput limits and formalizing clean Go extension interfaces.*

- **Append-Only WAL Ledger + Compaction**: Upgrade local `StateStore` from full-snapshot JSON rewrites under a global lock to CRC32-verified, strictly contiguous-sequence append-only WAL (`<state>.wal`, `O(1)` append I/O + `fsync` per steady-state mutation; peak throughput remains bounded by per-bucket scans, the single-writer mutex, and `fsync` latency) + automatic/explicit atomic epoch-fenced compaction, preserving process-crash recovery (`RESERVED` discard, `DISPATCHING -> UNKNOWN`) and fail-closed invariants (note: exclude `.wal` from external log rotation, back up checkpoint + `.wal` together, and compact cleanly before downgrading to `v0.3.x`; Windows directory sync is a no-op).
- **Clean Core Extension Interfaces**: Stabilize pluggable Go-level extension interfaces inside the Apache-2.0 core without adding external dependencies:
  - `policy.StateBackend` (default: local WAL file-locked `*StateStore`)
  - `hitl.ApprovalChannel` / `RunnableApprovalChannel` / `ReadyApprovalChannel` (default: Slack, Telegram)
  - `signing.RequestSigner` & `SignerRegistry` (default: generic HMAC, AWS SigV4; custom `sign.type` schemas via `policy.ParseWithOptions`)
  - `audit.AuditExporter` & `MultiExporter` (default: local SHA-256 JSONL hash chain with primary-first ordered fan-out, deep-copied `Event` snapshots, and draining `Close()`)
- **Windows Hardening**: Native Win32 DACL permission verification (`advapi32.dll`, pure stdlib, zero CGO) enforcing owner/SYSTEM/Administrators-only NTFS ACLs on secret files, mTLS client keys, and Root CA keys on multi-user Windows hosts.
- **Ticket Snapshot Isolation**: Deep-copy exported `hitl.Ticket` snapshots across `Authorize`, `Peek`, `Get`, `ListPending`, `Approve`/`Deny`, audit sinks, and decision listeners.

### `v1.0.0` — Stable Contracts & Open-Core Ecosystem

- Stability guarantees for `policy.yaml` v1 schema, Admin HTTP API v1, Audit JSONL v1 format, and Go extension interfaces.
- Clean separation between the Apache-2.0 core repository and optional enterprise extension modules.

---

## Open-Core Boundary

WireFuse follows an honest, predictable Open-Core model: **everything needed to protect individual or team AI agents on a self-hosted node—including transparent MITM, financial guardrails, single-use approvals, Slack/Telegram/Web channels, generic HMAC/SigV4, and upstream mTLS—stays permanently Apache-2.0 open source.**

| Layer | Apache-2.0 Open-Source Core (Forever Free) | Enterprise Extensions (Separate Commercial Modules) |
| --- | --- | --- |
| **Proxy & Policy Kernel** | Transparent `HTTPS_PROXY` MITM, strict JSON/Form/GraphQL parsers, exact `int64` spend/payee/24h guardrails, Shadow mode, hot reload, multi-agent `Proxy-Authorization` | Central fleet policy control plane, GitOps policy signing & staged rollout |
| **Secrets & Request Signing** | Zero-secret injection (`from_env`/`from_file`), 5-layer redaction, upstream mTLS, generic HMAC & AWS SigV4 dynamic re-signing | China bank SM2 / proprietary banking host-to-host signing, HSM / KMS / Vault dynamic secret backends |
| **HITL Approvals** | Single-use `intent_hash` gate (`hold`/`async`), Slack Socket Mode & HTTP Interactivity, Telegram, Web `/ui`, HMAC Webhook, CLI | Feishu / WeCom / DingTalk enterprise interactive cards, M-of-N quorum multi-approver workflows, SSO/OIDC RBAC & escalation trees |
| **State & High Availability** | Durable single-node file-locked ledger & WAL (`RESERVED -> DISPATCHING -> COMMITTED \| UNKNOWN`) | Shared multi-replica HA cluster ledgers (Redis / PostgreSQL) with distributed consensus |
| **Audit & Compliance** | Local tamper-evident SHA-256 JSONL hash chain + offline `audit verify`, Prometheus `/metrics` | Real-time SIEM streaming, S3 Object Lock WORM compliance archiving, SOC 2 / ISO 27001 / PCI evidence exports |
